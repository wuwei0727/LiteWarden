use crate::diag_log;

#[derive(serde::Serialize)]
pub struct Entry {
    time: String,
    site: String,
    status: String,
    tip: &'static str,
    detail: String,
    issue: bool,
}

pub(super) fn read() -> Result<Vec<Entry>, String> {
    let mut rows = Vec::new();
    let verbose = diag_log::is_verbose();
    for path in [diag_log::main_log_path(), diag_log::main_log_old_path()] {
        if let Some(log) = diag_log::read_tail_text(&path, 513 * 1024) {
            rows.extend(log.lines().rev().filter_map(|line| parse(line, verbose)));
        } else if path.metadata().is_ok_and(|m| m.len() > 0) {
            return Err("无法读取日志".into());
        }
    }
    Ok(rows)
}

// 只解析本机固定格式的字段。不要把日志原文、完整 URL 或外部错误交给前端。
fn parse(line: &str, verbose: bool) -> Option<Entry> {
    let time = line
        .get(1..20)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit() || b"- :".contains(&b)))?;
    let (browser, msg) = if let Some((_, msg)) = line.split_once("] [browser-popup] ") {
        (true, msg)
    } else {
        (false, line.split_once("] [desktop-popup] ")?.1)
    };
    let value = |key: &str| msg.split_whitespace().find_map(|s| s.strip_prefix(key));
    let site = if !browser {
        "桌面应用"
    } else if let Some(host) = value("站点=").filter(|s| *s != "未知") {
        if !verbose || (host.len() == 16 && host.bytes().all(|b| b.is_ascii_hexdigit())) {
            "已隐藏"
        } else {
            host.strip_prefix("http://")
                .unwrap_or(host)
                .split(['/', '?', '#'])
                .next()
                .filter(|s| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
                })
                .unwrap_or("未知")
        }
    } else {
        "未知"
    };

    let mut detail = Vec::new();
    for token in msg.split_whitespace() {
        if let Some((key, val)) = token.split_once('=') {
            let valid = match key {
                "输入框" => matches!(val, "账号" | "密码" | "动态码" | "未识别"),
                "控件数" | "可填条目" | "智能推荐" | "直接" | "相关" | "已发送格数" => {
                    val.parse::<u32>().is_ok()
                }
                "自动待填" | "自动设置" | "验证器标识" => {
                    matches!(val, "true" | "false")
                }
                "结果" => matches!(
                    val,
                    "一次性验证码及数字结构"
                        | "仅一次性验证码标记"
                        | "仅数字结构"
                        | "用途冲突"
                        | "证据不足"
                        | "属性不可用"
                ),
                "检测耗时" => val
                    .strip_suffix("ms")
                    .is_some_and(|n| n.parse::<u32>().is_ok()),
                _ => false,
            };
            if valid {
                detail.push(token);
            }
        } else if token
            .strip_prefix('#')
            .is_some_and(|n| n.parse::<u32>().is_ok())
        {
            detail.push(token);
        }
    }

    let normal = [
        "动态码辅助判断（仅观察）",
        "已显示，模式=",
        "已自动填入动态码",
        "已点选填入动态码",
        "自动待填=true",
        "分步登录已自动填入密码",
        "填充请求已处理",
        "动态码恢复完成",
    ]
    .iter()
    .any(|key| msg.contains(key));
    let rule = super::diagnostic_rule(msg);
    let (status, tip) = if let Some(pair) = rule {
        pair
    } else if let Some(label) = [
        "分步登录已自动填入密码",
        "填充请求已处理",
        "动态码恢复完成",
        "仅填入账号，密码框尚未核验",
        "动态码辅助判断（仅观察）",
        "动态码保留点选",
        "登录续填取消",
        "分步登录保留手动选择",
        "点击取消",
        "恢复焦点失败",
        "未弹出",
    ]
    .into_iter()
    .find(|key| msg.contains(key))
    {
        (label, "")
    } else {
        return None;
    };
    // 这些分隔符后是填充器的静态原因，仅接受短中文说明。
    let reason = [
        "未弹出，",
        "原因=",
        "保留点选：",
        "取消：",
        "保留手动选择：",
        "恢复焦点失败：",
    ]
    .iter()
    .find_map(|key| msg.split_once(key)?.1.split_whitespace().next())
    .filter(|s| {
        browser
            && s.len() <= 180
            && s.chars()
                .all(|c| matches!(c, '一'..='鿿' | '，' | '、' | '。'))
    });
    let status = match reason {
        Some(reason) if reason != status => format!("{status} · {reason}"),
        _ => status.to_owned(),
    };
    Some(Entry {
        time: time.to_owned(),
        site: site.to_owned(),
        status,
        tip,
        detail: detail.join("  "),
        issue: !normal,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const PREFIX: &str = "[2026-12-31 10:11:12.000] [INFO] [browser-popup] #12 ";

    #[test]
    fn site_history_limits_exposed_fields() {
        let line = format!(
            "{PREFIX}站点=login.example.org/path?token=test 输入框=动态码 可填条目=2 未弹出，等待验证器说明加载 检测耗时=11ms"
        );
        let row = parse(&line, true).unwrap();
        assert_eq!(row.site, "login.example.org");
        assert!(row.issue && row.status.contains("等待验证器说明加载"));
        assert!(row.detail.contains("可填条目=2"));
        assert_eq!(parse(&line, false).unwrap().site, "已隐藏");
        assert_eq!(
            parse(
                &format!("{PREFIX}站点=0123456789abcdef 填充请求已处理"),
                true
            )
            .unwrap()
            .site,
            "已隐藏"
        );
        let unknown = parse(
            &format!("{PREFIX}填充失败 原因=test@example.org 输入框=123456"),
            true,
        )
        .unwrap();
        assert_eq!(unknown.site, "未知");
        assert_eq!(unknown.detail, "#12");
        assert!(!unknown.status.contains('@'));
    }

    #[test]
    fn separates_sites_and_manual_from_automatic() {
        for host in ["one.example", "two.example"] {
            let row = parse(
                &format!("{PREFIX}站点={host} 动态码保留点选：没有有效登录关联"),
                true,
            )
            .unwrap();
            assert_eq!(row.site, host);
            assert!(row.issue);
            assert!(
                !parse(&format!("{PREFIX}站点={host} 已自动填入动态码"), true)
                    .unwrap()
                    .issue
            );
        }
        assert!(parse(&format!("{PREFIX}无关消息"), true).is_none());
    }
}
