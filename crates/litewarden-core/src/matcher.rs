use std::collections::HashMap;

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::models::VaultCipher;

const BROWSER_EXECUTABLES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "vivaldi.exe",
    "opera.exe",
    "arc.exe",
    "zen.exe",
    "360chrome.exe",
    "360chromex.exe",
    "qqbrowser.exe",
    "sogouexplorer.exe",
    "iexplore.exe",
];

/// 判断进程名是否为常见浏览器（浏览器禁用进程级泛匹配，避免抢占浏览器扩展）
pub fn is_browser_executable(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    BROWSER_EXECUTABLES.contains(&lower.as_str())
}

/// 抓取到的前台目标窗口上下文
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetWindowInfo {
    pub hwnd: isize,
    pub pid: u32,
    pub exe_name: String,
    pub exe_path: Option<String>,
    pub title: String,
    pub is_elevated: bool,
    pub is_browser: bool,
    #[serde(default)]
    pub product_name: Option<String>,
    #[serde(default)]
    pub file_description: Option<String>,
    #[serde(default)]
    pub browser_url: Option<String>,
    #[serde(default)]
    pub app_icon_data_url: Option<String>,
}

/// 桌面窗口匹配规则（通过 Bitwarden 条目 URI 同步：`litewarden://win/<值>?field=exe|title&match=exact|regex&seq=...`）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopRule {
    pub platform: String,
    pub value: String,
    pub field: DesktopMatchField,
    pub is_regex: bool,
    pub sequence: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DesktopMatchField {
    Any,
    Exe,
    Title,
}

/// 推荐匹配标签
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MatchReason {
    Remembered,
    DomainMatch,
    ExactExe,
    ExactTitle,
    RegexRule,
    RecentUsed,
    SmartGuess,
}

/// 针对当前目标窗口排序后的推荐结果
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RankedCandidate {
    pub cipher_id: String,
    pub reason: Option<MatchReason>,
    pub matched_sequence: Option<String>,
    pub score: u32,
}

/// Auto-Type 按键序列指令
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoTypeStep {
    ClearField,
    Text(String),
    Tab,
    ShiftTab,
    Enter,
    DelayMs(u64),
}

/// 在每个独立输入框段的首个文本键入前插入 ClearField（Ctrl+A + Backspace），防止与原内容拼接
pub fn inject_clear_before_fields(steps: Vec<AutoTypeStep>) -> Vec<AutoTypeStep> {
    let mut out = Vec::with_capacity(steps.len() + 2);
    let mut at_field_start = true;
    for step in steps {
        match step {
            AutoTypeStep::Text(_) => {
                if at_field_start {
                    out.push(AutoTypeStep::ClearField);
                    at_field_start = false;
                }
                out.push(step);
            }
            AutoTypeStep::Tab | AutoTypeStep::ShiftTab | AutoTypeStep::Enter => {
                out.push(step);
                at_field_start = true;
            }
            AutoTypeStep::ClearField => {
                out.push(step);
                at_field_start = false;
            }
            AutoTypeStep::DelayMs(_) => {
                out.push(step);
            }
        }
    }
    out
}

/// 解析桌面自定义同步规则（同时兼容 `litewarden://` 与 `wardtype://`）
pub fn parse_desktop_rule(uri: &str) -> Option<DesktopRule> {
    if !uri.starts_with("litewarden://") && !uri.starts_with("wardtype://") {
        return None;
    }
    let parsed = Url::parse(uri).ok()?;
    let platform = parsed.host_str()?.to_ascii_lowercase();
    let raw_path = parsed.path().trim_start_matches('/');
    let mut value = url::form_urlencoded::parse(format!("v={raw_path}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw_path.to_string());

    let mut field = DesktopMatchField::Any;
    let mut is_regex = false;
    let mut sequence = None;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "field" => {
                field = match v.to_ascii_lowercase().as_str() {
                    "exe" => DesktopMatchField::Exe,
                    "title" => DesktopMatchField::Title,
                    _ => DesktopMatchField::Any,
                };
            }
            "exe" if value.is_empty() && !v.trim().is_empty() => {
                value = v.trim().to_string();
                field = DesktopMatchField::Exe;
            }
            "title" if value.is_empty() && !v.trim().is_empty() => {
                value = v.trim().to_string();
                field = DesktopMatchField::Title;
            }
            "match" => {
                is_regex = v.eq_ignore_ascii_case("regex");
            }
            "seq" if !v.is_empty() => {
                sequence = Some(v.into_owned());
            }
            _ => {}
        }
    }

    if value.is_empty() {
        return None;
    }

    Some(DesktopRule {
        platform,
        value,
        field,
        is_regex,
        sequence,
    })
}

/// 构造 `litewarden://` 桌面规则 URI
pub fn build_desktop_rule_uri(rule: &DesktopRule) -> String {
    let field_str = match rule.field {
        DesktopMatchField::Exe => "exe",
        DesktopMatchField::Title => "title",
        DesktopMatchField::Any => "",
    };
    let mut params: Vec<(&str, &str)> = Vec::new();
    if !field_str.is_empty() {
        params.push(("field", field_str));
    }
    if rule.is_regex {
        params.push(("match", "regex"));
    }
    if let Some(seq) = rule.sequence.as_deref() {
        if !seq.is_empty() {
            params.push(("seq", seq));
        }
    }

    let encoded_value = rule
        .value
        .replace('%', "%25")
        .replace('/', "%2F")
        .replace('?', "%3F")
        .replace('#', "%23")
        .replace('&', "%26");

    if params.is_empty() {
        format!("litewarden://{}/{}", rule.platform, encoded_value)
    } else {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        format!("litewarden://{}/{}?{}", rule.platform, encoded_value, query)
    }
}

fn rule_matches_window(rule: &DesktopRule, target: &TargetWindowInfo) -> Option<(u32, MatchReason)> {
    if rule.platform != "win" {
        return None;
    }

    let exe_lower = target.exe_name.to_ascii_lowercase();
    let title = target.title.as_str();

    if rule.is_regex {
        let re = RegexBuilder::new(&rule.value)
            .size_limit(64 * 1024)
            .case_insensitive(true)
            .build()
            .ok()?;

        let matched = match rule.field {
            DesktopMatchField::Exe => !target.is_browser && re.is_match(&exe_lower),
            DesktopMatchField::Title => !title.is_empty() && re.is_match(title),
            DesktopMatchField::Any => {
                (!target.is_browser && re.is_match(&exe_lower))
                    || (!title.is_empty() && re.is_match(title))
            }
        };
        return if matched {
            Some((600, MatchReason::RegexRule))
        } else {
            None
        };
    }

    let rule_lower = rule.value.to_ascii_lowercase();
    match rule.field {
        DesktopMatchField::Exe => {
            if !target.is_browser && !exe_lower.is_empty() && exe_lower == rule_lower {
                Some((800, MatchReason::ExactExe))
            } else {
                None
            }
        }
        DesktopMatchField::Title => {
            if !title.is_empty() && title.eq_ignore_ascii_case(&rule.value) {
                Some((700, MatchReason::ExactTitle))
            } else {
                None
            }
        }
        DesktopMatchField::Any => {
            if !target.is_browser && !exe_lower.is_empty() && exe_lower == rule_lower {
                Some((800, MatchReason::ExactExe))
            } else if !title.is_empty() && title.eq_ignore_ascii_case(&rule.value) {
                Some((700, MatchReason::ExactTitle))
            } else {
                None
            }
        }
    }
}

/// 剥离主流浏览器附加在窗口标题末尾的壳后缀（如 " - Google Chrome"、" - Microsoft Edge"）
pub fn strip_browser_title_suffix(title: &str) -> String {
    // 清理 Edge 标题中常见的零宽空格 (\u{200B})
    let mut cleaned = title.replace('\u{200b}', "").trim().to_string();

    const SUFFIXES: &[&str] = &[
        " - Google Chrome",
        " - Microsoft Edge",
        " — Mozilla Firefox",
        " - Mozilla Firefox",
        " - Brave",
        " - Vivaldi",
        " - Opera",
        " - Arc",
        " - Zen Browser",
        " - 360极速浏览器",
        " - 360安全浏览器",
        " - QQ浏览器",
        " - 搜狗高速浏览器",
    ];

    // 循环剥离一次壳名，以及可能紧跟在前面的多配置文件后缀（如 " - 个人"、" - Work"）
    for suffix in SUFFIXES {
        if let Some(pos) = cleaned
            .to_ascii_lowercase()
            .rfind(&suffix.to_ascii_lowercase())
        {
            if pos + suffix.len() == cleaned.len() {
                cleaned.truncate(pos);
                cleaned = cleaned.trim().to_string();
                break;
            }
        }
    }

    // 处理 Edge/Chrome 多账号后缀，如 "登录QQ邮箱 - 个人" 或 "登录QQ邮箱 - Profile 1"
    for profile_suffix in [" - 个人", " - 工作", " - InPrivate", " - 无痕模式", " - Guest"] {
        if let Some(stripped) = cleaned.strip_suffix(profile_suffix) {
            cleaned = stripped.trim().to_string();
            break;
        }
    }

    cleaned
}

/// 常见桌面软件中英文别名映射（零依赖轻量词典，提升跨语言匹配准确率）
fn app_aliases(stem: &str) -> &'static [&'static str] {
    match stem {
        "qq" | "qqnt" | "tim" => &["qq", "腾讯", "qq邮箱"],
        "wechat" | "weixin" => &["wechat", "weixin", "微信"],
        "dingtalk" => &["dingtalk", "钉钉"],
        "feishu" | "lark" => &["feishu", "lark", "飞书"],
        "steam" => &["steam"],
        "epicgameslauncher" => &["epic"],
        "githubdesktop" => &["github"],
        "bilibili" => &["bilibili", "哔哩哔哩", "b站"],
        "cloudmusic" => &["netease", "网易云", "163"],
        "baidunetdisk" => &["baidu", "百度"],
        "alidrive" | "adrive" => &["aliyun", "阿里云盘", "阿里"],
        "clash" | "clash-verge" | "mihomo" => &["clash"],
        "todesk" => &["todesk"],
        "sunloginclient" => &["sunlogin", "向日葵"],
        "navicat" => &["navicat"],
        "datagrip64" => &["jetbrains", "datagrip"],
        "idea64" | "pycharm64" | "webstorm64" => &["jetbrains"],
        "xmind" => &["xmind"],
        "notion" => &["notion"],
        "obsidian" => &["obsidian"],
        "telegram" => &["telegram"],
        "discord" => &["discord"],
        _ => &[],
    }
}

/// 词边界安全的子串匹配：ASCII 短词（如 "qq"、"jd"、"ea"）要求前后不是相邻的英文字母，防止把 "ea" 误命中 "search"
fn contains_token_safe(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.is_empty() {
        return false;
    }
    let is_short_ascii = needle.is_ascii() && needle.len() <= 3;
    if !is_short_ascii {
        return haystack.contains(needle);
    }

    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let left_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphabetic();
        let right_idx = pos + nlen;
        let right_ok = right_idx >= bytes.len() || !bytes[right_idx].is_ascii_alphabetic();
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// 从 URL 或邮箱中提取主品牌词（如 "https://mail.qq.com" -> "qq"，"123@qq.com" -> "qq"）
fn extract_domain_brand(input: &str) -> Option<String> {
    let host = if let Ok(parsed) = Url::parse(input) {
        parsed.host_str().map(|s| s.to_ascii_lowercase())
    } else if let Some((_, domain)) = input.rsplit_once('@') {
        Some(domain.trim().to_ascii_lowercase())
    } else {
        None
    }?;

    let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    // 处理 .com.cn / .co.jp / .org.cn 等二级公共后缀
    let brand = if parts.len() >= 3
        && matches!(
            (parts[parts.len() - 2], parts[parts.len() - 1]),
            ("com" | "co" | "org" | "net" | "gov" | "edu", "cn" | "jp" | "uk" | "hk" | "tw")
        ) {
        parts[parts.len() - 3]
    } else if parts.len() >= 2 {
        parts[parts.len() - 2]
    } else {
        parts[0]
    };

    if brand.len() >= 2 {
        Some(brand.to_string())
    } else {
        None
    }
}

/// 判断条目是否仅绑定了移动端 App 包名（androidapp:// 或 iosapp://），无网页域名也无桌面规则
pub fn is_mobile_app_only_cipher(cipher: &VaultCipher) -> bool {
    if cipher.uris.is_empty() || !cipher.desktop_rules.is_empty() {
        return false;
    }
    cipher.uris.iter().all(|u| {
        let lower = u.trim().to_ascii_lowercase();
        lower.starts_with("androidapp://") || lower.starts_with("iosapp://")
    })
}

#[derive(Debug, Clone)]
struct ParsedUrlInfo {
    /// 原始去空白字符串
    raw: String,
    /// 是否显式带有协议前缀（如 http:// 或 https://）
    has_scheme: bool,
    /// 规范化 URL（scheme+host 小写，仅根路径 `/` 时去掉末尾斜杠）
    normalized: String,
    /// 去掉协议前缀后的规范化文本（便于 Chrome 地址栏省略 https:// 时对比）
    without_scheme: String,
    /// 纯主机名（小写）
    host: String,
    /// 主机 + 非默认端口（如 `192.168.1.10:8080`、`localhost:3000`；默认端口 80/443 与省略端口等价）
    host_port: String,
    /// 主域名（IP 或 localhost 则等于 host）
    base_domain: String,
    /// 是否是 IP 地址或 localhost
    is_ip_or_localhost: bool,
}

pub fn is_non_web_uri(raw_url: &str) -> bool {
    let lower = raw_url.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("litewarden://")
        || lower.starts_with("wardtype://")
        || lower.starts_with("androidapp://")
        || lower.starts_with("iosapp://")
}

fn trim_root_trailing_slash(url_str: &str, parsed: &Url) -> String {
    if parsed.path() == "/" && parsed.query().is_none() && parsed.fragment().is_none() {
        url_str.trim_end_matches('/').to_string()
    } else {
        url_str.to_string()
    }
}

fn parse_url_info(raw_url: &str) -> Option<ParsedUrlInfo> {
    let trimmed = raw_url.trim();
    if is_non_web_uri(trimmed) {
        return None;
    }
    let has_scheme = trimmed.contains("://");
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    let host_port = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
    };

    let normalized = trim_root_trailing_slash(parsed.as_str(), &parsed);
    let without_scheme = normalized
        .split_once("://")
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_else(|| normalized.clone());

    let is_ip_or_localhost = host == "localhost"
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok();

    let base_domain = if is_ip_or_localhost {
        host.clone()
    } else {
        let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() < 2 {
            host.clone()
        } else if parts.len() >= 3
            && matches!(
                (parts[parts.len() - 2], parts[parts.len() - 1]),
                ("com" | "co" | "org" | "net" | "gov" | "edu", "cn" | "jp" | "uk" | "hk" | "tw")
            )
        {
            format!(
                "{}.{}.{}",
                parts[parts.len() - 3],
                parts[parts.len() - 2],
                parts[parts.len() - 1]
            )
        } else {
            format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
        }
    };

    Some(ParsedUrlInfo {
        raw: trimmed.to_string(),
        has_scheme,
        normalized,
        without_scheme,
        host,
        host_port,
        base_domain,
        is_ip_or_localhost,
    })
}

/// 规范化浏览器地址栏文本并提取 (host, base_domain)
pub fn extract_url_host_and_base(raw_url: &str) -> Option<(String, String)> {
    let info = parse_url_info(raw_url)?;
    Some((info.host, info.base_domain))
}

fn iter_cipher_uri_entries(cipher: &VaultCipher) -> Vec<(&str, Option<u8>)> {
    if !cipher.uri_entries.is_empty() {
        cipher
            .uri_entries
            .iter()
            .map(|e| (e.uri.as_str(), e.match_type))
            .collect()
    } else {
        cipher.uris.iter().map(|u| (u.as_str(), None)).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PopupPortMatch {
    Same,
    Different,
}

/// 仅默认和主域名规则允许同一 HTTPS 主机跨端口。优先采用条目中同端口的 URI。
pub fn browser_popup_match(cipher: &VaultCipher, page: &Url) -> Option<PopupPortMatch> {
    if cipher.deleted || cipher.cipher_type != 1 || page.scheme() != "https"
        || !page.username().is_empty() || page.password().is_some()
    {
        return None;
    }
    let mut fallback = None;
    for (raw, rule) in iter_cipher_uri_entries(cipher) {
        let Ok(saved) = Url::parse(raw.trim()) else { continue };
        if saved.scheme() != "https" || saved.host() != page.host()
            || !saved.username().is_empty() || saved.password().is_some()
        {
            continue;
        }
        if saved.port() != page.port() {
            if matches!(rule, None | Some(0)) {
                fallback = Some(PopupPortMatch::Different);
            }
            continue;
        }
        let allowed = match rule {
            None | Some(0 | 1) => true,
            Some(2) => page.as_str().starts_with(saved.as_str()),
            Some(3) => page == &saved,
            _ => false,
        };
        if allowed {
            return Some(PopupPortMatch::Same);
        }
    }
    fallback
}

pub fn matches_browser_popup(cipher: &VaultCipher, page: &Url) -> bool {
    browser_popup_match(cipher, page).is_some()
}

/// 若条目包含网页 URI 且全部设置了严格/禁止匹配（非默认/主域名），在浏览器已读到 URL 却未命中时不再做模糊启发式推荐
fn has_only_strict_web_uris(cipher: &VaultCipher) -> bool {
    let mut web_count = 0usize;
    let mut strict_count = 0usize;
    for (uri, match_type) in iter_cipher_uri_entries(cipher) {
        if is_non_web_uri(uri) {
            continue;
        }
        web_count += 1;
        if matches!(match_type, Some(1 | 2 | 3 | 4 | 5)) {
            strict_count += 1;
        }
    }
    web_count > 0 && web_count == strict_count
}

fn starts_with_url_match(entry: &ParsedUrlInfo, target: &ParsedUrlInfo) -> bool {
    if entry.has_scheme && target.has_scheme {
        target.normalized.starts_with(&entry.normalized)
    } else {
        target.without_scheme.starts_with(&entry.without_scheme)
    }
}

fn exact_url_match(entry: &ParsedUrlInfo, target: &ParsedUrlInfo) -> bool {
    if entry.has_scheme && target.has_scheme {
        target.normalized == entry.normalized
    } else {
        target.without_scheme == entry.without_scheme
    }
}

/// 浏览器真实网址（UI Automation 读取）按 Bitwarden UriMatchType 精准匹配：
/// - None / 0: 主域名（默认，同主机同端口优先于同主机异端口与主域名）
/// - 1: 域（Host，主机名 + 端口必须完全一致，适合 NAS/内网多端口/localhost）
/// - 2: 匹配开头（StartsWith）
/// - 3: 完全匹配（Exact）
/// - 4: 正则表达式（RegularExpression）
/// - 5: 从不（Never）
fn match_browser_url_against_cipher(cipher: &VaultCipher, browser_url: &str) -> Option<u32> {
    let target = parse_url_info(browser_url)?;
    let mut best = 0u32;

    for (raw_uri, match_type) in iter_cipher_uri_entries(cipher) {
        let trimmed = raw_uri.trim();
        if is_non_web_uri(trimmed) {
            continue;
        }

        match match_type {
            Some(5) => {
                // 从不（Never）：跳过
                continue;
            }
            Some(4) => {
                // 正则表达式（RegularExpression）
                if let Ok(re) = RegexBuilder::new(trimmed).case_insensitive(true).build() {
                    if re.is_match(&target.raw)
                        || re.is_match(&target.normalized)
                        || re.is_match(&target.without_scheme)
                    {
                        best = best.max(970);
                    }
                }
            }
            Some(3) => {
                // 完全匹配（Exact）
                if let Some(entry) = parse_url_info(trimmed) {
                    if exact_url_match(&entry, &target) {
                        best = best.max(990);
                    }
                } else if target.raw.eq_ignore_ascii_case(trimmed) {
                    best = best.max(990);
                }
            }
            Some(2) => {
                // 匹配开头（StartsWith）
                if let Some(entry) = parse_url_info(trimmed) {
                    if starts_with_url_match(&entry, &target) {
                        best = best.max(975);
                    }
                } else if target
                    .raw
                    .to_ascii_lowercase()
                    .starts_with(&trimmed.to_ascii_lowercase())
                {
                    best = best.max(975);
                }
            }
            Some(1) => {
                // 域（Host）：主机名 + 端口完全一致
                if let Some(entry) = parse_url_info(trimmed) {
                    if entry.host_port == target.host_port {
                        best = best.max(980);
                    }
                }
            }
            _ => {
                // 默认（None）或主域名（Some(0)）
                if let Some(entry) = parse_url_info(trimmed) {
                    if entry.host_port == target.host_port {
                        best = best.max(960);
                    } else if entry.host == target.host {
                        best = best.max(930);
                    } else if !entry.is_ip_or_localhost
                        && (target.host.ends_with(&format!(".{}", entry.host))
                            || entry.host.ends_with(&format!(".{}", target.host)))
                    {
                        best = best.max(910);
                    } else if !entry.is_ip_or_localhost && entry.base_domain == target.base_domain {
                        // 仅共享根域名但属于不同独立子域名（如 registry.dev.example.test vs portal.dev.example.test）：
                        // 降权为弱参考，避免公司内网多套系统全部挤占“域名匹配”推荐位
                        best = best.max(420);
                    }
                }
            }
        }
    }

    if best > 0 { Some(best) } else { None }
}

fn title_score(title: &str, name: &str, brands: &[String], browser: bool) -> u32 {
    if title.is_empty() {
        return 0;
    }
    if name.chars().count() >= 2 {
        if title == name {
            return 480;
        }
        if contains_token_safe(title, name) {
            return 380;
        }
        if !browser && title.chars().count() >= 2 && contains_token_safe(name, title) {
            return 350;
        }
    }
    if brands.iter().any(|brand| contains_token_safe(title, brand)) { 320 } else { 0 }
}

/// 标题仅用于推荐排序，不作为网页来源。只对默认或主域名规则的 HTTPS 登录条目启用。
pub fn popup_title_score(cipher: &VaultCipher, clean_title_lower: &str) -> Option<u32> {
    if clean_title_lower.is_empty() || cipher.deleted || cipher.cipher_type != 1 {
        return None;
    }
    let mut has_site = false;
    let mut brands = Vec::new();
    for (raw, rule) in iter_cipher_uri_entries(cipher) {
        let raw = raw.trim();
        if is_non_web_uri(raw) {
            continue;
        }
        // 混合规则也不能用标题绕过用户设置的严格或禁止匹配。
        if !matches!(rule, None | Some(0)) {
            return None;
        }
        let Ok(url) = Url::parse(raw) else { continue };
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            continue;
        }
        has_site = true;
        if url.domain().is_some_and(|d| d.contains('.'))
            && let Some(brand) = extract_domain_brand(raw)
        {
            brands.push(brand);
        }
    }
    let score = title_score(clean_title_lower, &cipher.name.trim().to_ascii_lowercase(), &brands, true);
    (has_site && score > 0).then_some(score)
}

/// 启发式智能匹配：融合进程名、PE 产品名/描述、中英文别名、清洗后的窗口标题、URI 主域名与账号邮箱域名
fn heuristic_match(cipher: &VaultCipher, target: &TargetWindowInfo) -> Option<u32> {
    let effective_title = if target.is_browser {
        strip_browser_title_suffix(&target.title)
    } else {
        target.title.clone()
    };
    let title_lower = effective_title.to_ascii_lowercase();

    let exe_stem = target
        .exe_name
        .strip_suffix(".exe")
        .or_else(|| target.exe_name.strip_suffix(".EXE"))
        .unwrap_or(&target.exe_name)
        .to_ascii_lowercase();

    let name_lower = cipher.name.trim().to_ascii_lowercase();
    let name_chars = name_lower.chars().count();

    // 收集该条目的品牌特征词（URI 主域名 + 邮箱域名；跳过“从不”与桌面规则）
    let mut uri_brands: Vec<String> = Vec::new();
    for (uri, match_type) in iter_cipher_uri_entries(cipher) {
        if is_non_web_uri(uri) || match_type == Some(5) {
            continue;
        }
        if let Some(info) = parse_url_info(uri) {
            if info.is_ip_or_localhost {
                continue;
            }
        }
        if let Some(b) = extract_domain_brand(uri) {
            if !uri_brands.contains(&b) {
                uri_brands.push(b);
            }
        }
    }
    let email_brand = cipher.username.as_deref().and_then(extract_domain_brand);

    let mut best = 0u32;

    // 1. 非浏览器桌面程序：进程名 + PE 产品元数据（ProductName/FileDescription）+ 中英文别名
    if !target.is_browser {
        let mut keywords: Vec<String> = Vec::new();
        if exe_stem.len() >= 2 {
            keywords.push(exe_stem.clone());
            for alias in app_aliases(&exe_stem) {
                if !keywords.iter().any(|k| k == alias) {
                    keywords.push((*alias).to_string());
                }
            }
        }

        // 从 Windows PE 版本元数据拆出有效产品词（跳过通用无意义词）
        const STOP_WORDS: &[&str] = &[
            "client", "app", "application", "desktop", "windows", "win32", "win64", "launcher",
            "bootstrapper", "inc", "corp", "ltd", "llc", "co", "for", "the", "and", "of",
            "software", "system", "runtime", "host", "service", "helper", "update", "updater",
        ];
        for meta_field in [
            target.product_name.as_deref(),
            target.file_description.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = meta_field.trim().to_ascii_lowercase();
            if trimmed.chars().count() >= 2 && !keywords.contains(&trimmed) {
                keywords.push(trimmed.clone());
            }
            for token in trimmed.split(|c: char| !c.is_alphanumeric() && c <= '\u{7f}') {
                let t = token.trim();
                let chars = t.chars().count();
                if chars >= 2
                    && !STOP_WORDS.contains(&t)
                    && !keywords.iter().any(|k| k == t)
                {
                    keywords.push(t.to_string());
                }
            }
        }

        for kw in &keywords {
            if !name_lower.is_empty() {
                if name_lower == *kw {
                    best = best.max(520);
                } else if contains_token_safe(&name_lower, kw)
                    || (name_chars >= 2 && contains_token_safe(kw, &name_lower))
                {
                    best = best.max(460);
                }
            }
            if uri_brands.iter().any(|b| b == kw) {
                best = best.max(480);
            }
            if email_brand.as_deref() == Some(kw.as_str()) {
                best = best.max(410);
            }
        }
    }

    best = best.max(title_score(&title_lower, &name_lower, &uri_brands, target.is_browser));

    if best > 0 { Some(best) } else { None }
}

/// 按当前目标窗口、真实网址域名、本地记忆绑定与历史使用自动学习对全部有效登录条目进行排序
pub fn rank_ciphers_for_window(
    ciphers: &[VaultCipher],
    target: Option<&TargetWindowInfo>,
    remembered_cipher_ids: &[String],
    usage_scores: &HashMap<String, u32>,
) -> Vec<RankedCandidate> {
    let mut ranked: Vec<(u32, bool, bool, String, RankedCandidate)> = Vec::new();

    for cipher in ciphers {
        if cipher.deleted || cipher.cipher_type != 1 {
            continue;
        }

        let mobile_only = is_mobile_app_only_cipher(cipher);
        let mut best_score = 0u32;
        let mut best_reason: Option<MatchReason> = None;
        let mut best_seq: Option<String> = None;

        if let Some(win) = target {
            if !win.is_browser && remembered_cipher_ids.iter().any(|id| id == &cipher.id) {
                best_score = 1000;
                best_reason = Some(MatchReason::Remembered);
            }

            // 浏览器免扩展真实网址精确域名匹配（优先级极高；仅同根异子域降级为弱智能推荐）
            if win.is_browser {
                if let Some(url) = win.browser_url.as_deref() {
                    if let Some(d_score) = match_browser_url_against_cipher(cipher, url) {
                        if d_score > best_score {
                            best_score = d_score;
                            best_reason = Some(if d_score >= 900 {
                                MatchReason::DomainMatch
                            } else {
                                MatchReason::SmartGuess
                            });
                        }
                    }
                }
            }

            let embedded = win.is_browser && !is_browser_executable(&win.exe_name);
            for rule in cipher.desktop_rules.iter().filter(|_| !embedded) {
                if let Some((score, reason)) = rule_matches_window(rule, win) {
                    if score > best_score {
                        best_score = score;
                        best_reason = Some(reason);
                        best_seq = rule.sequence.clone();
                    } else if best_seq.is_none() && rule.sequence.is_some() {
                        best_seq = rule.sequence.clone();
                    }
                }
            }

            // 浏览器场景下：
            // 1. 纯手机 App 条目不主动推为网站推荐；
            // 2. 已读到真实网址且该条目全部网页 URI 均配置了严格/禁止匹配规则（如“域（含端口）”“完全匹配”“从不”）却未命中时，
            //    不再用模糊标题/名称启发式误推（避免同 IP 不同端口服务互相串号）
            let blocked_by_strict_uri = win.is_browser
                && win.browser_url.is_some()
                && best_score == 0
                && has_only_strict_web_uris(cipher);
            let allow_browser_soft_recommend =
                !(win.is_browser && mobile_only) && !blocked_by_strict_uri;

            if allow_browser_soft_recommend && !embedded {
                if let Some(&u_score) = usage_scores.get(&cipher.id) {
                    if u_score >= 600 && u_score > best_score {
                        best_score = u_score;
                        best_reason = Some(MatchReason::RecentUsed);
                    }
                }

                if best_score < 600 {
                    if let Some(h_score) = heuristic_match(cipher, win) {
                        if h_score > best_score {
                            best_score = h_score;
                            best_reason = Some(MatchReason::SmartGuess);
                        }
                    }
                }
            }
        }

        let candidate = RankedCandidate {
            cipher_id: cipher.id.clone(),
            reason: best_reason,
            matched_sequence: best_seq,
            score: best_score,
        };
        ranked.push((
            best_score,
            cipher.favorite,
            !mobile_only,
            cipher.name.to_lowercase(),
            candidate,
        ));
    }

    // 若浏览器当前已有精确/父子域匹配或最近使用命中，过滤掉仅“同根域名但不同独立子域名”的弱推荐噪音
    if target.map(|t| t.is_browser).unwrap_or(false) {
        let has_strong_browser_hit = ranked.iter().any(|(score, _, _, _, c)| {
            *score >= 900 || c.reason == Some(MatchReason::RecentUsed)
        });
        if has_strong_browser_hit {
            for item in &mut ranked {
                if item.0 > 0 && item.0 < 500 && item.4.reason == Some(MatchReason::SmartGuess) {
                    item.0 = 0;
                    item.4.score = 0;
                    item.4.reason = None;
                }
            }
        }
    }

    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    ranked.into_iter().map(|(_, _, _, _, c)| c).collect()
}

/// 将 Auto-Type 模板序列解析为具体按键指令步骤
/// 支持 `{USERNAME}`、`{PASSWORD}`、`{TOTP}`、`{FIELD:字段名}`、`{TAB}`、`{SHIFT+TAB}`、`{ENTER}`、`{DELAY 500}`
pub fn compile_autotype_sequence(
    template: &str,
    username: Option<&str>,
    password: Option<&str>,
    totp: Option<&str>,
    fields: &HashMap<String, String>,
) -> Vec<AutoTypeStep> {
    let mut steps = Vec::new();
    let mut rest = template;

    while !rest.is_empty() {
        if let Some(open_idx) = rest.find('{') {
            if open_idx > 0 {
                steps.push(AutoTypeStep::Text(rest[..open_idx].to_string()));
            }
            let after_open = &rest[open_idx + 1..];
            if let Some(close_idx) = after_open.find('}') {
                let token = after_open[..close_idx].trim();
                let upper = token.to_ascii_uppercase();
                if upper == "USERNAME" {
                    if let Some(u) = username {
                        if !u.is_empty() {
                            steps.push(AutoTypeStep::Text(u.to_string()));
                        }
                    }
                } else if upper == "PASSWORD" {
                    if let Some(p) = password {
                        if !p.is_empty() {
                            steps.push(AutoTypeStep::Text(p.to_string()));
                        }
                    }
                } else if upper == "TOTP" {
                    if let Some(t) = totp {
                        if !t.is_empty() {
                            steps.push(AutoTypeStep::Text(t.to_string()));
                        }
                    }
                } else if upper == "TAB" {
                    steps.push(AutoTypeStep::Tab);
                } else if upper == "SHIFT+TAB" || upper == "STAB" {
                    steps.push(AutoTypeStep::ShiftTab);
                } else if upper == "ENTER" || upper == "RETURN" {
                    steps.push(AutoTypeStep::Enter);
                } else if let Some(delay_arg) = upper.strip_prefix("DELAY ") {
                    if let Ok(ms) = delay_arg.trim().parse::<u64>() {
                        steps.push(AutoTypeStep::DelayMs(ms.min(5000)));
                    }
                } else if let Some(field_name) = token
                    .strip_prefix("FIELD:")
                    .or_else(|| token.strip_prefix("field:"))
                {
                    let key = field_name.trim().to_ascii_lowercase();
                    if let Some((_, val)) = fields
                        .iter()
                        .find(|(k, _)| k.trim().to_ascii_lowercase() == key)
                    {
                        if !val.is_empty() {
                            steps.push(AutoTypeStep::Text(val.clone()));
                        }
                    }
                } else {
                    // 未识别标记按字面文本保留
                    steps.push(AutoTypeStep::Text(format!("{{{token}}}")));
                }
                rest = &after_open[close_idx + 1..];
            } else {
                steps.push(AutoTypeStep::Text(rest[open_idx..].to_string()));
                break;
            }
        } else {
            steps.push(AutoTypeStep::Text(rest.to_string()));
            break;
        }
    }

    steps
}
