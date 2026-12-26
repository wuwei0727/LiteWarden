import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Button } from "@/components/ui/button";

const switches = {
  exposure: "允许手动检查泄露密码",
  aliases: "允许 DuckDuckGo 邮箱别名",
  updates: "允许 GitHub 更新检查和下载",
  history: "在内存中保留联网记录",
};
const purposes = {
  login: "登录与认证", sync: "密码库同步", vault: "条目与分组",
  exposure: "泄露检查", aliases: "邮箱别名", updates: "检查更新", download: "下载更新",
};
type Permissions = Record<keyof typeof switches, boolean>;
type Network = {
  permissions: Permissions;
  events: { time: number; host: string; purpose: keyof typeof purposes; allowed: boolean }[];
};

export function NetworkPanel() {
  const [data, setData] = useState<Network>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const sequence = useRef(0);
  async function load(change: Permissions | null = null, clear = false) {
    const id = ++sequence.current;
    setBusy(true);
    setError("");
    try {
      const result = await invoke<Network>("network_settings", { change, clear });
      if (id === sequence.current) setData(result);
    } catch {
      if (id === sequence.current) setError("无法读取或保存联网设置，请刷新后重试。");
    } finally {
      if (id === sequence.current) setBusy(false);
    }
  }
  useEffect(() => { void load(); }, []);
  return (
    <section aria-label="联网权限" className="space-y-3 border-t border-border p-4">
      <div className="flex items-center justify-between gap-2">
        <h4 className="text-sm font-semibold text-fg">联网权限</h4>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void load()}>刷新记录</Button>
      </div>
      <p>以下功能仅在使用时联网。关闭权限会拦截新请求，不影响密码库登录、同步或在外部浏览器打开链接。</p>
      {error && <p role="alert" className="text-danger">{error}</p>}
      {data && <>
        <div className="divide-y divide-border">
          {(Object.keys(switches) as (keyof Permissions)[]).map(key => (
            <label key={key} className="flex items-center justify-between gap-3 py-2 text-fg">
              {switches[key]}
              <input type="checkbox" role="switch" disabled={busy} checked={data.permissions[key]}
                onChange={e => void load({ ...data.permissions, [key]: e.target.checked })} />
            </label>
          ))}
        </div>
        <div className="flex items-center justify-between gap-2">
          <h4 className="font-medium text-fg">本机联网记录 · {data.events.length} 条</h4>
          <Button variant="outline" size="sm" disabled={busy || !data.events.length} onClick={() => void load(null, true)}>清空记录</Button>
        </div>
        <p>仅记录本进程最近 100 次请求尝试。放行不代表请求成功。关闭记录、退出账号或结束进程时清空。分享截图前请遮挡自建服务器域名。</p>
        <div className="max-h-64 divide-y divide-border overflow-y-auto rounded-lg border border-border">
          {!data.events.length && <p className="p-3 text-center">{data.permissions.history ? "暂无联网记录" : "联网记录已关闭"}</p>}
          {data.events.map((event, i) => (
            <div key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
              <time className="tabular-nums">{new Date(event.time).toLocaleString("zh-CN", { hour12: false })}</time>
              <span className="w-20 text-fg">{purposes[event.purpose]}</span>
              <span className="min-w-[min(100%,10rem)] flex-1 break-all font-mono">{event.host}</span>
              <span className={event.allowed ? "text-success" : "text-danger"}>{event.allowed ? "已放行" : "已拦截"}</span>
            </div>
          ))}
        </div>
      </>}
    </section>
  );
}
