import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ChevronRight, CircleHelp } from "lucide-react";
import { Button } from "@/components/ui/button";

const switches = {
  exposure: "允许手动检查泄露密码",
  aliases: "允许 DuckDuckGo 邮箱别名",
  updates: "允许 GitHub 更新检查和下载",
  history: "在内存中保留联网记录",
};
const hints: Record<keyof typeof switches, string> = {
  exposure: "手动查询密码是否泄露，只发送密码哈希的前 5 位。关闭后无法联网查询。",
  aliases: "通过 DuckDuckGo 生成邮箱别名。关闭后无法在应用内申请新别名，已有别名仍可转发邮件。",
  updates: "通过 GitHub 检查和下载新版本。关闭后仍可在浏览器中手动下载。",
  history: "仅在内存中保留最近 100 次请求。关闭会立即清空记录并停止记录，不影响联网。",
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

export function useNetworkSettings(active: boolean) {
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
  useEffect(() => {
    if (active) void load();
    else setData(undefined);
    return () => { sequence.current++; };
  }, [active]);
  return { data, busy, error, load };
}

type NetworkState = ReturnType<typeof useNetworkSettings>;

export function NetworkPanel({ network, onOpen }: {
  network: NetworkState;
  onOpen: (trigger: HTMLButtonElement) => void;
}) {
  const { data, busy, error, load } = network;
  const [hint, setHint] = useState<{ key: keyof Permissions; above: boolean } | null>(null);
  function showHint(key: keyof Permissions, button: HTMLButtonElement) {
    const bounds = button.closest(".lw-settings")?.getBoundingClientRect();
    setHint({ key, above: (bounds?.bottom ?? window.innerHeight) - button.getBoundingClientRect().bottom < 120 });
  }
  return (
    <section aria-label="联网权限" className="space-y-2 border-t border-border p-4">
      <h4 className="text-sm font-semibold text-fg">联网权限</h4>
      <p>关闭权限只拦截对应功能的新请求，不影响登录、同步或在浏览器打开链接。</p>
      {error && <div role="alert" className="flex items-center justify-between gap-2 text-danger">
        {error}
        <Button size="sm" variant="outline" disabled={busy} onClick={() => void load()}>重试</Button>
      </div>}
      {data && <>
        <div className="divide-y divide-border">
          {(Object.keys(switches) as (keyof Permissions)[]).map(key => (
            <div key={key} className="relative flex items-center gap-1 py-2 text-[13px] text-fg">
              <label htmlFor={`network-${key}`} className="cursor-pointer">{switches[key]}</label>
              <button type="button" aria-label={`${switches[key]}的说明`} aria-describedby={`hint-${key}`}
                className="shrink-0 cursor-help rounded p-0.5 text-fg-subtle hover:text-primary focus-visible:text-primary"
                onMouseEnter={e => showHint(key, e.currentTarget)} onMouseLeave={() => setHint(null)}
                onFocus={e => showHint(key, e.currentTarget)} onBlur={() => setHint(null)}
                onKeyDown={e => {
                  if (e.key === "Escape" && hint) {
                    e.stopPropagation();
                    setHint(null);
                  }
                }}>
                <CircleHelp size={15} aria-hidden="true" />
              </button>
              <span id={`hint-${key}`} role="tooltip" hidden={hint?.key !== key}
                className={`pointer-events-none absolute left-0 z-10 w-80 max-w-full rounded-lg border border-border bg-surface px-3 py-2 text-xs leading-5 text-fg shadow-lg ${hint?.above ? "bottom-full" : "top-full"}`}>
                {hints[key]}
              </span>
              <input id={`network-${key}`} className="ml-auto" type="checkbox" role="switch" disabled={busy} checked={data.permissions[key]}
                onChange={e => void load({ ...data.permissions, [key]: e.target.checked })} />
            </div>
          ))}
        </div>
        <button type="button" disabled={busy} onClick={e => onOpen(e.currentTarget)}
          className="flex w-full items-center gap-2 rounded-lg bg-surface-muted px-3 py-2.5 hover:bg-primary-soft">
          <span className="flex-1 text-left text-[13px] font-medium text-fg">本机联网记录</span>
          {data.permissions.history ? data.events.length + " 条" : "已关闭"}
          <ChevronRight size={16} />
        </button>
      </>}
    </section>
  );
}

export function NetworkRecords({ network }: { network: NetworkState }) {
  const { data, busy, error } = network;
  return <>
    {error && <p role="alert" className="px-4 py-3 text-danger">{error}</p>}
    {!busy && !error && !data?.events.length && (
      <p className="px-4 py-8 text-center text-fg-muted">{data?.permissions.history ? "暂无联网记录" : "联网记录已关闭"}</p>
    )}
    {data?.events.map((event, i) => (
      <div key={i} className="grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 border-t border-border px-4 py-3 @min-[600px]/history:grid-cols-[8rem_1fr_auto_auto]">
        <span className="font-medium">{purposes[event.purpose]}</span>
        <span className="col-span-2 row-start-2 break-all font-mono text-xs text-fg-muted @min-[600px]/history:col-span-1 @min-[600px]/history:row-start-auto">{event.host}</span>
        <span className={event.allowed ? "text-xs text-success" : "text-xs text-danger"}>{event.allowed ? "已放行" : "已拦截"}</span>
        <time className="col-span-2 text-xs tabular-nums text-fg-muted @min-[600px]/history:col-span-1">
          {new Date(event.time).toLocaleString("zh-CN", { hour12: false })}
        </time>
      </div>
    ))}
  </>;
}
