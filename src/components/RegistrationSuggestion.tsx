import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Check, KeyRound, Minus, Plus, RefreshCw, SlidersHorizontal, X } from "lucide-react";
import { loadSavedPrefs } from "@/lib/generatorPrefs";
import type { PasswordOptions } from "@/lib/tauri";

const pools = [
  ["uppercase", "A-Z"], ["lowercase", "a-z"], ["digits", "0-9"], ["symbols", "#$%"],
] as const;

function defaults(): PasswordOptions {
  const saved = loadSavedPrefs().password;
  const length = Math.min(128, Math.max(8, Math.round(Number(saved.length) || 18)));
  return pools.some(([key]) => saved[key]) ? { ...saved, length } : { ...saved, length, lowercase: true, digits: true };
}

interface Props {
  id: number;
  mode: string;
  site: string;
  paired: boolean;
  changing: boolean;
  generation: number;
}

export function RegistrationSuggestion({ id, mode, site, paired, changing, generation }: Props) {
  const [options, setOptions] = useState(defaults);
  const [open, setOpen] = useState(false);
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState(false);
  function send(action: string, opts?: PasswordOptions, settings = false) {
    void invoke("popup_action", { id, action, options: opts, index: settings ? 1 : 0 }).catch(() => setError(true));
  }
  useEffect(() => {
    if (mode !== "register") return;
    setError(false);
    send("generate", options, open);
  }, [id, mode, options, open, revision]);

  const close = <button title="关闭" aria-label="关闭" className="shrink-0 rounded-md p-1.5 text-fg-muted hover:bg-surface-hover" onClick={() => send("close")}><X className="size-4" /></button>;
  if (mode !== "register") {
    return <div className="flex h-full flex-col justify-center gap-1 px-3">
      <div className="flex items-center justify-between gap-1">
        <bdi className="truncate font-medium" title={site}>{site}</bdi>{close}
      </div>
      <div className="flex items-center justify-between gap-2">
        <span className={mode === "registered" ? "text-success" : "text-amber"}>
          {mode === "registered" ? "已填入，待保存" : mode === "partial" ? "未填完整，请重填" : "未填入，已留草稿"}
        </span>
        <button className="shrink-0 rounded-lg bg-primary px-2.5 py-1.5 text-primary-fg" onClick={() => send("review")}>{changing ? "核对并更新" : "保存登录信息"}</button>
      </div>
      <div className="flex gap-3 text-xs text-primary-hover">
        <button onClick={() => send("apply-signup")}>{paired ? "重新填入两格" : "重新填入"}</button>
        <button onClick={() => send("renew-signup")}>换一个密码</button>
      </div>
      <span className="truncate text-[10px] text-fg-muted">{changing ? "请在网站改密成功后再更新密码库" : "快捷浮窗可找回 · 锁库后清除"}</span>
    </div>;
  }

  return <>
    <div className="flex h-8 shrink-0 items-center gap-1 pl-3 pr-1">
      <bdi className="min-w-0 flex-1 truncate text-[11px] text-fg-muted" title={site}>{site}</bdi>
      {!changing && <button className="rounded px-1.5 py-1 text-[11px] text-primary-hover hover:bg-surface-hover" onClick={() => send("manual-save")}>手动保存</button>}
      <button title="重新生成" aria-label="重新生成" className="rounded-md p-1.5 hover:bg-surface-hover" onClick={() => setRevision((v) => v + 1)}>
        <RefreshCw key={generation} className="size-3.5 animate-[spin_300ms_ease-out_1]" />
      </button>
      <button title="密码选项" aria-label="密码选项" aria-expanded={open} className="rounded-md p-1.5 hover:bg-surface-hover aria-expanded:bg-primary-soft" onClick={() => setOpen(!open)}>
        <SlidersHorizontal className="size-3.5" />
      </button>
      {close}
    </div>
    <button disabled={!generation || error} onClick={() => send("apply-signup")}
      className="mx-1.5 flex h-[46px] shrink-0 items-center gap-2 rounded-lg bg-primary-soft px-2 text-left hover:bg-surface-hover disabled:opacity-60">
      <KeyRound className="size-5 shrink-0 text-primary-hover" />
      <span className="min-w-0">
        <span className="block truncate text-[13px] font-semibold">{error ? "生成失败，请重试" : changing ? "生成并填入新密码" : "使用建议的密码"}</span>
        <span className="block truncate text-[11px] text-fg-muted">{options.length} 位 · {paired ? "同时填入确认密码" : "填入并创建草稿"}</span>
      </span>
    </button>
    {open && <div className="mt-2 space-y-2 border-t px-3 pt-2">
      <div className="flex items-center justify-between">
        <span>密码长度</span>
        <div className="flex items-center gap-2">
          <button aria-label="减少长度" className="rounded bg-surface-muted p-1.5" disabled={options.length <= 8} onClick={() => setOptions({ ...options, length: options.length - 1 })}><Minus className="size-3" /></button>
          <span className="w-6 text-center tabular-nums">{options.length}</span>
          <button aria-label="增加长度" className="rounded bg-surface-muted p-1.5" disabled={options.length >= 128} onClick={() => setOptions({ ...options, length: options.length + 1 })}><Plus className="size-3" /></button>
        </div>
      </div>
      <div className="grid grid-cols-4 gap-1">
        {pools.map(([key, label]) => <button key={key} aria-pressed={options[key]}
          className="flex items-center justify-center gap-0.5 rounded-md bg-surface-muted py-1.5 text-[11px] aria-pressed:bg-primary-soft aria-pressed:text-primary-hover"
          disabled={options[key] && pools.filter(([k]) => options[k]).length === 1}
          onClick={() => setOptions({ ...options, [key]: !options[key] })}>
          {options[key] && <Check className="size-3" />}{label}
        </button>)}
      </div>
    </div>}
  </>;
}
