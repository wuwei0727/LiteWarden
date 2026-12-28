import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { invoke } from "@tauri-apps/api/core";
import { CircleAlert, CircleCheck, Globe, PencilLine, RotateCcw, Save, Eye, EyeOff, Check, KeyRound, Minus, Plus, RefreshCw, SlidersHorizontal, X } from "lucide-react";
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
  expanded: boolean;
  generation: number;
}

export function RegistrationSuggestion({ id, mode, site, paired, changing, expanded, generation }: Props) {
  const [options, setOptions] = useState(defaults);
  const [open, setOpen] = useState(false);
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [beforeRenew, setBeforeRenew] = useState<number>();
  function send(action: string, opts?: PasswordOptions, settings = false) {
    void invoke("popup_action", { id, action, options: opts, index: settings ? 1 : 0 }).catch(() => setError(true));
  }
  useEffect(() => {
    if (mode !== "register" || expanded) return;
    setError(false);
    send("generate", options, open);
  }, [id, mode, options, open, expanded]);

  const [preview, setPreview] = useState("");
  useEffect(() => {
    setPreview("");
    if (mode !== "register" || expanded) return;
    let active = true;
    const subscription = listen<[number, number, string]>("signup-preview", ({ payload: [panel, version, value] }) => {
      if (active && panel === id && version === generation) setPreview(value);
    }, { target: "autofill-popup" });
    return () => {
      active = false;
      void subscription.then(off => off());
    };
  }, [id, generation, mode, expanded]);
  useEffect(() => {
    if (!preview) return;
    const timer = window.setTimeout(() => setPreview(""), 10000);
    return () => window.clearTimeout(timer);
  }, [preview]);

  const close = <button title="关闭" aria-label="关闭" className="shrink-0 rounded-md p-1.5 text-fg-muted hover:bg-surface-hover" onClick={() => send("close")}><X className="size-4" /></button>;
  if (expanded && mode === "register") {
    return <form className="flex min-h-0 flex-1 flex-col justify-between gap-1.5 overflow-y-auto p-3" autoComplete="off"
      onKeyDown={e => {
        if (e.key === "Escape" && !e.nativeEvent.isComposing) {
          e.preventDefault();
          send("close");
        }
      }}
      onSubmit={e => {
        e.preventDefault();
        if (busy) return;
        const input = e.currentTarget.elements.namedItem("secret") as HTMLInputElement;
        if (!input.value) return;
        setBusy(true);
        void invoke("popup_action", { id, action: "apply-signup", password: input.value })
          .catch(() => { setError(true); setBusy(false); });
        input.value = "";
      }}>
      <div className="flex items-center justify-between gap-2">
        <strong className="shrink-0">自定义密码</strong>
        <bdi className="truncate text-fg-muted" title={site}>{site}</bdi>
        <button type="button" aria-label="关闭" onClick={() => send("close")}><X className="size-4" /></button>
      </div>
      <div className="relative">
        <input autoFocus required name="secret" aria-label="新密码" autoComplete="new-password" spellCheck={false}
          className="h-10 w-full rounded-lg border bg-surface-muted pl-3 pr-10 text-sm outline-none focus:border-primary"
          type={visible ? "text" : "password"} maxLength={1024} placeholder="输入或粘贴新密码" />
        <button type="button" className="absolute inset-y-0 right-0 px-3" aria-label={visible ? "隐藏密码" : "显示密码"} onClick={() => setVisible(!visible)}>
          {visible ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
        </button>
      </div>
      <p className="text-fg-muted">{error ? "操作失败，请重新输入" : "填入后保留草稿，确认后才写入密码库"}</p>
      <div className="flex items-center justify-end gap-4">
        <button type="button" disabled={busy} onClick={() => send("collapse")}>返回</button>
        <button disabled={busy} className="rounded-lg bg-primary px-4 py-2 font-semibold text-primary-fg">{busy ? "正在填入…" : paired ? "填入两格" : "填入密码"}</button>
      </div>
    </form>;
  }
  if (mode === "resume") return <>
    <header className="flex h-9 items-center gap-2 px-3 text-fg-muted">
      <Globe className="size-4" /><span className="flex-1 truncate">{site}</span>{close}
    </header>
    <button className="mx-2 flex h-[54px] items-center gap-2 rounded-lg bg-primary-soft px-3 text-primary-hover" onClick={() => send("apply-signup")}>
      <KeyRound className="size-4" />填入上一步的注册密码
    </button>
    <button className="h-9 text-xs text-fg-muted" onClick={() => send("forget-signup")}>结束接力，保留草稿</button>
  </>;
  const draft = mode !== "register";
  const complete = mode === "registered";
  const action = "flex min-w-0 items-center justify-center gap-1.5 text-xs font-medium text-fg hover:bg-surface-hover hover:text-primary-hover";
  const tool = "shrink-0 rounded-md p-1.5 text-fg-muted hover:bg-surface-hover hover:text-fg";
  const title = complete ? (beforeRenew !== undefined && beforeRenew !== generation ? "已换用新密码" : "密码已填入") : mode === "partial" ? "密码未填完整" : "填入失败";
  const detail = complete ? (changing ? "改密成功后确认更新" : "注册成功后确认保存") : "已保留草稿，请重试";
  const saveLabel = changing ? "更新密码" : "保存账号";
  const Icon = complete ? CircleCheck : CircleAlert;

  return <>
    <header className="flex h-9 shrink-0 items-center gap-1 pl-3 pr-1.5 text-fg-muted">
      <Globe className="mr-1 size-3.5 shrink-0" />
      <bdi className="min-w-0 flex-1 truncate font-medium" title={site}>{site}</bdi>
      {!draft && <button title="密码选项" aria-label="密码选项" aria-expanded={open} className={tool + " aria-expanded:bg-primary-soft aria-expanded:text-primary-hover"} onClick={() => setOpen(!open)}>
        <SlidersHorizontal className="size-3.5" />
      </button>}
      {close}
    </header>
    {draft ? (
      <div role="status" className="mx-2 flex h-[54px] shrink-0 items-center gap-2.5 rounded-lg bg-surface-muted px-3">
        <Icon className={"size-5 shrink-0 " + (complete ? "text-success" : "text-amber")} />
        <div className="min-w-0">
          <div className="truncate text-[13px] font-semibold leading-5">{title}</div>
          <div className="truncate text-[11px] leading-4 text-fg-muted">{detail}</div>
        </div>
        {!complete && <button className="ml-auto flex shrink-0 items-center gap-1 rounded-md p-1 text-primary-hover hover:bg-surface-hover" onClick={() => send("apply-signup")}><RotateCcw className="size-3.5" />重新填入</button>}
      </div>
    ) : (
      <div className="mx-2 flex h-[54px] shrink-0 items-center gap-1 rounded-lg bg-surface-muted px-2.5">
        <div className="min-w-0 flex-1">
          <div className="truncate text-[11px] text-fg-muted">
            {error ? "生成失败，请重试" : `${changing ? "新密码" : "生成密码"} · ${options.length} 位${paired ? " · 填入两格" : ""}`}
          </div>
          <div dir="ltr" className="overflow-x-auto whitespace-nowrap font-mono text-[13px] [scrollbar-width:none]">
            {preview || (generation ? "•".repeat(Math.min(options.length, 14)) : "生成中…")}
          </div>
        </div>
        <button className={tool} title="换一个密码" aria-label="换一个密码" onClick={() => {
          setPreview(""); setError(false); send("generate", options, open);
        }}><RefreshCw className="size-4" /></button>
        <button className={tool} disabled={!generation} aria-label={preview ? "隐藏密码" : "显示密码"}
          onClick={() => preview ? setPreview("") : send("preview-generated")}>
          {preview ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
        </button>
      </div>
    )}
    <div className="mt-1.5 grid h-[34px] shrink-0 grid-cols-2 divide-x border-t bg-surface-muted/50">
      {draft ? <>
        <button className={action} onClick={() => { setBeforeRenew(generation); send("renew-signup", options); }}>
          <RefreshCw key={generation} className="size-3.5 motion-safe:animate-[spin_300ms_ease-out_1]" />换一个密码
        </button>
        <button className="flex items-center justify-center gap-1.5 bg-primary font-semibold text-primary-fg hover:brightness-110" onClick={() => send("review")}><Save className="size-3.5" />{saveLabel}</button>
      </> : <>
        <button className={action} onClick={() => send("custom-password")}><PencilLine className="size-3.5" />自定义密码</button>
        <button disabled={!generation || error} className={action + " bg-primary-soft font-semibold text-primary-hover disabled:opacity-50"} onClick={() => send("apply-signup")}>
          <KeyRound className="size-3.5" />填充
        </button>
      </>}
    </div>
    {!draft && open && <div className="mt-2 space-y-2 border-t px-3 pt-2">
      <div className="flex items-center justify-between">
        <button className="text-[11px] text-primary-hover" onClick={() => send("manual-save")}>
          {changing ? "手动更新" : "保存登录信息"}
        </button>
        <div className="flex items-center gap-2">
          <span>长度</span>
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
