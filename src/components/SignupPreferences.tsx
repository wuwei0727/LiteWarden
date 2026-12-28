import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Contact, SlidersHorizontal, Shuffle, Plus, Trash2 } from "lucide-react";

const fields = { email: "邮箱", name: "用户名", phone: "手机号" };
type Field = keyof typeof fields;
const flags = {
  suggestEmail: "邮箱", suggestName: "用户名", suggestPhone: "手机号",
  history: "推荐密码库中的历史账号和身份信息",
  random: "推荐随机英文用户名",
  duck: "显示 DuckDuckGo 转发邮箱",
  strong: "建议注册密码和组合填充",
  matchedOnly: "仅推荐直接匹配的账号，已输入新账号时仍可填入密码",
  uppercase: "大写字母", digits: "数字", underscore: "下划线",
};
type Prefs = Record<Field, string[]> & Record<keyof typeof flags, boolean> & { length: number };

interface Props {
  active: boolean;
  enabled: boolean;
  onOpenAutofill: () => void;
}

export function SignupPreferences({ active, enabled, onOpenAutofill }: Props) {
  const [prefs, setPrefs] = useState<Prefs>();
  const [kind, tab] = useState<Field>("email");
  const [input, setInput] = useState("");
  const [message, note] = useState("");
  const [busy, wait] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (active && !prefs && !busy && !error) void sync(null);
  }, [active, prefs, busy, error]);
  async function sync(value: Prefs | null) {
    wait(true);
    setError("");
    try {
      setPrefs(await invoke<Prefs>("signup_preferences", { prefs: value }));
      setDirty(false);
      note(value ? "已保存" : "");
    } catch (err) { setError(String(err)); }
    finally { wait(false); }
  }
  const list = prefs?.[kind] ?? [];
  function update(patch: Partial<Prefs>) {
    if (prefs) setPrefs({ ...prefs, ...patch });
    setDirty(true);
    setError("");
    note("");
  }
  function pin(v: string) {
    update({ [kind]: [v, ...list.filter(x => x !== v)] });
    setInput("");
  }
  function toggle(key: keyof typeof flags, compact = false) {
    return <label className={compact ? "flex cursor-pointer items-center gap-2 py-1" : "flex min-h-10 cursor-pointer flex-row-reverse items-center justify-between gap-3 py-2 text-[13px]"}>
      <input type="checkbox" role={compact ? undefined : "switch"} className="size-4 shrink-0 accent-primary" checked={prefs?.[key] ?? false}
        onChange={e => update({ [key]: e.target.checked })} />
      {flags[key]}
    </label>;
  }
  if (!active) return null;
  if (!prefs) return <div className="text-sm text-fg-muted" role="status">
    {error || "正在读取注册偏好…"}
    {error && <button className="ml-2 text-primary" onClick={() => sync(null)}>重试</button>}
  </div>;

  const card = "space-y-3 rounded-xl border border-border bg-surface p-4";
  const title = "flex items-center gap-2 text-sm font-semibold";
  return <div className="space-y-3 text-xs">
    {!enabled && <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-primary-soft px-3 py-2.5">
      <span>浏览器账号建议已关闭，开启后才会显示注册浮窗。</span>
      <button className="font-medium text-primary" onClick={onOpenAutofill}>前往浏览器填充 →</button>
    </div>}
    <fieldset disabled={busy} className="min-w-0 space-y-3">
      <section className={card}>
        <h3 className={title}><Contact className="size-4 text-primary" />常用信息</h3>
        <div className="flex gap-1 rounded-lg bg-surface-muted p-1">{(Object.keys(fields) as Field[]).map(f =>
          <button type="button" key={f} aria-pressed={f === kind}
            className="flex flex-1 items-center justify-center gap-1.5 rounded-md py-1.5 font-medium text-fg-muted hover:text-fg aria-pressed:bg-surface aria-pressed:text-primary aria-pressed:shadow-sm"
            onClick={() => { tab(f); setInput(""); }}>{fields[f]} <span className="text-[11px] tabular-nums">{prefs[f].length}</span></button>)}</div>
        <div className="flex gap-2">
          <input className="h-9 min-w-0 flex-1 rounded-lg border border-border bg-surface-muted/40 px-3 text-[13px] focus:border-primary focus:outline-none"
            autoComplete="off" aria-label={"常用" + fields[kind]} value={input}
            placeholder={"输入" + fields[kind]} onChange={e => setInput(e.target.value)}
            onKeyDown={e => { if (e.key === "Enter" && !e.nativeEvent.isComposing) { e.preventDefault(); if (input.trim()) pin(input.trim()); } }} />
          <button type="button" disabled={!input.trim()} className="flex items-center gap-1 rounded-lg bg-primary-soft px-3 font-medium text-primary disabled:opacity-50"
            onClick={() => pin(input.trim())}><Plus className="size-3.5" />添加并置顶</button>
        </div>
        {list.length > 0 && <div className="lw-scroll max-h-40 divide-y divide-border overflow-auto">
          {list.map((v,i) => <div className="flex items-center gap-3 py-1.5" key={v}>
            <span className="min-w-0 flex-1 truncate text-[13px]" title={v}>{v}</span>
            {i ? <button type="button" className="text-primary" onClick={() => pin(v)}>设为默认</button>
              : <span className="rounded bg-primary-soft px-2 py-1 text-primary">默认</span>}
            <button type="button" title="移除" aria-label={"移除 " + v} className="rounded-md p-1.5 text-fg-muted hover:bg-surface-hover hover:text-danger"
              onClick={() => update({ [kind]: list.filter(x => x !== v) })}><Trash2 className="size-3.5" /></button>
          </div>)}
        </div>}

      </section>
      <section className={card}>
        <h3 className={title}><SlidersHorizontal className="size-4 text-primary" />浏览器推荐</h3>
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <span className="text-fg-muted">注册时推荐</span>{toggle("suggestEmail", true)}{toggle("suggestName", true)}{toggle("suggestPhone", true)}
        </div>
        <div className="divide-y divide-border border-t border-border">
          {toggle("history")}{toggle("duck")}{toggle("strong")}
          {toggle("matchedOnly")}
        </div>
      </section>
      <section className={card}>
        <h3 className={title}><Shuffle className="size-4 text-primary" />随机用户名</h3>
        {toggle("random")}
        {prefs.random && <div className="space-y-2 rounded-lg bg-surface-muted/50 p-3">
          <label className="flex items-center gap-3">长度
            <input className="min-w-0 flex-1 accent-primary" type="range" min={4} max={32} value={prefs.length}
              onChange={e => update({ length: Number(e.target.value) })} />
            <span className="w-10 text-right font-medium tabular-nums">{prefs.length} 位</span>
          </label>
          <div className="flex flex-wrap gap-x-5">{toggle("uppercase", true)}{toggle("digits", true)}{toggle("underscore", true)}</div>
        </div>}
      </section>
    </fieldset>
    <div className="sticky bottom-0 flex items-center justify-between gap-3 rounded-xl border border-border bg-surface px-4 py-3 shadow-sm">
      <span aria-live="polite" className={error ? "text-danger" : "text-fg-muted"}>
        {error || (busy ? "正在保存…" : input.trim() ? "请先添加或清空输入" : dirty ? "有未保存的更改" : message)}
      </span>
      <button type="button" disabled={busy || !dirty || !!input.trim()} className="shrink-0 rounded-lg bg-primary px-4 py-2 font-medium text-primary-fg hover:brightness-110 disabled:opacity-50"
        onClick={() => sync(prefs)}>保存偏好</button>
    </div>
  </div>;
}
