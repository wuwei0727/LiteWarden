import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ChevronDown, ChevronUp, LoaderCircle, MailPlus, RefreshCw, CornerDownLeft, KeyRound, LockKeyhole, Search, X } from "lucide-react";
import { api } from "@/lib/tauri";
import { RegistrationSuggestion } from "./RegistrationSuggestion";
import { fuzzyMatchScore, initials } from "@/lib/loginSearch";

type Mode = "username" | "password" | "both";
interface Row {
  name: string;
  username: string;
  smart: boolean;
  manual: boolean;
  related: boolean;
  usage?: string;
  otherPort: boolean;
  hasPassword: boolean;
  accountAction?: "fill" | "switch";
  hosts: string[];
}
interface Suggestions {
  id: number;
  site: string;
  destination: string | null;
  codes: ([string, number] | null)[];
  waiting: number | null;
  changing: boolean;
  field_label: string | null;
  mode: "desktop" | "identity" | "old" | "locked" | "totp" | Mode | "register" | "registered" | "partial" | "refused";
  generation: number;
  paired: boolean;
  expanded: boolean;
  accounts: { kind: "email" | "name"; values: [string, number][] } | null;
  rows: Row[];
  selected: number | null;
}

const labels = { username: "仅填账号", password: "仅填密码", both: "账号和密码" };

function action(id: number, action: string, index?: number, mode?: Mode) {
  void invoke("popup_action", { id, action, index, mode });
}

function randomName() {
  const bytes = crypto.getRandomValues(new Uint8Array(7));
  return "u" + Array.from(bytes, n => n.toString(36).padStart(2, "0")).join("");
}

function SignupAccount({ data }: { data: Suggestions }) {
  const { kind, values } = data.accounts!;
  const email = kind === "email";
  const [name, setName] = useState(randomName);
  const [preview, setPreview] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const fill = (account: string) => void invoke("popup_action", { id: data.id, action: "account", account });
  async function alias() {
    setBusy(true);
    setError("");
    try {
      if (!(await api.duckduckgoGetConfig()).configured) {
        setError("请先在生成器配置 DDG 邮箱");
        return;
      }
      setPreview(await api.duckduckgoGenerateAlias());
    } catch (err) {
      setError(typeof err === "string" && err.length < 48 ? err : "生成失败，请重试");
    } finally {
      setBusy(false);
    }
  }
  return <>
    <header className="flex h-11 shrink-0 items-center gap-2 border-b px-2">
      <div className="min-w-0 flex-1 pl-1">
        <div className="font-semibold">注册{email ? "邮箱" : "用户名"}</div>
        <div className="truncate text-[11px] text-fg-muted" title={data.destination || data.site}>{data.destination || data.site}</div>
      </div>
      <button className="text-[11px] text-primary-hover" onClick={() => action(data.id, "expand")}>搜索密码库</button>
      <Close id={data.id} />
    </header>
    <div className="min-h-0 overflow-auto px-1">
      {values.map(([v, count], i) => <button key={v} aria-pressed={data.selected === i} onClick={() => fill(v)}
        className="flex h-9 w-full items-center gap-2 rounded-lg px-2 text-left hover:bg-surface-hover aria-pressed:bg-primary-soft">
        <span className="flex-1 truncate" title={v}>{v}</span>
        <span className="shrink-0 text-[11px] text-fg-muted" title="密码库中使用此账号的登录条目数">{count ? count + " 个条目" : "身份邮箱"}</span>
      </button>)}
    </div>
    <footer className="flex h-14 shrink-0 items-center gap-1 border-t bg-surface-muted/60 px-2 text-primary-hover">
      {email ? <>
        <button disabled={busy} onClick={() => preview ? fill(preview) : alias()}
          className="flex h-12 min-w-0 flex-1 items-center gap-2 rounded-lg px-1.5 text-left hover:bg-surface-hover disabled:opacity-70">
          {busy ? <LoaderCircle className="size-4 shrink-0 animate-spin" /> : <MailPlus className="size-4 shrink-0" />}
          <span className="min-w-0 flex-1" aria-live="polite">
            <span className="block truncate font-medium" title={preview}>
              {busy ? "正在申请转发邮箱…" : preview || (error ? "重新尝试" : "生成 DuckDuckGo 转发邮箱")}
            </span>
            <span className={"block text-[10px] leading-3 " + (error ? "text-danger" : "text-fg-muted")}>
              {error || (preview ? "点击填入此地址" : "隐藏真实邮箱，生成后可预览")}
            </span>
          </span>
        </button>
        {preview && <button title="生成另一个转发邮箱" disabled={busy} onClick={alias}
          className="rounded-md p-2 hover:bg-surface-hover"><RefreshCw className="size-4" /></button>}
      </> : <>
        <button className="min-w-0 flex-1 truncate text-left" onClick={() => fill(name)}>随机 · {name}</button>
        <button className="shrink-0 rounded-md px-1.5 py-1 hover:bg-surface-hover" onClick={() => setName(randomName())}>换一个</button>
      </>}
    </footer>
  </>;
}

function modes(data: Suggestions, row?: Row): Mode[] {
  if (!row) return [];
  if (data.mode === "password" && row.hasPassword && row.accountAction) {
    return row.accountAction === "fill" ? ["both", "password"] : ["password", "both"];
  }
  const name = !!row.username && data.mode !== "password";
  const password = row.hasPassword && data.mode !== "username";
  if (name && password) return ["both", "username", "password"];
  if (name) return ["username"];
  return password ? ["password"] : [];
}

function Avatar({ row }: { row: Row }) {
  const key = row.name || row.username || row.hosts[0] || "?";
  const palette = ["bg-indigo-100 text-indigo-800", "bg-teal-100 text-teal-800", "bg-orange-100 text-orange-900", "bg-sky-100 text-sky-900", "bg-rose-100 text-rose-900"];
  const color = Array.from(key).reduce((n, ch) => n + ch.charCodeAt(0), 0) % palette.length;
  return <span aria-hidden className={"grid size-8 shrink-0 place-items-center rounded-[10px] text-[13px] font-semibold " + palette[color]}>
    {Array.from(row.name || key).slice(0, 2).join("").toUpperCase()}
  </span>;
}

function Account({ row }: { row: Row }) {
  const badge = row.smart ? "智能推荐" : row.otherPort ? "不同端口" : "";
  return <>
    <Avatar row={row} />
    <span className="min-w-0 flex-1 text-left">
      <bdi className="block truncate text-[13px] font-semibold leading-5" title={row.name}>{row.name || row.username}</bdi>
      <span className="flex items-center gap-1 text-[11px] leading-4 opacity-80">
        {row.usage && <span className="shrink-0">{row.usage} ·</span>}
        {badge && <span className="shrink-0">{badge} ·</span>}
        <bdi className="truncate">{row.username || "无用户名"}</bdi>
      </span>
    </span>
  </>;
}

function Close({ id }: { id: number }) {
  return <button aria-label="关闭建议" title="关闭建议" onClick={() => action(id, "close")}
    className="grid size-7 shrink-0 place-items-center rounded-full text-fg-muted hover:bg-surface-hover hover:text-fg">
    <X className="size-4" />
  </button>;
}

function Destination({ data }: { data: Suggestions }) {
  return <div className="flex shrink-0 items-start gap-1.5 border-t border-border/70 px-3 py-1 text-[11px] leading-4 text-fg-muted">
    <span className="shrink-0">填入网站</span>
    <bdi dir="ltr" className="min-w-0 break-all font-mono font-medium text-fg">{data.destination || data.site}</bdi>
  </div>;
}

function FieldPanel({ data }: { data: Suggestions }) {
  const old = data.mode === "old";
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (data.selected !== null) list.current?.children[data.selected]?.scrollIntoView({ block: "nearest" });
  }, [data.selected]);
  return <>
    <header className="flex h-11 shrink-0 items-center gap-2 border-b px-2">
      <div className="min-w-0 flex-1 pl-1">
        <div className="font-semibold">{data.mode === "desktop" ? "桌面登录 · " + (data.field_label || "账号和密码") : old ? "修改密码 · 仅填当前密码" : "身份信息 · " + data.field_label}</div>
        <bdi className="block truncate text-[11px] text-fg-muted">{data.destination || data.site}</bdi>
      </div>
      <Close id={data.id} />
    </header>
    <div ref={list} className="min-h-0 overflow-auto px-1">
      {data.rows.map((row, i) => <button key={i} aria-pressed={data.selected === i}
        onClick={() => action(data.id, "choose", i)}
        className="flex h-[46px] w-full items-center gap-2 rounded-lg px-2 text-left hover:bg-surface-hover aria-pressed:bg-primary-soft">
        <div className="min-w-0 flex-1">
          <bdi className="block truncate font-semibold" title={row.username}>{row.username || row.name}</bdi>
          <bdi className="block truncate text-[11px] text-fg-muted">{row.name}</bdi>
        </div>
        <span className="text-primary-hover">填入</span>
      </button>)}
    </div>
  </>;
}

function CodePanel({ data }: { data: Suggestions }) {
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (data.selected !== null) list.current?.children[data.selected]?.scrollIntoView({ block: "nearest" });
  }, [data.selected]);
  return <>
    <header className="flex h-10 shrink-0 items-center gap-2 border-b pl-3 pr-1.5">
      <span className="rounded-md bg-primary-soft px-1.5 py-0.5 font-semibold text-primary-hover">2FA</span>
      <bdi className="min-w-0 flex-1 truncate font-medium">{data.destination || data.site}</bdi>
      <Close id={data.id} />
    </header>
    {data.destination && <Destination data={data} />}
    <div className="lw-scroll min-h-0 flex-1 overflow-y-auto px-1.5" ref={list}>
      {data.rows.map((row, i) => {
        const code = data.codes[i];
        const waiting = data.waiting === i;
        return <button key={i} disabled={!code} aria-pressed={data.selected === i}
          onClick={() => action(data.id, "choose", i)}
          className="flex h-[54px] w-full items-center gap-2 rounded-lg px-2 hover:bg-surface-hover aria-pressed:bg-primary-soft disabled:opacity-50">
          <Account row={row} />
          <span className="shrink-0 text-right">
            <span className="block font-mono text-sm font-semibold tracking-wider text-primary-hover">
              {waiting ? "等待换码" : code?.[0].replace(/^(\d{3})(\d{3})$/, "$1 $2") || "不可用"}
            </span>
            {code && <span className="text-[11px] text-fg-muted">{code[1]} 秒 · {waiting ? "换码后填入" : "填入"}</span>}
          </span>
        </button>;
      })}
    </div>
  </>;
}

function Compact({ data }: { data: Suggestions }) {
  const locked = data.mode === "locked";
  const index = data.selected ?? 0;
  const row = data.rows[index];
  const expand = () => action(data.id, "expand");
  return <>
    <div className="flex min-h-0 flex-1 items-center gap-1 px-2">
      <button className={"flex h-full min-w-0 flex-1 items-center gap-2 rounded-xl px-1.5 text-left hover:bg-surface-hover " + (data.selected !== null ? "bg-primary-soft" : "")}
        onPointerDown={(e) => {
          if (locked && e.isPrimary && e.button === 0) {
            e.preventDefault();
            action(data.id, "choose", 0);
          }
        }}
        onClick={(e) => {
          if (locked && e.detail !== 0) return;
          if (!locked && !row) expand();
          else action(data.id, "choose", index);
        }}>
        {locked || !row ? <>
          {locked ? <LockKeyhole className="size-5 shrink-0 text-primary-hover" /> : <Search className="size-5 shrink-0 text-primary-hover" />}
          <span className="min-w-0 flex-1">
            <span className="block truncate text-[13px] font-medium">{locked ? "打开 LiteWarden 解锁" : "查找登录信息"}</span>
            <bdi className="block truncate text-fg-muted">{data.destination || data.site}</bdi>
          </span>
        </> : <>
          <Account row={row} />
          {row.related && <span className="shrink-0 text-[11px] text-fg-muted">相关</span>}
          <span className="shrink-0 font-semibold text-primary-hover">{modes(data, row)[0] === "password" ? "填密码" : "填充"}</span>
        </>}
      </button>
      <Close id={data.id} />
    </div>
    {data.destination && row && <Destination data={data} />}
    {!locked && <div className="flex h-7 shrink-0 border-t bg-surface-muted/60 text-[11px] text-fg-muted">
      <button onClick={expand} className="flex flex-1 items-center justify-center gap-1 hover:bg-surface-hover hover:text-fg">
      {row ? "其他登录信息" : "搜索密码库"}<ChevronDown className="size-3.5" />
      </button>
      {row?.accountAction === "switch" && <button
        className="shrink-0 border-l px-2 text-primary-hover hover:bg-surface-hover"
        onClick={() => action(data.id, "choose", index, "both")}>切换并填充</button>}
      <button className="border-l px-3 hover:bg-surface-hover hover:text-fg" onClick={() => action(data.id, "manual-save")}>保存登录信息</button>
    </div>}
  </>;
}

function SearchPanel({ data }: { data: Suggestions }) {
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const [preferred, setPreferred] = useState<Mode>();
  const entries = useMemo(() => data.rows.map((row, index) => ({
    row, index, words: [row.name, row.username, initials(row.name), initials(row.username), ...row.hosts],
  })), [data.rows]);
  const results = useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!terms.length) return entries;
    return entries.map((item) => {
      const scores = terms.map((term) => Math.max(...item.words.map((word) => fuzzyMatchScore(term, word))));
      return { ...item, score: scores.every(Boolean) ? scores.reduce((a, b) => a + b, 0) : 0 };
    }).filter((item) => item.score > 0).sort((a, b) => b.score - a.score || a.index - b.index);
  }, [entries, query]);
  const current = results[cursor];
  const choices = modes(data, current?.row);
  const mode = preferred && choices.includes(preferred) ? preferred : choices[0];
  const collapse = () => action(data.id, "collapse");
  const pending = useRef<(() => void) | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const [waiting, setWaiting] = useState(false);
  function cancelPending() {
    window.clearTimeout(timer.current);
    pending.current = null;
    setWaiting(false);
  }
  function afterRelease() {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      const submit = pending.current;
      cancelPending();
      if (document.hasFocus()) submit?.();
    }, 200);
  }
  useEffect(() => {
    window.addEventListener("blur", cancelPending);
    return () => {
      window.removeEventListener("blur", cancelPending);
      window.clearTimeout(timer.current);
    };
  }, []);
  function choose(item: typeof current, pointer = false) {
    if (!item || pending.current) return;
    const available = modes(data, item.row);
    const selected = preferred && available.includes(preferred) ? preferred : available[0];
    if (!selected) return;
    const submit = () => action(data.id, "choose", item.index, selected);
    if (!pointer) return submit();
    // 保留浮窗接住快速连击，避免第二次点击落到后方网页。
    pending.current = submit;
    setWaiting(true);
    afterRelease();
  }
  useEffect(() => {
    input.current?.focus();
    const focus = () => input.current?.focus();
    window.addEventListener("focus", focus);
    return () => window.removeEventListener("focus", focus);
  }, []);
  useEffect(() => {
    list.current?.children[cursor]?.scrollIntoView({ block: "nearest" });
  }, [cursor, results]);
  return <section className="flex min-h-0 flex-1 flex-col" onKeyDown={(e) => {
    if (e.nativeEvent.isComposing || (e.target instanceof HTMLButtonElement && e.key === "Enter")) return;
    if (e.key === "Escape") { cancelPending(); action(data.id, "close"); }
    else if (e.key === "Enter") choose(current);
    else if (e.key === "ArrowUp" || e.key === "ArrowDown") {
      const count = results.length;
      if (count) setCursor((cursor + (e.key === "ArrowDown" ? 1 : -1) + count) % count);
    } else if ((e.altKey || !query) && (e.key === "ArrowLeft" || e.key === "ArrowRight") && choices.length) {
      setPreferred(choices[(choices.indexOf(mode) + (e.key === "ArrowRight" ? 1 : -1) + choices.length) % choices.length]);
    } else return;
    e.preventDefault();
  }}>
    <div className="flex h-11 shrink-0 items-center gap-2 px-2.5">
      <Search className="size-4 shrink-0 text-primary-hover" />
      <input ref={input} type="text" value={query} autoComplete="off" spellCheck={false}
        aria-label="搜索登录信息" placeholder="搜索名称、账号、域名或简拼"
        className="min-w-0 flex-1 bg-transparent text-[13px] outline-none placeholder:text-fg-muted"
        onChange={(e) => { setQuery(e.target.value); setCursor(0); }} />
      <button title="收起搜索" aria-label="收起搜索" onClick={collapse} className="rounded p-1 text-fg-muted hover:bg-surface-hover"><ChevronUp className="size-4" /></button>
      <Close id={data.id} />
    </div>
    <Destination data={data} />
    <div ref={list} role="listbox" aria-label="登录条目" className="lw-scroll min-h-0 flex-1 overflow-y-auto border-t px-1.5 py-1">
      {results.map((item, pos) => {
        const available = modes(data, item.row).length > 0;
        return <button type="button" role="option" key={item.index} aria-selected={pos === cursor}
          disabled={!available} onMouseMove={(event) => { if (event.movementX || event.movementY) setCursor(pos); }} onClick={(e) => choose(item, e.detail > 0)}
          className="flex h-[52px] w-full items-center gap-2.5 rounded-xl px-2 hover:bg-surface-hover disabled:opacity-50 aria-selected:bg-primary aria-selected:text-primary-fg">
          <Account row={item.row} />
          {!available ? <span className="text-[11px]">不可填</span> : item.row.related ? <span className="shrink-0 text-[11px]">相关</span> : item.row.manual ? <KeyRound className="size-4 shrink-0" /> : <span className="text-[11px]">{item.row.smart || item.row.otherPort ? "" : "匹配"}</span>}
        </button>;
      })}
      {!results.length && <p className="py-3 text-center text-fg-muted">没有匹配的登录信息</p>}
    </div>
    <footer className="flex h-10 shrink-0 items-center justify-between border-t bg-surface-muted/60 px-2.5 text-[11px] text-fg-muted">
      <span>↑ ↓ 选择</span>
      <button disabled={choices.length < 2} title="左右键切换填充方式，搜索中使用 Alt + 左右键"
        className="rounded px-1 py-1 text-fg enabled:hover:bg-surface-hover"
        onClick={() => setPreferred(choices[(choices.indexOf(mode) + 1) % choices.length])}>
        {choices.length > 1 && "‹  "}{mode === "both" && current?.row.accountAction === "switch" ? "切换并填充" : mode ? labels[mode] : "不可填"}{choices.length > 1 && "  ›"}
      </button>
      <button disabled={!mode} onClick={(e) => choose(current, e.detail > 0)} className="flex items-center gap-1 rounded-md bg-primary px-2 py-1 text-primary-fg disabled:opacity-40">
        <CornerDownLeft className="size-3" />填充
      </button>
    </footer>
    {waiting && <div className="fixed inset-0 z-10 cursor-wait" onPointerDown={(e) => {
      window.clearTimeout(timer.current);
      e.currentTarget.setPointerCapture(e.pointerId);
    }} onPointerUp={afterRelease} onPointerCancel={cancelPending} />}
  </section>;
}

export default function AutofillPopup() {
  const [data, setData] = useState<Suggestions | null>(null);
  useEffect(() => {
    let disposed = false;
    const subscription = listen<Suggestions | null>("browser-suggestions", ({ payload }) => {
      if (!disposed) setData(payload);
    }, { target: "autofill-popup" });
    void subscription.then(() => {
      if (!disposed) action(0, "ready");
    });
    return () => {
      disposed = true;
      void subscription.then((off) => off());
    };
  }, []);
  if (!data) return null;
  return <main className="flex h-screen select-none flex-col overflow-hidden rounded-xl border border-border bg-surface text-xs text-fg [--primary-hover:light-dark(#1d4ed8,#93c5fd)]"
    onMouseDown={(e) => { if (!(e.target instanceof HTMLInputElement)) e.preventDefault(); }}
    onContextMenu={(e) => e.preventDefault()}>
    {data.mode === "desktop" || data.mode === "old" || data.mode === "identity" ? <FieldPanel data={data} /> : data.accounts && !data.expanded ? <SignupAccount key={data.id} data={data} /> : data.mode === "totp" ? <CodePanel data={data} /> : ["register", "registered", "partial", "refused"].includes(data.mode) ?
      <RegistrationSuggestion key={data.id} {...data} site={data.destination || data.site} /> :
      data.expanded ? <SearchPanel key={data.id} data={data} /> : <Compact data={data} />}
  </main>;
}
