import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Eye, EyeOff, ShieldCheck, ChevronDown, ChevronUp, LoaderCircle, MailPlus, RefreshCw, CornerDownLeft, KeyRound, LockKeyhole, Search, X } from "lucide-react";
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
  profile_fields?: string[];
  hosts: string[];
}
interface Suggestions {
  id: number;
  site: string;
  destination: string | null;
  codes: ([string, number] | null)[];
  waiting: number | null;
  reused: boolean;
  changing: boolean;
  code_hint: string | null;
  remember_code: boolean;
  login_account: string | null;
  field_label: string | null;
  mode: "login-entry" | "desktop" | "identity" | "old" | "locked" | "totp" | Mode | "register" | "registered" | "resume" | "partial" | "refused";
  generation: number;
  paired: boolean;
  expanded: boolean;
  accounts: { kind: "email" | "name" | "phone"; values: [string, number][];
    pinned: number; continued: boolean; random: boolean; duck: boolean;
    length: number; digits: boolean; uppercase: boolean; underscore: boolean;
    combo: "single" | "email" | "name" | null; other: string[] } | null;
  rows: Row[];
  selected: number | null;
}

const labels = { username: "仅填账号", password: "仅填密码", both: "账号和密码" };

function action(id: number, action: string, index?: number, mode?: Mode) {
  void invoke("popup_action", { id, action, index, mode });
}

function randomName(a: NonNullable<Suggestions["accounts"]>) {
  const pick = (size: number) => crypto.getRandomValues(new Uint32Array(1))[0] % size;
  const words = ["pine","blue","quiet","owl","maple","river","fox","sky","mint","luna","sun","bay","storm","swift","leaf","dawn"];
  const suffix = a.digits ? String(10 + pick(90)) : "";
  const size = a.length - suffix.length - Number(a.underscore);
  let value = "";
  while (value.length < size) value += words[pick(words.length)];
  value = value.slice(0, size);
  if (a.uppercase) value = value[0].toUpperCase() + value.slice(1);
  if (a.underscore) value = value.slice(0, 1) + "_" + value.slice(1);
  return value + suffix;
}

function SignupAccount({ data }: { data: Suggestions }) {
  const a = data.accounts!;
  const { kind, values, combo } = a;
  const email = kind === "email";
  const [name, setName] = useState(() => randomName(a));
  const [preview, setPreview] = useState("");
  const [indexes, select] = useState([0, 0]);
  const choices = (k: string, saved: string[]) => k === "name" && a.random ? [...saved, name]
    : k === "email" && preview ? [preview, ...saved] : saved;
  const primary = choices(kind, values.map(([v]) => v));
  const secondary = choices(combo || "", a.other);
  const first = primary[indexes[0]];
  const second = combo === "single" ? "" : secondary[indexes[1]];
  function cycle(items: string[], i: number, label: string) {
    const text = items[indexes[i]];
    return <button className="min-w-0 flex-1 truncate rounded-md bg-surface px-1.5 py-1 text-left hover:bg-surface-hover"
      title={text + " · 点击切换" + label} disabled={items.length < 2}
      onClick={() => select(indexes.map((v,j) => i === j ? (v+1)%items.length : v))}>
      {items.length > 1 && "⇄ "}{text || "缺少" + label}</button>;
  }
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
      select([0, 0]);
    } catch (err) {
      setError(typeof err === "string" && err.length < 48 ? err : "生成失败，请重试");
    } finally {
      setBusy(false);
    }
  }
  return <>
    <header className="flex h-11 shrink-0 items-center gap-2 border-b px-2">
      <div className="min-w-0 flex-1 pl-1">
        <div className="font-semibold">注册{email ? "邮箱" : kind === "phone" ? "手机号" : "用户名"}</div>
        <div className="truncate text-[11px] text-fg-muted" title={data.destination || data.site}>{data.destination || data.site}</div>
      </div>
      {a.continued && <button className="text-[11px] text-fg-muted" onClick={() => action(data.id, "forget-signup")}>结束接力</button>}
      <button className="text-[11px] text-primary-hover" onClick={() => action(data.id, "expand")}>搜索密码库</button>
      <Close id={data.id} />
    </header>
    <div className="min-h-0 overflow-auto px-1">
      {values.map(([v, count], i) => <button key={v} aria-pressed={data.selected === i} onClick={() => fill(v)}
        className="flex h-9 w-full items-center gap-2 rounded-lg px-2 text-left hover:bg-surface-hover aria-pressed:bg-primary-soft">
        <span className="flex-1 truncate" title={v}>{v}</span>
        <span className="shrink-0 text-[11px] text-fg-muted" title="密码库中使用此账号的登录条目数">{i === 0 && a.continued ? "上一步" : i < a.pinned ? (i === 0 ? "默认" : "常用") : count ? count + " 个条目" : "身份信息"}</span>
      </button>)}
    </div>
    {combo && <div className="shrink-0 space-y-1 border-t bg-primary-soft px-2 py-1.5 text-xs">
      <div className="flex gap-1">{cycle(primary, 0, email ? "邮箱" : "用户名")}
        {combo !== "single" && cycle(secondary, 1, email ? "用户名" : "邮箱")}</div>
      <button disabled={busy || !first || second == null}
        onClick={() => invoke("popup_action", {id: data.id, action: "bundle", account: first, other: second})}
        className="w-full rounded-md bg-primary py-1.5 font-medium text-white disabled:opacity-50">
        填入{combo === "single" ? "账号" : "邮箱和用户名"}并生成密码</button>
    </div>}
    <footer className="flex h-14 shrink-0 items-center gap-1 border-t bg-surface-muted/60 px-2 text-primary-hover">
      {(email || combo === "email") && a.duck ? <>
        <button disabled={busy} onClick={() => preview && email ? fill(preview) : alias()}
          className="flex h-12 min-w-0 flex-1 items-center gap-2 rounded-lg px-1.5 text-left hover:bg-surface-hover disabled:opacity-70">
          {busy ? <LoaderCircle className="size-4 shrink-0 animate-spin" /> : <MailPlus className="size-4 shrink-0" />}
          <span className="min-w-0 flex-1" aria-live="polite">
            <span className="block truncate font-medium" title={preview}>
              {busy ? "正在申请转发邮箱…" : preview || (error ? "重新尝试" : "生成 DuckDuckGo 转发邮箱")}
            </span>
            <span className={"block text-[10px] leading-3 " + (error ? "text-danger" : "text-fg-muted")}>
              {error || (preview ? (email ? "点击填入此地址" : "已选为组合邮箱，点击重新生成") : "隐藏真实邮箱，生成后可预览")}
            </span>
          </span>
        </button>
        {preview && email && <button title="生成另一个转发邮箱" disabled={busy} onClick={alias}
          className="rounded-md p-2 hover:bg-surface-hover"><RefreshCw className="size-4" /></button>}
      </> : null}
      {kind === "name" && a.random ? <>
        <button className="min-w-0 flex-1 truncate text-left" title={name} onClick={() => fill(name)}>随机 · {name}</button>
        <button className="shrink-0 rounded-md px-1.5 py-1 hover:bg-surface-hover" onClick={() => setName(randomName(a))}>换一个</button>
      </> : (email || combo === "email") && a.duck ? null : <span className="text-xs text-fg-muted">点击上方条目仅填当前字段</span>}
    </footer>
  </>;
}

function modes(data: Suggestions, row?: Row): Mode[] {
  if (!row) return [];
  if (data.mode === "desktop") return ["both"];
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
  return <button type="button" aria-label="关闭建议" title="关闭建议" onClick={() => action(id, "close")}
    className="grid size-7 shrink-0 place-items-center rounded-full text-fg-muted hover:bg-surface-hover hover:text-fg">
    <X className="size-4" />
  </button>;
}

function embeddedLogin(data: Suggestions) {
  return data.mode !== "desktop" && !!data.destination && data.destination !== data.site;
}

function Destination({ data }: { data: Suggestions }) {
  return <div className="flex shrink-0 items-start gap-1.5 border-t border-border/70 px-3 py-1 text-[11px] leading-4 text-fg-muted">
    <span className="shrink-0">{data.mode === "desktop" ? "填入应用" : embeddedLogin(data) ? "嵌入登录 · 填入" : "填入网站"}</span>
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
        <div className="font-semibold">{old ? "修改密码 · 仅填当前密码" : "身份信息 · " + data.field_label}</div>
        <bdi className="block truncate text-[11px] text-fg-muted">{data.destination || data.site}</bdi>
      </div>
      <Close id={data.id} />
    </header>
    <div ref={list} className="min-h-0 overflow-auto px-1">
      {data.rows.map((row, i) => {
        const fields = data.mode === "identity" ? row.profile_fields ?? [] : [];
        const bulk = fields.length >= 2;
        return <div key={i} className="flex h-[46px] items-center gap-1">
          <button aria-pressed={data.selected === i} onClick={() => action(data.id, "choose", i)}
            className="flex h-full min-w-0 flex-1 items-center gap-2 rounded-lg px-2 text-left hover:bg-surface-hover aria-pressed:bg-primary-soft">
            <div className="min-w-0 flex-1">
              <bdi className="block truncate font-semibold" title={row.username}>{row.username || row.name}</bdi>
              <bdi className="block truncate text-[11px] text-fg-muted" title={row.name}>{row.name}</bdi>
            </div>
            <span className="shrink-0 text-primary-hover">{bulk ? "仅此项" : "填入"}</span>
          </button>
          {bulk && <button className="shrink-0 rounded-md bg-primary px-2 py-1.5 font-medium text-primary-fg hover:brightness-110"
            title={`只填空白项 · ${fields.join("、")}`} aria-label={`用${row.name}填写${fields.join("、")}`}
            onClick={() => action(data.id, "choose", i, "both")}>填表 · {fields.length} 项</button>}
        </div>;
      })}
    </div>
  </>;
}

function CodeSearch({ data }: { data: Suggestions }) {
  const [query, setQuery] = useState("");
  const [bind, setBind] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => { input.current?.focus(); }, []);
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = data.rows.map((row, index) => ({ row, index })).filter(({ row }) =>
    terms.every(term => [row.name, row.username, initials(row.name), ...row.hosts]
      .some(word => fuzzyMatchScore(term, word) > 0)));
  return <div className="flex h-full min-h-0 flex-col" onKeyDown={e => {
    if (e.key === "Escape") action(data.id, "close");
  }}>
    <header className="flex items-center gap-2 border-b px-3 py-2">
      <Search className="size-4 shrink-0 text-primary-hover" />
      <input ref={input} value={query} onChange={e => setQuery(e.target.value)}
        placeholder="搜索动态码名称、账号或域名" className="min-w-0 flex-1 bg-transparent outline-none" />
      <Close id={data.id} />
    </header>
    <div className="border-b px-3 py-2 text-xs">填入 <bdi className="break-all font-semibold">{data.site}</bdi></div>
    <div className="lw-scroll min-h-0 flex-1 overflow-y-auto px-1.5">
      {!matches.length && <p className="p-4 text-center text-fg-muted">未找到动态码</p>}
      {matches.map(({ row, index }) => <button key={index} disabled={bind && !row.related}
        onClick={() => action(data.id, bind ? "bind-code" : "pick-code", index)}
        className="flex h-[54px] w-full items-center gap-2 rounded-lg px-2 hover:bg-surface-hover disabled:opacity-50">
        <Account row={row} />
        <span className="shrink-0 text-xs text-primary-hover">{!bind ? "仅填这次" : row.related ? "填入并绑定" : "禁止绑定"}</span>
      </button>)}
    </div>
    <div className="border-t px-3 py-2 text-xs text-fg-muted">
      {data.login_account ? <label className="flex items-center gap-2">
        <input type="checkbox" checked={bind} onChange={e => setBind(e.target.checked)} />
        <span className="min-w-0 truncate" title={data.login_account}>绑定到本站账号 {data.login_account}</span>
      </label> : "请核对网站和账号，本次仅手动填入"}
    </div>
  </div>;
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
    {data.code_hint && !data.remember_code && <div role="status" className="flex h-9 shrink-0 items-center gap-1.5 border-b bg-primary-soft px-2.5 text-xs text-fg"><ShieldCheck className="size-4 shrink-0 text-primary" /><span className="truncate" title={data.code_hint}>{data.code_hint}</span></div>}
    {!data.rows.length && <div className="flex flex-1 items-center justify-center text-xs text-fg-muted">本站没有匹配的动态码</div>}
    <div className="lw-scroll min-h-0 flex-1 overflow-y-auto px-1.5" ref={list}>
      {data.rows.map((row, i) => {
        const code = data.codes[i];
        const waiting = data.waiting === i;
        return <div key={i}>
          <button disabled={!code || waiting} aria-pressed={data.selected === i}
            onClick={() => action(data.id, "choose", i)}
            className="flex h-[54px] w-full items-center gap-2 rounded-lg px-2 hover:bg-surface-hover aria-pressed:bg-primary-soft disabled:opacity-50">
            <Account row={row} />
            <span className="shrink-0 text-right">
              <span className="block font-mono text-sm font-semibold tracking-wider text-primary-hover">
                {waiting ? (data.reused ? "本轮已填" : "等待新码") : code?.[0].replace(/^(\d{3})(\d{3})$/, "$1 $2") || "不可用"}
              </span>
              {code && <span className="text-[11px] text-fg-muted">{code[1]} {waiting ? "秒后自动填入" : data.remember_code && i === 0 ? "秒 · 仅填这次" : row.related ? "秒 · 相关 · 手动填入" : "秒 · 填入"}</span>}
            </span>
          </button>
          {data.remember_code && i === 0 && <div className="flex h-9 items-center gap-1 rounded-md bg-primary-soft px-2 text-xs">
            <span className="min-w-0 flex-1 truncate" title={data.code_hint ?? ""}>{data.code_hint}</span>
            <button className="shrink-0 rounded-md bg-primary px-2 py-1 text-white disabled:opacity-50"
              title="成功填入后，在本机记住这条动态码与本站登录账号的关联"
              disabled={!code || data.waiting != null} onClick={() => action(data.id, "bind-code", i)}>填入并记住</button>
          </div>}
        </div>;
      })}
    </div>
    <button disabled={data.waiting != null} onClick={() => action(data.id, "expand")}
      className="flex h-9 shrink-0 items-center justify-center gap-1 border-t text-xs text-primary-hover hover:bg-surface-hover"><Search className="size-4" />搜索全部动态码</button>
  </>;
}

function LoginEntry({ data }: { data: Suggestions }) {
  const editing = data.mode === "login-entry";
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  return <form autoComplete="off" className="flex h-full flex-col gap-2 overflow-y-auto p-3"
    onKeyDown={e => {
      if (e.key === "Escape" && !e.nativeEvent.isComposing) action(data.id, "close");
    }}
    onSubmit={e => {
      e.preventDefault();
      const field = input.current;
      if (!editing || busy || !field?.value) return;
      setBusy(true);
      void invoke("popup_action", { id: data.id, action: "fill-entry", password: field.value })
        .catch(() => { setBusy(false); setFailed(true); });
      field.value = "";
    }}>
    <header className="flex items-center gap-1.5">
      <ShieldCheck className="size-4 shrink-0 text-primary-hover" />
      <strong className="shrink-0">LiteWarden</strong>
      <bdi className="min-w-0 flex-1 break-all text-fg-muted">{data.site}</bdi>
      <Close id={data.id} />
    </header>
    <div className="flex gap-2"><span className="text-fg-muted">账号</span>
      <bdi className="min-w-0 flex-1 truncate font-medium" title={data.login_account ?? ""}>{data.login_account}</bdi>
    </div>
    {editing ? <div className="relative">
      <input autoFocus required ref={input} type={visible ? "text" : "password"} maxLength={1024} spellCheck={false}
        autoComplete="off" aria-label="登录密码" placeholder="输入密码，按 Enter 填入网页"
        className="h-9 w-full rounded-lg border bg-surface-muted pl-3 pr-10 outline-none focus:border-primary" />
      <button type="button" className="absolute inset-y-0 right-0 px-3" aria-label={visible ? "隐藏密码" : "显示密码"}
        onClick={() => { setVisible(!visible); input.current?.focus(); }}>{visible ? <EyeOff className="size-4" /> : <Eye className="size-4" />}</button>
    </div> : <button type="button" className="flex h-9 shrink-0 items-center gap-2 rounded-lg border bg-surface-muted px-3 text-fg-muted hover:border-primary"
      onClick={() => action(data.id, "login-entry")}><KeyRound className="size-4 text-primary-hover" />在 LiteWarden 输入密码</button>}
    <footer className="mt-auto flex items-center justify-between gap-1 text-[11px]">
      {editing ? <>
        <span className="text-fg-muted">{failed ? "请重新输入" : "登录后确认保存"}</span>
        <button disabled={busy} className="rounded-lg bg-primary px-3 py-1.5 font-medium text-primary-fg">{busy ? "正在填入…" : "填入网页 ↵"}</button>
      </> : <>
        <button type="button" className="text-primary-hover" onClick={() => action(data.id, "expand")}>搜索密码库</button>
        <button type="button" className="text-primary-hover" onClick={() => action(data.id, "manual-save")}>手动保存</button>
      </>}
    </footer>
  </form>;
}

function EmbeddedAccounts({ data }: { data: Suggestions }) {
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (data.selected != null) list.current?.children[data.selected]?.scrollIntoView({ block: "nearest" });
  }, [data.selected]);
  const expand = () => action(data.id, "expand");
  return <>
    <Destination data={data} />
    <div ref={list} className="lw-scroll min-h-0 flex-1 overflow-y-auto px-1">
      {data.rows.map((row, index) => {
        const switchAccount = data.mode === "password" && row.accountAction === "switch";
        return <button key={index} type="button"
          className={"flex h-12 w-full items-center gap-2 rounded-lg px-2 hover:bg-surface-hover " + (data.selected === index ? "bg-primary-soft" : "")}
          onClick={() => action(data.id, "choose", index, switchAccount ? "both" : undefined)}>
          <Account row={row} />
          <span className="shrink-0 text-[11px] font-medium text-primary-hover">
            {switchAccount ? "切换并填充" : modes(data, row)[0] === "password" ? "填密码" : "填充"}
          </span>
        </button>;
      })}
      {!data.rows.length && <p className="px-2 py-3 text-fg-muted">暂无匹配账号</p>}
    </div>
    <div className="flex h-8 shrink-0 items-center border-t bg-surface-muted/60 px-1 text-[11px] text-fg-muted">
      <button className="flex h-full flex-1 items-center justify-center gap-1 hover:text-fg"
        onPointerDown={event => {
          if (event.isPrimary && event.button === 0) {
            event.preventDefault();
            expand();
          }
        }}
        onClick={event => { if (event.detail === 0) expand(); }}>
        {data.rows.length ? "其他登录信息" : "搜索密码库"}<ChevronDown className="size-3.5" />
      </button>
      <Close id={data.id} />
    </div>
  </>;
}

function Compact({ data }: { data: Suggestions }) {
  const locked = data.mode === "locked";
  const index = data.selected ?? 0;
  const row = data.rows[index];
  const expand = () => action(data.id, "expand");
  if (!locked && embeddedLogin(data)) return <EmbeddedAccounts data={data} />;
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
      <button
        onPointerDown={(event) => {
          // 非激活浮窗切换焦点时可能丢失 click。只在主指针按下时展开，键盘仍用 click。
          if (event.isPrimary && event.button === 0) {
            event.preventDefault();
            expand();
          }
        }}
        onClick={(event) => { if (event.detail === 0) expand(); }}
        className="flex flex-1 items-center justify-center gap-1 hover:bg-surface-hover hover:text-fg">
      {row ? "其他登录信息" : "搜索密码库"}<ChevronDown className="size-3.5" />
      </button>
      {row?.accountAction === "switch" && <button
        className="shrink-0 border-l px-2 text-primary-hover hover:bg-surface-hover"
        onClick={() => action(data.id, "choose", index, "both")}>切换并填充</button>}
      {data.login_account && <button className="border-l px-2 text-primary-hover hover:bg-surface-hover" onClick={() => action(data.id, "login-entry")}>手输密码</button>}
      <button className="border-l px-2 hover:bg-surface-hover hover:text-fg" onClick={() => action(data.id, "manual-save")}>{data.login_account ? "手动保存" : "保存登录信息"}</button>
    </div>}
  </>;
}

function SearchPanel({ data }: { data: Suggestions }) {
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState("");
  const initialCursor = embeddedLogin(data) ? -1 : 0;
  const [cursor, setCursor] = useState(initialCursor);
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
  const desktop = data.mode === "desktop";
  useEffect(() => {
    if (desktop && data.selected !== null) setCursor(data.selected);
  }, [desktop, data.selected]);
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
    if (!pointer || (desktop && !document.hasFocus())) return submit();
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
      if (count) setCursor(e.key === "ArrowDown" ? (cursor + 1) % count : cursor <= 0 ? count - 1 : cursor - 1);
    } else if ((e.altKey || !query) && (e.key === "ArrowLeft" || e.key === "ArrowRight") && choices.length) {
      setPreferred(choices[(choices.indexOf(mode) + (e.key === "ArrowRight" ? 1 : -1) + choices.length) % choices.length]);
    } else return;
    e.preventDefault();
  }}>
    <div className="flex h-11 shrink-0 items-center gap-2 px-2.5">
      <Search className="size-4 shrink-0 text-primary-hover" />
      <input ref={input} type="text" value={query} autoComplete="off" spellCheck={false}
        aria-label="搜索登录信息" placeholder={desktop ? "搜索此应用的账号、名称或简拼" : "搜索名称、账号、域名或简拼"}
        className="min-w-0 flex-1 bg-transparent text-[13px] outline-none placeholder:text-fg-muted"
        onChange={(e) => { setQuery(e.target.value); setCursor(initialCursor); }} />
      {!desktop && <button title="收起搜索" aria-label="收起搜索" onClick={collapse} className="rounded p-1 text-fg-muted hover:bg-surface-hover"><ChevronUp className="size-4" /></button>}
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
        {choices.length > 1 && "‹  "}{desktop ? data.field_label || labels.both : mode === "both" && current?.row.accountAction === "switch" ? "切换并填充" : mode ? labels[mode] : cursor < 0 ? "请选择账号" : "不可填"}{choices.length > 1 && "  ›"}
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
    {data.mode === "desktop" ? <SearchPanel key={data.id} data={data} /> : data.mode === "old" || data.mode === "identity" ? <FieldPanel data={data} /> : data.accounts && !data.expanded ? <SignupAccount key={data.id} data={data} /> : data.mode === "totp" ? (data.expanded ? <CodeSearch key={data.id} data={data} /> : <CodePanel data={data} />) : ["register", "registered", "resume", "partial", "refused"].includes(data.mode) ?
      <RegistrationSuggestion key={data.id} {...data} site={data.destination || data.site} /> :
      data.mode === "login-entry" || (!data.expanded && data.login_account && !data.rows.length) ? <LoginEntry key={data.id} data={data} /> :
      data.expanded ? <SearchPanel key={data.id} data={data} /> : <Compact data={data} />}
  </main>;
}
