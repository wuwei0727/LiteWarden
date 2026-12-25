import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Check, Eye, EyeOff, Folder, LoaderCircle, Pencil, ShieldCheck, X } from "lucide-react";
import type { VaultFolder } from "@/lib/tauri";

type Edit = { name: string; username: string; password: string; uri: string; folderId: string | null };
type Review = { signupAccounts?: [string, string] | null; loginReminder: boolean; manualChange: boolean; edit: Edit; account: string; folders: VaultFolder[]; partial: boolean; edited: boolean; users: string[]; originalOrigin: string | null };
type Match = { id: string; name: string; folderId: string | null; revision: string | null };
function request<T = void>(op: string, id: string, extra = {}) {
  return invoke<T>("login_save", { request: { op, id, ...extra } });
}

export default function LoginSave() {
  const [queue, setQueue] = useState<string[]>([]);
  const id = queue[0];
  // 仅保留最近一次暂停的界面状态，密码始终由后端内存草稿管理。
  const paused = useRef<{ id: string; editing: boolean; choice: string } | null>(null);
  useEffect(() => {
    const receive = async () => {
      const pending = await request<string | null>("pending", "");
      if (pending) setQueue(q => q.includes(pending) ? q : [...q, pending]);
    };
    const events = [
      listen("save-offer", () => void receive()),
      listen("vault-locked", () => {
        paused.current = null;
        setQueue([]);
        void request("hide", "");
      }),
    ];
    let active = true;
    void Promise.all(events).then(() => { if (active) void receive(); });
    return () => {
      active = false;
      events.forEach(p => void p.then(off => off()));
    };
  }, []);
  return id ? <ReviewPanel key={id} id={id} resume={paused.current?.id === id ? paused.current : null}
    pause={state => { paused.current = { id, ...state }; }} done={() => setQueue(q => q.filter(v => v !== id))} /> : null;
}

const control = "w-full min-w-0 rounded-lg border bg-bg px-2.5 py-1.5 text-[13px] text-fg outline-none focus:border-primary focus:ring-1 focus:ring-primary";
type PanelState = { editing: boolean; choice: string };
function ReviewPanel({ id, done, resume, pause }: {
  id: string; done: () => void; resume: PanelState | null; pause: (state: PanelState) => void;
}) {
  const resumeChoice = useRef(resume?.choice);
  const finishing = useRef(false);
  const dismissRequested = useRef<"park" | "pause" | null>(null);
  const pendingShow = useRef(Promise.resolve());
  const root = useRef<HTMLFormElement>(null);
  const [review, setReview] = useState<Review>();
  const [edit, setEdit] = useState<Edit>();
  const [editing, setEditing] = useState(false);
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [matches, setMatches] = useState<Match[]>();
  const [choice, setChoice] = useState("");
  const [customName, setCustomName] = useState(false);
  const [customFolder, setCustomFolder] = useState(false);
  const doneRef = useRef(done);
  doneRef.current = done;
  const target = matches?.find(m => m.id === choice);
  const name = !customName && target ? target.name : edit?.name ?? "";
  const folderId = !customFolder && target ? target.folderId : edit?.folderId;
  const data = edit && { ...edit, name, folderId: folderId ?? null };

  useEffect(() => {
    let live = true;
    request<Review>("load", id).then(r => {
      if (!live) return;
      setReview(r);
      setEdit(r.edit);
      setEditing(resume?.editing ?? (r.loginReminder || !r.edit.username || !r.edit.password || r.partial));
      setCustomName(r.edited);
      setCustomFolder(r.edited);
    }).catch(async () => {
      if (!live) return;
      await request("hide", id);
      doneRef.current();
    });
    return () => { live = false; };
  }, [id]);

  const uri = edit?.uri, username = edit?.username;
  useEffect(() => {
    if (uri === undefined) return;
    let live = true;
    const timer = setTimeout(() => {
      request<Match[]>("lookup", id, { uri, username }).then(rows => {
        if (!live) return;
        setMatches(rows);
        const saved = resumeChoice.current;
        resumeChoice.current = undefined;
        setChoice(saved === "new" || rows.some(m => m.id === saved && m.revision)
          ? saved! : rows.length === 1 && rows[0].revision ? rows[0].id : rows.length ? "" : "new");
      }).catch(e => { if (live) setError(String(e)); });
    }, 140);
    return () => { live = false; clearTimeout(timer); };
  }, [id, uri, username]);

  useLayoutEffect(() => {
    const form = root.current;
    if (!form) return;
    let last = 0;
    const resize = () => {
      if (finishing.current) return;
      const height = Math.ceil(form.getBoundingClientRect().height) + 6;
      if (height === last) return;
      last = height;
      pendingShow.current = pendingShow.current.then(async () => {
        if (!finishing.current && last === height) await request("show", id, { height });
      }).catch(() => {
        if (finishing.current) return;
        finishing.current = true;
        void request("hide", id);
        doneRef.current();
      });
    };
    // 隐藏的 WebView 不一定执行第一轮 ResizeObserver。
    resize();
    const observer = new ResizeObserver(resize);
    observer.observe(form);
    return () => observer.disconnect();
  }, [id, !!review]);

  async function dismiss(op: "park" | "pause" = "park") {
    dismissRequested.current = op;
    if (finishing.current || !data) return;
    finishing.current = true;
    setBusy(true);
    await pendingShow.current;
    if (op === "pause") pause({ editing, choice });
    try { await request(op, id, { edit: data }); }
    catch { await request("hide", id); }
    doneRef.current();
  }
  useEffect(() => {
    if (review && edit && dismissRequested.current && !finishing.current) {
      void dismiss(dismissRequested.current);
    }
  }, [review, edit]);
  const close = useRef(dismiss);
  close.current = dismiss;
  useEffect(() => {
    const unlisten = listen("save-dismiss", () => void close.current());
    const unpause = listen("save-pause", () => void close.current("pause"));
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") void close.current(); };
    document.addEventListener("keydown", key);
    return () => { void unlisten.then(off => off()); void unpause.then(off => off()); document.removeEventListener("keydown", key); };
  }, []);

  if (!edit || !review || !data) return null;
  function change(patch: Partial<Edit>) {
    setError("");
    if ("username" in patch || "uri" in patch) { resumeChoice.current = undefined; setMatches(undefined); setChoice(""); }
    if ("name" in patch) setCustomName(true);
    if ("folderId" in patch) setCustomFolder(true);
    setEdit(v => v && { ...v, ...patch });
  }
  let host = "", origin = "";
  try {
    const url = new URL(edit.uri);
    host = url.host;
    origin = url.origin;
  } catch { /* 编辑中的网址 */ }
  const users = origin === review.originalOrigin ? review.users : [];
  const ready = !!(matches && choice && name.trim() && edit.username.trim() && edit.password && !busy);
  const letter = (host.replace(/^www\./, "") || name).slice(0, 1).toUpperCase();
  const hue = Array.from(host).reduce((n, c) => (n * 31 + c.charCodeAt(0)) % 360, 216);
  let heading = target ? "更新登录信息？" : users.length && !edit.username ? "更新或新建登录信息" : "保存登录信息？";
  if (review.manualChange) heading = "密码修改成功了吗？";
  if (review.loginReminder) {
    heading = target ? "更新已保存的密码？" : matches?.length && !choice ? "请选择要更新的账号" : "保存这次登录？";
  }
  const label = target ? "更新" : "保存";

  return <div className="lw-scroll h-full overflow-y-auto [scrollbar-gutter:stable] bg-surface text-fg">
    <form ref={root} autoComplete="off" className="space-y-2.5 px-4 pt-4 pb-2 text-[13px]" onSubmit={async e => {
      e.preventDefault();
      if (!ready || finishing.current) return;
      finishing.current = true;
      setBusy(true);
      await pendingShow.current;
      setError("");
      try {
        await request("save", id, { edit: data, update: target?.id, revision: target?.revision, separate: choice === "new" && !!matches?.length });
        doneRef.current();
      } catch (err) {
        finishing.current = false;
        if (dismissRequested.current) {
          await dismiss(dismissRequested.current);
          return;
        }
        setBusy(false);
        setError(String(err).slice(0, 160));
      }
    }}>
      <header className="flex items-center gap-2">
        <ShieldCheck className="size-5 text-primary-hover" />
        <strong className="flex-1 text-[15px]">{heading}</strong>
        <button type="button" disabled={busy} title={review.loginReminder ? "关闭本次提醒" : "暂不保存，保留草稿"} aria-label="关闭" onClick={() => void dismiss()} className="rounded-lg p-1 hover:bg-surface-hover"><X className="size-4" /></button>
      </header>
      {review.loginReminder && <p className="text-xs leading-5 text-fg-muted">
        {review.partial ? "已保留在 LiteWarden 输入的密码。若之后在网页改过，请改为实际登录密码。" : review.edit.password ? "请确认登录成功，核对网站和账号后再保存。" : "登录成功后，请核对网站和账号，再输入本次密码。"}{target ? "密码未变可直接关闭。" : "登录失败请关闭。"}
      </p>}
      {review.manualChange && <p className="text-xs leading-5 text-fg-muted">若网站已确认改密成功，请输入实际使用的新密码，核对账号后再保存。取消或失败请关闭。</p>}
      <div className="flex items-center gap-3 rounded-xl border bg-surface-muted/50 p-2.5">
        <div className="grid size-10 shrink-0 place-items-center rounded-xl text-lg font-semibold text-white" style={{ background: `linear-gradient(135deg, hsl(${hue} 55% 48%), hsl(${hue + 32} 55% 35%))` }}>{letter || "•"}</div>
        <div className="min-w-0 flex-1">
          <bdi className="block truncate font-semibold" title={name}>{name || host}</bdi>
          <bdi className="block truncate text-xs text-fg-muted">{edit.username || "请补充账号"}</bdi>
          {host !== name && <bdi className="block truncate text-[11px] text-primary-hover" title={host}>{host}</bdi>}
        </div>
        <button type="button" disabled={busy} aria-expanded={editing} className="flex shrink-0 items-center gap-1 rounded-lg p-1.5 text-xs hover:bg-surface-hover" onClick={() => { setEditing(!editing); setVisible(false); }}>
          {editing ? <Check className="size-3.5" /> : <Pencil className="size-3.5" />}{editing ? "收起" : "编辑"}
        </button>
      </div>
      {review.signupAccounts && origin === review.originalOrigin && <div className="space-y-1.5">
        <label className="block text-xs text-fg-muted" htmlFor="primary-account">选择登录账号</label>
        <select id="primary-account" className={control} disabled={busy} value={review.signupAccounts.includes(edit.username) ? edit.username : ""}
          onChange={e => change({ username: e.target.value })}>
          <option disabled value="">自定义账号</option>
          {review.signupAccounts.map((value, i) => <option key={value} value={value}>{i ? "用户名" : "邮箱"} · {value}</option>)}
        </select>
        {review.signupAccounts.includes(edit.username) && <p className="break-all text-xs text-fg-muted">同时保存到自定义字段 · {review.signupAccounts.find(v => v !== edit.username)}</p>}
      </div>}
      {!!users.length && (editing || !edit.username) && <select aria-label="选择本站账号" disabled={busy} className={control}
        value={users.includes(edit.username) ? edit.username : ""}
        onChange={e => change({ username: e.target.value })}>
        <option value="">手动输入或新建账号</option>
        {users.map(user => <option key={user} value={user}>更新 · {user}</option>)}
      </select>}
      {editing && <fieldset disabled={busy} className="grid grid-cols-[40px_1fr] items-center gap-2 text-xs text-fg-muted">
        <label htmlFor="save-name">名称</label><input id="save-name" className={control} value={name} onChange={e => change({ name: e.target.value })} />
        <label htmlFor="save-uri">网址</label><input id="save-uri" className={control} value={edit.uri} onChange={e => change({ uri: e.target.value })} />
        <label htmlFor="save-user">账号</label><input id="save-user" className={control} value={edit.username} onChange={e => change({ username: e.target.value })} />
        <label htmlFor="save-pass">密码</label><div className="relative">
          <input id="save-pass" autoComplete="new-password" type={visible ? "text" : "password"} className={control + " pr-9"} value={edit.password} placeholder={review.loginReminder ? "请输入本次登录密码" : review.manualChange ? "请输入改密后的新密码" : "请输入要保存的密码"} onChange={e => change({ password: e.target.value })} />
          <button type="button" aria-label={visible ? "隐藏密码" : "显示密码"} onClick={() => setVisible(!visible)} className="absolute inset-y-0 right-0 px-2.5">{visible ? <EyeOff className="size-4" /> : <Eye className="size-4" />}</button>
        </div>
      </fieldset>}
      {!!matches?.length && <select aria-label="保存方式" disabled={busy} className={control} value={choice} onChange={e => setChoice(e.target.value)}>
        <option value="" disabled>发现相同账号，请选择条目</option>
        {matches.map(m => <option key={m.id} value={m.id} disabled={!m.revision}>更新 · {m.name} · {review.folders.find(f => f.id === m.folderId)?.name || "未分组"}</option>)}
        <option value="new">另存为新条目</option>
      </select>}
      <div className="flex items-center gap-2">
        <Folder className="size-4 shrink-0 text-fg-muted" />
        <select className={control + " flex-1"} disabled={busy} aria-label="分组" value={folderId ?? ""} onChange={e => change({ folderId: e.target.value || null })}>
          <option value="">未分组</option>
          {review.folders.map(f => <option key={f.id} value={f.id}>{f.name}</option>)}
        </select>
        <button className="flex min-w-20 items-center justify-center gap-1.5 rounded-lg bg-primary px-4 py-2 font-semibold text-primary-fg disabled:opacity-50" disabled={!ready}>
          {busy && <LoaderCircle className="size-4 animate-spin" />}{busy ? "同步中" : label}
        </button>
      </div>
      {error && <p role="alert" className="break-all text-xs text-red-500">{error}</p>}
      <footer className="flex gap-2 text-[11px] text-fg-muted">
        <span className="min-w-0 flex-1 truncate" title={review.account}>{review.account}</span>
        <span>{review.partial ? (review.loginReminder ? "请核对本次登录密码" : "未完整填入，请核对密码") : target ? "将更新所选条目的密码" : "请核对后保存 · 锁库清除草稿"}</span>
      </footer>
    </form>
  </div>;
}
