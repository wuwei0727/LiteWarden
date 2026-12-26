import { invoke } from "@tauri-apps/api/core";
import { useState, useMemo, useEffect, useRef } from "react";
import {
  ArrowLeft,
  ArrowRight,
  ShieldCheck,
  KeyRound,
  Copy,
  Files,
  GlobeLock,
  Smartphone,
  ScanFace,
  ShieldAlert,
  X,
} from "lucide-react";
import { duplicateGroups } from "./VaultActions";
import type { VaultSnapshot } from "@/lib/tauri";
import {
  audit,
  levels,
  checkExposure,
  groupReuse,
  compareReports,
  localReport,
  reminderKey,
  type Report,
} from "@/lib/securityCenter";

const colors = ["#e96a72", "#e7a350", "#929db0", "#32a5ae", "#20bc88"];
const button = "rounded-lg border border-border px-3 py-2 text-xs font-medium hover:bg-primary-soft";
type Props = {
  snapshot: VaultSnapshot;
  onView: (id: string, category: string) => void;
  onDuplicates: (groups: ReturnType<typeof duplicateGroups>, ids: Set<string>) => void;
};
export default function SecurityCenter({ snapshot, onView, onDuplicates }: Props) {
  const items = snapshot.ciphers;
  const duplicates = useMemo(() => duplicateGroups(items), [items]);
  const key = "security:v1:" + JSON.stringify([snapshot.profile.serverUrl, snapshot.profile.id]);
  const [storageError, setStorageError] = useState(false);
  const [ignored, setIgnored] = useState<Set<string>>(() => {
    try {
      return new Set(JSON.parse(localStorage.getItem(key + ":ignored") ?? "[]"));
    } catch {
      return new Set();
    }
  });
  const [showIgnored, setShowIgnored] = useState(false);
  const [previous] = useState<Report | undefined>(() => {
    try {
      const value = JSON.parse(localStorage.getItem(key) ?? "null");
      if (Number.isFinite(value?.time) && Array.isArray(value.keys)) return value;
    } catch {
      return undefined;
    }
  });
  function persist(id: string, value: unknown) {
    try {
      localStorage.setItem(id, JSON.stringify(value));
    } catch {
      setStorageError(true);
    }
  }
  function toggle(id: string) {
    const next = new Set(ignored);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setIgnored(next);
    persist(key + ":ignored", [...next]);
  }
  const [assessment, setAssessment] = useState<{ items: typeof items; scores?: Map<string, number> }>();
  useEffect(() => {
    let worker: Worker | undefined;
    const fail = () => {
      worker?.terminate();
      setAssessment({ items });
    };
    try {
      worker = new Worker(new URL("../lib/strength.worker.ts", import.meta.url), { type: "module" });
      worker.onerror = fail;
      worker.onmessage = ({ data }: MessageEvent<[string, number][]>) => {
        worker?.terminate();
        setAssessment({ items, scores: new Map(data) });
      };
      worker.postMessage(
        items
          .filter((c) => !c.deleted && c.cipherType === 1 && c.password)
          .map((c) => [c.id, c.password!.slice(0, 64), c.username ?? "", c.name]),
      );
    } catch {
      fail();
    }
    return () => worker?.terminate();
  }, [items]);
  const scores = assessment?.items === items ? assessment.scores : undefined;
  const status = scores ? "" : assessment?.items === items ? "评估失败" : "评估中…";
  const rows = useMemo(() => audit(items, scores), [items, scores]);
  const report = useMemo(() => (scores ? localReport(rows) : undefined), [rows, scores]);
  useEffect(() => {
    if (report) persist(key, report);
  }, [key, report]);
  const changes = report && compareReports(report, previous);
  const [view, setView] = useState("");
  const reviewingDuplicates = view === "重复条目";
  const [marked, setMarked] = useState(new Set<string>());
  useEffect(() => setMarked(new Set()), [items, view]);
  const canRemove = marked.size > 0 && duplicates.every(group => group.some(c => !marked.has(c.id)));
  const [detailId, setDetailId] = useState<string | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const detail = rows.find(({ c }) => c.id === detailId);
  useEffect(() => {
    if (detail) dialog.current?.showModal();
    else dialog.current?.close();
  }, [detail?.c.id]);
  const [consent, setConsent] = useState(false);
  const [progress, setProgress] = useState("");
  const [error, setError] = useState("");
  const [result, setResult] = useState<{ items: VaultSnapshot["ciphers"]; hits: Set<string> }>();
  const hits = result?.items === snapshot.ciphers ? result.hits : undefined;
  const scan = useRef<AbortController | null>(null);
  useEffect(() => {
    setProgress("");
    setConsent(false);
    setResult(undefined);
    setError("");
    return () => {
      scan.current?.abort();
      scan.current = null;
    };
  }, [snapshot.ciphers]);
  function cancel() {
    scan.current?.abort();
    scan.current = null;
    setProgress("");
    setConsent(false);
  }
  async function start() {
    if (scan.current) return;
    const task = new AbortController();
    scan.current = task;
    setConsent(false);
    setError("");
    setResult(undefined);
    setProgress("准备查询…");
    try {
      const found = await checkExposure(snapshot.ciphers, task.signal, (i, n) => {
        if (!task.signal.aborted) setProgress("查询中 " + (i + 1) + " / " + n);
      }, prefix => invoke<string>("exposure_range", { prefix }));
      if (!task.signal.aborted) setResult({ items: snapshot.ciphers, hits: found });
    } catch (err) {
      if (!task.signal.aborted) setError(String(err).includes("联网权限") ? "已禁止泄露检查，请在「关于与更新 → 联网权限」中开启。" : "本次查询未完成，请检查网络后重试。");
    } finally {
      if (scan.current === task) {
        scan.current = null;
        setProgress("");
      }
    }
  }
  const distribution = levels
    .map((name, i) => ({ name, color: colors[i], items: rows.filter((r) => r.level === i) }))
    .reverse();
  const total = rows.filter((r) => r.c.password).length;
  const cards = [
    {
      name: "泄露密码",
      icon: ShieldAlert,
      items: rows.filter((r) => hits?.has(r.c.id)),
      tip: "通过 HIBP 检查密码是否出现在已知泄露数据中。",
      advice: "命中仅表示密码曾公开泄露，无法确定哪个账号受到影响。建议前往网站更换。",
    },
    {
      name: "弱密码",
      icon: KeyRound,
      items: rows.filter((r) => r.level !== null && r.level < 2),
      tip: "优先更换过短、常见或规律明显的密码。",
      advice: "建议在对应网站设置更长、随机且独立的密码。",
    },
    {
      name: "重复使用的密码",
      icon: Copy,
      items: rows.filter((r) => r.reuse > 1),
      tip: "多个条目使用同一密码。建议每个账号单独设置。",
      advice: "统计涉及的条目数。同一账号的多份记录也可能被计入。",
    },
    {
      name: "HTTP 网址",
      icon: GlobeLock,
      items: rows.filter((r) => r.http),
      tip: "已保存的网址中包含 HTTP 地址。",
      advice: "请先核对网站是否支持 HTTPS，再决定是否修改记录。",
    },
    {
      name: "双因素认证",
      icon: Smartphone,
      items: rows.filter((r) => r.totp),
      tip: "库中未记录动态码或通行密钥，可到网站核对。",
      advice: "依据 2FA Directory 离线名单。网站可能支持验证器动态码，请核对是否已在其他设备启用。",
    },
    {
      name: "通行密钥",
      icon: ScanFace,
      items: rows.filter((r) => r.passkey),
      tip: "未在本库保存通行密钥。若网站支持，可考虑启用。",
      advice: "依据 Passkeys Directory 离线名单。网站可能支持无密码登录，请核对当前账号和设备。",
    },
  ].map((card) => {
    const active = card.items.filter((r) => !ignored.has(reminderKey(card.name, r.c)));
    return {
      ...card,
      items: active,
      hidden: card.items.filter((r) => ignored.has(reminderKey(card.name, r.c))),
    };
  });
  const card = cards.find((c) => c.name === view);
  const list =
    (showIgnored ? card?.hidden : card?.items) ?? distribution.find((d) => d.name === view)?.items ?? [];
  const grouped = view === "重复使用的密码";
  const groups = grouped ? groupReuse(list) : [list];
  const online = view === cards[0].name;
  return (
    <main className="min-w-0 flex-1 overflow-y-auto bg-bg p-4 text-fg md:p-6">
      <div className="mx-auto max-w-5xl space-y-5">
        <header className="flex items-center gap-3">
          {view ? (
            <button
              className={button}
              aria-label="返回安全中心"
              onClick={() => {
                cancel();
                setShowIgnored(false);
                setView("");
              }}
            >
              <ArrowLeft size={18} />
            </button>
          ) : (
            <ShieldCheck className="text-primary" size={26} />
          )}
          <div>
            <h2 className="text-lg font-semibold">
              {reviewingDuplicates ? view : card?.name || (view ? "密码强度 · " + view : "安全中心")}
            </h2>
            <p className="mt-1 text-xs text-fg-muted">{reviewingDuplicates ? "个人登录项" : "只读建议"} · 本机分析 · 不含回收站</p>
          </div>
        </header>
        {storageError && <p role="alert">本机记录写入失败，本次变化可能无法保留。</p>}
        {!view ? (
          <>
            <div className="flex flex-wrap items-center gap-3 text-xs text-fg-muted" role="status">
              {report && changes ? (
                <>
                  <span>本次检查 {new Date(report.time).toLocaleString()}</span>
                  {previous ? (
                    <>
                      <span>上次 {new Date(previous.time).toLocaleString()}</span>
                      <strong className="text-fg">
                        新增 {changes.added} · 不再检出 {changes.resolved}
                      </strong>
                    </>
                  ) : (
                    <span>首次检查</span>
                  )}
                  <span>统计弱密码、复用和 HTTP 风险，含已忽略项</span>
                </>
              ) : (
                status
              )}
            </div>
            <section className="rounded-2xl border border-border bg-surface p-5">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">密码强度</h3>
                <span className="text-xs text-fg-muted">{total} 条含密码的登录信息</span>
              </div>
              <div className="my-4 flex h-4 gap-0.5 overflow-hidden rounded-md bg-surface-muted">
                {distribution.map(
                  (d) =>
                    d.items.length > 0 && (
                      <button
                        key={d.name}
                        aria-label={d.name + " " + d.items.length + " 条"}
                        disabled={!scores}
                        onClick={() => setView(d.name)}
                        style={{ background: d.color, flex: d.items.length }}
                      />
                    ),
                )}
              </div>
              <div className="flex flex-wrap gap-2">
                {distribution.map((d) => (
                  <button
                    key={d.name}
                    disabled={!scores}
                    onClick={() => setView(d.name)}
                    className="flex items-center gap-2 rounded-lg bg-surface-muted px-3 py-2 text-xs hover:text-primary"
                  >
                    <i className="h-2 w-2 rounded-full" style={{ background: d.color }} />
                    {d.name}
                    <b>{scores ? d.items.length : "—"}</b>
                  </button>
                ))}
              </div>
              <p className="mt-3 text-xs text-fg-muted">
                使用 zxcvbn 结合长度、常见模式和账号信息估算，最多分析前 64
                个字符。强度高的密码也可能被复用或泄露。
              </p>
            </section>
            {[0, 4].map((start) => (
              <section key={start}>
                <h3 className="mb-3 text-sm font-semibold">{start ? "建议核对" : "风险检查"}</h3>
                <div className={"grid gap-3 sm:grid-cols-2 " + (start ? "xl:grid-cols-3" : "xl:grid-cols-4")}>
                  {cards.slice(start, start ? 6 : 4).map(({ name, items, hidden, icon: Icon, tip }) => (
                    <button
                      key={name}
                      className="flex flex-col rounded-2xl border border-border bg-surface p-4 text-left hover:border-primary"
                      disabled={name === "弱密码" && !scores}
                      onClick={() => setView(name)}
                    >
                      <div className="flex w-full items-center justify-between">
                        <strong className="text-2xl tabular-nums">
                          {name === cards[0].name && !hits
                            ? "未检查"
                            : name === "弱密码" && status
                              ? status
                              : items.length}
                        </strong>
                        <Icon
                          size={22}
                          className={
                            start ? "text-primary" : items.length ? "text-danger" : "text-fg-muted"
                          }
                        />
                      </div>
                      <h4 className="my-2 text-sm font-semibold">
                        {name}
                        {name === "重复使用的密码" &&
                          items.length > 0 &&
                          " · " + groupReuse(items).length + " 组"}
                      </h4>
                      {hidden.length > 0 && (
                        <span className="text-xs text-fg-muted">已忽略 {hidden.length} 条</span>
                      )}
                      <p className="text-xs leading-5 text-fg-muted">{tip}</p>
                    </button>
                  ))}
                  {start === 4 && (
                    <button
                      className="flex flex-col rounded-2xl border border-border bg-surface p-4 text-left hover:border-primary"
                      onClick={() => setView("重复条目")}
                    >
                      <div className="flex w-full items-center justify-between">
                        <strong className="text-2xl tabular-nums">{duplicates.flat().length}</strong>
                        <Files size={22} className="text-primary" />
                      </div>
                      <h4 className="my-2 text-sm font-semibold">重复条目 · {duplicates.length} 组</h4>
                      <p className="text-xs leading-5 text-fg-muted">查找全库中内容相同的个人登录项，每组至少保留一条。</p>
                    </button>
                  )}
                </div>
              </section>
            ))}
          </>
        ) : reviewingDuplicates ? (
          <>
            <p className="text-sm leading-6 text-fg-muted">
              名称、账号、密码、网址、备注和自定义字段都相同的条目归为一组。跳过含通行密钥、动态码或桌面规则的条目。每组至少保留一条。
            </p>
            <div className="overflow-hidden rounded-xl border border-border bg-surface">
              <p className="bg-surface-muted p-3 text-xs text-fg-muted">
                {duplicates.flat().length} 条记录 · {duplicates.length} 组
              </p>
              <div className="flex flex-wrap items-center gap-2 p-2 text-xs">
                <span className="mr-auto pl-2 text-fg-muted" aria-live="polite">已选 {marked.size} 条</span>
                <button className={button} disabled={!marked.size} onClick={() => setMarked(new Set())}>
                  清空选择
                </button>
                <button
                  className={button + " text-danger disabled:opacity-50"}
                  disabled={!canRemove}
                  onClick={() => onDuplicates(duplicates, marked)}
                >
                  {marked.size && !canRemove ? "每组请至少保留一条" : "将勾选项移入回收站"}
                </button>
              </div>
              {!duplicates.length && <p className="border-t border-border p-6 text-center text-sm text-fg-muted">未找到重复条目</p>}
              {duplicates.map((group, i) => (
                <section key={group[0].id}>
                  <h4 className="bg-surface-muted px-4 py-2 text-xs font-semibold">第 {i + 1} 组 · 共 {group.length} 条</h4>
                  {group.map(c => (
                    <div key={c.id} className="flex items-center border-t border-border pr-3">
                      <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-3 px-4 py-3 hover:bg-primary-soft has-checked:bg-primary-soft">
                        <input
                          type="checkbox"
                          className="size-4 shrink-0 accent-primary"
                          checked={marked.has(c.id)}
                          onChange={() => setMarked(prev => {
                            const next = new Set(prev);
                            if (next.has(c.id)) next.delete(c.id);
                            else next.add(c.id);
                            return next;
                          })}
                        />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-medium">{c.name}{c.favorite && " ★"}</span>
                          <span className="block truncate text-xs text-fg-muted">{c.username}</span>
                        </span>
                        <span className="max-w-[40%] text-right text-xs text-fg-muted">
                          <span className="block truncate">{snapshot.folders.find(f => f.id === c.folderId)?.name ?? "未分组"}</span>
                          <span className="block truncate">{new Date(c.revisionDate!).toLocaleString()}</span>
                        </span>
                      </label>
                      <button className="flex items-center gap-2 px-2 py-3 text-xs text-primary" aria-haspopup="dialog" onClick={() => setDetailId(c.id)}>
                        查看条目 <ArrowRight size={14} />
                      </button>
                    </div>
                  ))}
                </section>
              ))}
            </div>
          </>
        ) : (
          <>
            <p className="text-sm leading-6 text-fg-muted">
              {card?.advice ?? "密码强度为本地估算，点击条目可查看详情。"}
            </p>
            {online && (
              <div className="space-y-3 rounded-xl border border-border bg-surface p-4 text-sm">
                <p>
                  只有手动确认后才会联网检查。仅向 Have I Been Pwned 发送密码 SHA-1 哈希的前 5
                  位，在本机比对其余部分。服务方可见你的 IP，不发送账号、网址或完整密码。
                </p>
                {error && (
                  <p role="alert" className="text-danger">
                    {error}
                  </p>
                )}
                {progress ? (
                  <div>
                    {progress}{" "}
                    <button className={button} onClick={cancel}>
                      停止查询
                    </button>
                  </div>
                ) : consent ? (
                  <div className="space-x-3">
                    <button className={button} onClick={cancel}>
                      取消
                    </button>
                    <button className={button} onClick={() => void start()}>
                      同意并检查本次 {total} 条密码
                    </button>
                  </div>
                ) : (
                  <button className={button} disabled={!total} onClick={() => setConsent(true)}>
                    {hits ? "重新检查" : "联网检查"}
                  </button>
                )}
              </div>
            )}
            {(!online || hits) && (
              <div className="overflow-hidden rounded-xl border border-border bg-surface">
                <p className="bg-surface-muted p-3 text-xs text-fg-muted">
                  {list.length} 条记录{online ? " · 未命中不代表绝对安全" : ""}
                </p>
                {card && (
                  <div className="flex gap-2 p-2">
                    <button
                      className={button}
                      aria-pressed={!showIgnored}
                      disabled={!showIgnored}
                      onClick={() => setShowIgnored(false)}
                    >
                      待核对 {card.items.length}
                    </button>
                    <button
                      className={button}
                      aria-pressed={showIgnored}
                      disabled={showIgnored}
                      onClick={() => setShowIgnored(true)}
                    >
                      已忽略 {card.hidden.length}
                    </button>
                  </div>
                )}
                {groups.map((group, i) => (
                  <section key={group[0]?.group ?? i}>
                    {grouped && (
                      <h4 className="bg-surface-muted px-4 py-2 text-xs font-semibold">
                        第 {i + 1} 组 · 共 {group[0].reuse} 条使用相同密码
                      </h4>
                    )}
                    {group.map(({ c, totp, passkey }) => (
                      <div key={c.id} className="flex items-center border-t border-border pr-3">
                        <button
                          key={c.id}
                          onClick={() => setDetailId(c.id)}
                          aria-haspopup="dialog"
                          className="flex min-w-0 flex-1 items-center gap-3 px-4 py-3 text-left hover:bg-primary-soft"
                        >
                          <div className="min-w-0 flex-1">
                            <p className="truncate text-sm font-medium">{c.name}</p>
                            <p className="truncate text-xs text-fg-muted">{c.username}</p>
                          </div>
                          {(view === "双因素认证" || view === "通行密钥") && (
                            <span className="max-w-[30%] truncate text-xs text-fg-muted">
                              {view === "双因素认证" ? totp : passkey}
                            </span>
                          )}
                          <span className="text-xs text-primary">查看条目</span>
                          <ArrowRight size={14} />
                        </button>
                        {card && (
                          <button className={button} onClick={() => toggle(reminderKey(view, c))}>
                            {showIgnored ? "恢复提醒" : "忽略提醒"}
                          </button>
                        )}
                      </div>
                    ))}
                  </section>
                ))}
              </div>
            )}
          </>
        )}
      </div>
      <dialog
        ref={dialog}
        aria-labelledby="security-detail-name"
        onClose={() => setDetailId(null)}
        className="m-auto max-h-[85vh] w-[440px] max-w-[92vw] overflow-auto rounded-2xl border border-border bg-surface p-5 text-sm text-fg shadow-xl backdrop:bg-black/45"
      >
        {detail && (
          <>
            <header className="flex items-start justify-between gap-3">
              <div className="min-w-0 break-all">
                <h3 className="text-base font-semibold" id="security-detail-name">
                  {detail.c.name}
                </h3>
                <p className="mt-1 text-fg-muted">{detail.c.username || "未填写账号"}</p>
              </div>
              <button
                className="rounded p-1 hover:bg-surface-muted"
                aria-label="关闭详情"
                onClick={() => dialog.current?.close()}
              >
                <X size={18} />
              </button>
            </header>
            <dl className="my-4 grid grid-cols-[auto_1fr] gap-x-5 gap-y-3 rounded-xl bg-surface-muted p-4 text-xs">
              <dt>密码强度</dt>
              <dd>
                {detail.level === null ? (detail.c.password ? status : "没有密码") : levels[detail.level]}
                {detail.reuse > 1 && ` · ${detail.reuse} 条记录共用`}
              </dd>
              <dt>动态码</dt>
              <dd>{detail.c.hasTotp ? "已保存" : "本库未记录"}</dd>
              <dt>通行密钥</dt>
              <dd>{detail.c.passkeys.length} 个</dd>
              <dt>关联网址</dt>
              <dd className="min-w-0 space-y-1 break-all">
                {detail.c.uris
                  .filter((uri) => /^https?:\/\//i.test(uri.trim()))
                  .map((uri, i) => (
                    <p key={i}>{uri.split(/[?#]/)[0]}</p>
                  ))}
                {!detail.web && "未记录 HTTP 或 HTTPS 网址"}
              </dd>
            </dl>
            <p className="text-xs leading-5 text-fg-muted">
              {reviewingDuplicates ? "请核对账号和网址，确认需要保留的条目。" : card?.advice ?? "请在对应网站核对密码安全性。"}
            </p>
            <footer className="mt-5 flex flex-wrap justify-end gap-2">
              <button
                className={button}
                onClick={() => {
                  dialog.current?.close();
                  setDetailId(null);
                  onView(detail.c.id, view);
                }}
              >
                在密码库中打开
              </button>
              <button
                className="rounded-lg bg-primary px-3 py-2 text-xs text-white"
                onClick={() => dialog.current?.close()}
              >
                返回列表
              </button>
            </footer>
          </>
        )}
      </dialog>
    </main>
  );
}
