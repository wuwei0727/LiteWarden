import { useCallback, useEffect, useRef, useState } from "react";
import { ChevronRight, CircleHelp, FileCheck2, Globe, RefreshCw, Search, Trash2 } from "lucide-react";
import { draftRequest, draftSources, ReviewPanel, type PanelState } from "./LoginSave";

type Draft = { source: keyof typeof draftSources; id: string; site: string; username: string; partial: boolean; hasPassword: boolean };

export default function DraftsView() {
  const [rows, setRows] = useState<Draft[]>();
  const [warning, setWarning] = useState("");
  const [query, setQuery] = useState("");
  const [help, setHelp] = useState(false);
  const [legacy, setLegacy] = useState(false);
  const [selected, setSelected] = useState("");
  const [discard, setDiscard] = useState("");
  const [removing, setRemoving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const generation = useRef(0);
  const choices = useRef(new Map<string, PanelState>());
  const refresh = useCallback(async () => {
    const current = ++generation.current;
    try {
      const result = await draftRequest<Draft[] | { rows: Draft[]; warning: string | null }>("list", "");
      if (generation.current !== current) return;
      const items = Array.isArray(result) ? result : result.rows;
      setLegacy(Array.isArray(result));
      setWarning(Array.isArray(result) ? "请重启开发版启用加密存储。当前草稿仍会在锁库或退出时清除。" : result.warning || "");
      for (const id of choices.current.keys()) {
        if (!items.some(row => row.id === id)) choices.current.delete(id);
      }
      setRows(items);
      if (items.length < 6) setQuery("");
      setError("");
      setSelected(id => items.some(row => row.id === id) ? id : "");
      setDiscard(id => items.some(row => row.id === id) ? id : "");
    } catch (err) {
      if (generation.current === current) setError(String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
    window.addEventListener("focus", refresh);
    return () => { generation.current++; window.removeEventListener("focus", refresh); };
  }, [refresh]);

  async function remove(id: string) {
    setRemoving(true);
    try {
      if (id === "all") {
        await draftRequest("clear", "", { ids: rows?.map(row => row.id) });
      } else {
        await draftRequest("discard", id);
      }
      setDiscard("");
      setNotice(id === "all" ? "已清空本机草稿" : "已丢弃草稿");
      await refresh();
    } catch (err) {
      setError(String(err));
    } finally { setRemoving(false); }
  }

  const term = query.trim().toLowerCase();
  const visible = rows?.filter(row => [row.site, row.username, draftSources[row.source]]
    .some(value => value.toLowerCase().includes(term)));
  const iconButton = "rounded-lg p-2 text-fg-muted hover:bg-surface-hover hover:text-fg disabled:opacity-40";
  const confirm = (id: string) => <div className="flex flex-wrap items-center gap-2 text-xs">
    <span className="text-danger">{id === "all" ? `清空全部 ${rows?.length} 条草稿？` : "丢弃这条草稿？"}无法恢复</span>
    <button disabled={removing} className="rounded-lg border bg-surface px-3 py-1.5" onClick={() => setDiscard("")}>取消</button>
    <button disabled={removing} className="rounded-lg bg-red-600 px-3 py-1.5 text-white" onClick={() => void remove(id)}>
      {id === "all" ? "确认清空" : "确认丢弃"}
    </button>
  </div>;

  return <section className="lw-scroll min-w-0 flex-1 overflow-y-auto bg-bg text-fg">
    <div className="mx-auto max-w-4xl space-y-4 px-5 py-6 lg:p-8">
      <header className="relative flex flex-wrap items-center gap-2">
        <h1 className="flex items-center gap-2 text-lg font-semibold">待保存草稿
          {!!rows?.length && <span className="rounded-full bg-primary-soft px-2 py-0.5 text-xs text-primary">{rows.length}</span>}
        </h1>
        <div onMouseEnter={() => setHelp(true)} onMouseLeave={() => setHelp(false)}
          onFocus={() => setHelp(true)} onBlur={() => setHelp(false)}
          onKeyDown={e => { if (e.key === "Escape") setHelp(false); }}>
          <button className={iconButton} aria-label="草稿说明" aria-describedby="draft-help" onClick={() => setHelp(true)}>
            <CircleHelp className="size-4" />
          </button>
          <div id="draft-help" role="tooltip" hidden={!help} className="absolute left-0 top-full z-20 w-full max-w-sm pt-1">
            <div className="space-y-2 rounded-xl border bg-surface p-4 text-xs leading-5 text-fg-muted shadow-lg">
              <p className="font-medium text-fg">{legacy ? "当前版本仅在内存中暂存草稿。" : warning || "草稿仅在本机加密保存，不同步云端。锁库或退出后仍保留，确认保存后才写入密码库。"}</p>
              <p>注册、改密或登录时，通过 LiteWarden 填入的新密码会暂存。直接在网页输入时，草稿可能只有网址和账号。</p>
              <p>保存成功或丢弃后移除。关闭未填密码的登录或改密提醒时会清理该提醒。清空草稿不影响密码库条目。</p>
            </div>
          </div>
        </div>
        {!selected && <div className="ml-auto flex items-center gap-2">
          {!!rows?.length && !term && !legacy && <button disabled={removing} className="rounded-lg px-2 py-2 text-xs text-fg-muted hover:text-danger"
            onClick={() => { setNotice(""); setDiscard("all"); }}>清空草稿</button>}
          <button title="刷新" aria-label="刷新" disabled={removing} className={iconButton} onClick={() => { setNotice(""); void refresh(); }}>
            <RefreshCw className="size-4" />
          </button>
        </div>}
      </header>
      {warning && <p role="alert" className="text-sm text-danger">{warning}</p>}
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
      {notice && <p role="status" className="text-sm text-primary">{notice}</p>}
      <div className="overflow-hidden rounded-xl border bg-surface">
        {!selected && rows && rows.length >= 6 && <div className="border-b px-4 py-2">
          <label className="flex min-w-0 items-center gap-2 rounded-lg border bg-bg px-2.5 py-1.5 text-xs text-fg-muted focus-within:border-primary">
            <Search className="size-3.5" /><input type="search" aria-label="搜索草稿" placeholder="搜索网站、账号或来源" className="min-w-0 flex-1 bg-transparent text-fg outline-none"
              value={query} onChange={e => { setQuery(e.target.value); setDiscard(""); }} />
          </label>
        </div>}
        {!selected && discard === "all" && <div className="flex justify-end border-b p-3">{confirm("all")}</div>}
        {selected ? <ReviewPanel key={selected} id={selected} embedded
          resume={choices.current.get(selected)}
          pause={state => choices.current.set(selected, state)}
          done={saved => {
            setSelected("");
            setNotice(saved ? "核对完成，草稿已移出列表" : "");
            void refresh();
          }} /> : !rows ? <p className="p-5 text-sm text-fg-muted">{error ? "草稿加载失败，请刷新" : "正在读取草稿…"}</p>
          : !rows.length ? <div className="flex items-center gap-4 px-5 py-8 sm:px-7">
            <span className="grid size-12 shrink-0 place-items-center rounded-2xl bg-primary-soft text-primary"><FileCheck2 className="size-6" /></span>
            <div>
              <h2 className="text-sm font-semibold">{warning && !legacy ? "没有可显示的草稿" : "暂无待核对的草稿"}</h2>
              <p className="mt-1 text-xs leading-5 text-fg-muted">注册、登录或修改密码时，待核对的信息会显示在这里。</p>
            </div>
          </div> : !visible?.length ? <p className="p-6 text-center text-sm text-fg-muted">没有匹配的草稿</p>
          : <ul className="divide-y">
            {visible.map(row => <li key={row.id} className="flex flex-wrap items-center gap-3 px-4 py-3 hover:bg-surface-hover/50">
              <span className="grid size-9 place-items-center rounded-xl bg-primary-soft text-primary"><Globe className="size-4" /></span>
              <div className="min-w-0 flex-1 basis-40">
                <bdi className="block truncate text-sm font-semibold" title={row.site}>{row.site}</bdi>
                <p className="mt-1 flex gap-2 text-xs text-fg-muted"><span className="shrink-0">{draftSources[row.source]}</span>·<bdi className="truncate">{row.username || "待补充账号"}</bdi></p>
              </div>
              <div className="ml-auto flex flex-wrap items-center gap-2 text-xs">
                {discard === row.id ? confirm(row.id) : <>
                  <span className="rounded-md bg-surface-muted px-2 py-1 text-fg-muted">{!row.hasPassword ? "待补密码" : row.partial ? "需核对密码" : "已暂存密码"}</span>
                  <button disabled={removing} className="flex items-center rounded-lg px-2 py-2 font-medium text-primary hover:bg-primary-soft" onClick={() => { setNotice(""); setDiscard(""); setSelected(row.id); }}>核对<ChevronRight className="size-3.5" /></button>
                  <button disabled={removing} title="丢弃草稿" aria-label={`丢弃 ${row.site} 草稿`} className={iconButton + " hover:text-danger"} onClick={() => { setNotice(""); setDiscard(row.id); }}><Trash2 className="size-4" /></button>
                </>}
              </div>
            </li>)}
          </ul>}
      </div>
    </div>
  </section>;
}
