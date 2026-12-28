import { useCallback, useEffect, useRef, useState } from "react";
import { FileCheck2, Globe, RefreshCw, Trash2 } from "lucide-react";
import { draftRequest, draftSources, ReviewPanel, type PanelState } from "./LoginSave";

type Draft = { source: keyof typeof draftSources; id: string; site: string; username: string; partial: boolean; hasPassword: boolean };

export default function DraftsView() {
  const [rows, setRows] = useState<Draft[]>();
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
      const items = await draftRequest<Draft[]>("list", "");
      if (generation.current !== current) return;
      for (const id of choices.current.keys()) {
        if (!items.some(row => row.id === id)) choices.current.delete(id);
      }
      setRows(items);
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
      await draftRequest("discard", id);
      setDiscard("");
      setNotice("已丢弃草稿，密码库中的条目未改动");
      await refresh();
    } catch (err) {
      setError(String(err));
    } finally { setRemoving(false); }
  }

  return <section className="lw-scroll min-w-0 flex-1 overflow-y-auto bg-bg">
    <div className="mx-auto max-w-3xl space-y-5 px-5 py-6 lg:p-8">
      <header className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="flex items-center gap-2 text-lg font-semibold">待保存草稿
            {rows && <span className="rounded-full bg-primary-soft px-2 py-0.5 text-xs text-primary">{rows.length}</span>}
          </h1>
          <p className="mt-1 text-xs leading-5 text-fg-muted">仅暂存在本机内存，锁库或退出后清除。确认保存后才会写入密码库。</p>
        </div>
        {!selected && <button className="flex items-center gap-1.5 rounded-lg border bg-surface px-3 py-2 text-xs hover:bg-surface-hover" onClick={() => { setNotice(""); void refresh(); }}>
          <RefreshCw className="size-3.5" />刷新
        </button>}
      </header>
      {!selected && <details className="text-xs leading-6 text-fg-muted">
        <summary className="w-fit cursor-pointer text-primary">哪些操作会产生草稿？</summary>
        <div className="mt-2 space-y-1 rounded-xl border bg-surface px-4 py-3">
          <p>注册或改密时，用浮窗填入生成的密码或自己输入的新密码，会留下待核对的草稿。</p>
          <p>登录时，在 LiteWarden 中输入密码并填充成功，会暂存网址、账号和密码。直接在网页输入时，登录提醒可能只有网址和账号。</p>
          <p>点击“保存登录信息”可手动建草稿。没有关联到本次输入的密码时，需要补填。正常填入已有账号不会重复建草稿。</p>
        </div>
      </details>}
      {error && <p role="alert" className="text-sm text-red-500">{error}</p>}
      {notice && <p role="status" className="text-sm text-primary">{notice}</p>}
      <div className="overflow-hidden rounded-xl border bg-surface">
        {selected ? <ReviewPanel key={selected} id={selected} embedded
          resume={choices.current.get(selected)}
          pause={state => choices.current.set(selected, state)}
          done={saved => {
            setSelected("");
            setNotice(saved ? "核对完成，草稿已移出列表" : "");
            void refresh();
          }} /> : !rows ? <p className="p-5 text-sm text-fg-muted">{error ? "草稿加载失败，请刷新" : "正在读取草稿…"}</p>
          : !rows.length ? <div className="flex flex-col items-center px-6 py-14 text-center">
            <FileCheck2 className="mb-3 size-8 text-fg-muted" />
            <h2 className="text-sm font-semibold">暂无待保存草稿</h2>
            <p className="mt-1 text-xs text-fg-muted">注册、登录或改密时留下的待核对信息会显示在这里。</p>
          </div> : <ul className="divide-y">
            {rows.map(row => <li key={row.id} className="flex flex-wrap items-center gap-3 p-4">
              <span className="grid size-10 place-items-center rounded-xl bg-primary-soft text-primary"><Globe className="size-5" /></span>
              <div className="min-w-0 flex-1">
                <bdi className="block truncate text-sm font-semibold" title={row.site}>{row.site}</bdi>
                <bdi className="mt-1 block truncate text-xs text-fg-muted">{row.username || "待补充账号"}</bdi>
                <span className="text-xs text-fg-muted">{draftSources[row.source]}</span>
              </div>
              <div className="ml-auto flex flex-wrap items-center gap-2 text-xs">
                {discard === row.id ? <>
                  <span className="text-red-500">丢弃后无法恢复</span>
                  <button disabled={removing} className="rounded-lg border px-3 py-2" onClick={() => setDiscard("")}>取消</button>
                  <button disabled={removing} className="rounded-lg bg-red-600 px-3 py-2 text-white" onClick={() => void remove(row.id)}>确认丢弃</button>
                </> : <>
                  <span className="text-fg-muted">{!row.hasPassword ? "待补充密码" : row.partial ? "需核对密码" : "已暂存密码"}</span>
                  <button disabled={removing} className="rounded-lg bg-primary-soft px-3 py-2 font-medium text-primary hover:underline" onClick={() => { setNotice(""); setDiscard(""); setSelected(row.id); }}>核对</button>
                  <button disabled={removing} title="丢弃草稿" aria-label={`丢弃 ${row.site} 草稿`} className="rounded-lg p-2 text-fg-muted hover:bg-surface-hover hover:text-red-500" onClick={() => { setNotice(""); setDiscard(row.id); }}><Trash2 className="size-4" /></button>
                </>}
              </div>
            </li>)}
          </ul>}
      </div>
    </div>
  </section>;
}
