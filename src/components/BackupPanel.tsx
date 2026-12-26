import { SecretInput } from "@/components/ui/input";
import { invoke } from "@tauri-apps/api/core";
import { useState, useEffect } from "react";
import { ShieldCheck, Archive } from "lucide-react";

type Info = {
  days: number;
  keep: number;
  last: number;
  dir: string;
  history: { time: number; size: number; name: string }[];
};
type Preview = { token: string; items: { name: string; user?: string; status: string }[] };
const date = (t: number) => new Date(t * 1000).toLocaleString();
const field = "min-w-0 rounded-lg border border-border bg-bg px-3 py-2 text-fg";
const btn = "rounded-lg bg-primary px-3 py-2 font-medium text-white disabled:opacity-50";
const panel = "space-y-3 rounded-xl border border-border bg-surface p-4 text-xs";
const hint = "text-fg-muted leading-5";
export function BackupPanel({ refresh }: { refresh: string | null }) {
  const [info, setInfo] = useState<Info>();
  const [days, setDays] = useState(0),
    [keep, setKeep] = useState(0);
  const [master, setMaster] = useState(""),
    [pwd, setPwd] = useState(""),
    [repeat, setRepeat] = useState("");
  const [path, setPath] = useState(""),
    [secret, setSecret] = useState("");
  const [preview, setPreview] = useState<Preview>();
  const [busy, setBusy] = useState(false),
    [msg, setMsg] = useState(""),
    [error, setError] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const count = (status: string) => preview?.items.filter((r) => r.status === status).length ?? 0;
  async function task(fn: () => Promise<void>) {
    setBusy(true);
    setMsg("");
    setError("");
    try {
      await fn();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function load(mode = "list") {
    const data = await invoke<Info>("backup_status", { mode });
    setInfo(data);
    setDays(data.days);
    setKeep(data.keep);
  }
  useEffect(() => {
    void task(() => load());
  }, [refresh]);
  function select(file: string) {
    setPath(file);
    setSecret("");
    setPreview(undefined);
    setConfirmed(false);
    setMsg("");
    setError("");
  }
  return (
    <fieldset disabled={busy} className="min-w-0 space-y-3">
      <section className={panel}>
        <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
          <Archive size={16} className="text-primary" />
          自动加密备份
          <span className="ml-auto text-xs font-normal text-fg-muted">
            {info ? (info.days === 1 ? "每天" : info.days === 7 ? "每周" : "已关闭") : "读取设置中"}
          </span>
        </div>
        {info && (
          <p className={info.last && Date.now() / 1000 - info.last < 30 * 86400 ? hint : "text-amber-500"}>
            {info.last ? "最近加密备份 · " + date(info.last) : "本机暂无加密备份记录"}
            {(!info.last || Date.now() / 1000 - info.last >= 30 * 86400) && " · 建议备份"}
          </p>
        )}
        <p className={hint}>
          仅备份个人条目，不含回收站。建议另存一份到其他设备。
        </p>
        <div className="flex flex-wrap items-center gap-2">
          频率
          <select className={field} value={days} onChange={(e) => setDays(+e.target.value)}>
            <option value={0}>关闭</option>
            <option value={1}>每天</option>
            <option value={7}>每周</option>
          </select>
          {days > 0 && (
            <>
              保留
              <select className={field} value={keep} onChange={(e) => setKeep(+e.target.value)}>
                {[0, 5, 10, 30].map((n) => (
                  <option key={n} value={n}>
                    {n ? "最近 " + n + " 份" : "全部"}
                  </option>
                ))}
              </select>
            </>
          )}
        </div>
        {days > 0 && (
          <>
            <p className={hint}>
              请妥善保管备份密码，旧文件仍需使用原密码。
            </p>
            <div className="grid gap-2 @min-[480px]/settings:grid-cols-2">
              <SecretInput
                className="h-auto bg-bg py-2 text-xs"
                label="独立备份密码"
                autoComplete="new-password"
                placeholder="独立备份密码，至少 12 位"
                value={pwd}
                onChange={(e) => setPwd(e.target.value)}
              />
              <SecretInput
                className="h-auto bg-bg py-2 text-xs"
                label="确认备份密码"
                autoComplete="new-password"
                placeholder="再次输入备份密码"
                value={repeat}
                onChange={(e) => setRepeat(e.target.value)}
              />
            </div>
            {keep > 0 && (
              <p className="text-danger">
                新备份校验通过后，自动删除超过 {keep} 份的旧自动备份。请提前另存需要保留的文件。
              </p>
            )}
          </>
        )}
        <div className="flex flex-wrap gap-2">
          <SecretInput
            wrapperClassName="flex-1"
            className="h-auto bg-bg py-2 text-xs"
            label="确认计划的主密码"
            placeholder="输入主密码确认计划"
            value={master}
            onChange={(e) => setMaster(e.target.value)}
          />
          <button
            className={btn}
            disabled={!master}
            onClick={() =>
              task(async () => {
                if (days && (pwd !== repeat || !pwd)) throw "请填写两次一致的备份密码";
                try {
                  await invoke("backup_policy", { days, keep, master, password: days ? pwd : "" });
                } finally {
                  setMaster("");
                  setPwd("");
                  setRepeat("");
                }
                await load();
                setMsg(days ? "计划已保存" : "自动备份已关闭，历史文件已保留");
                if (days) await load("tick");
              })
            }
          >
            保存计划
          </button>
        </div>
        <div className="flex items-center gap-3 border-t border-border pt-3">
          <strong>自动备份历史 · {info?.history.length ?? 0} 份</strong>
          {!!info?.days && (
            <button
              className="ml-auto rounded-lg bg-primary-soft px-3 py-2 text-xs font-medium text-primary"
              onClick={() =>
                task(async () => {
                  await load("force");
                  setMsg("备份已生成并通过回读校验");
                })
              }
            >
              立即备份
            </button>
          )}
        </div>
        {info && <p className={hint + " break-all select-text"}>{info.dir}</p>}
        <div className="max-h-40 overflow-auto">
          {info?.history.map((f) => (
            <div key={f.name} className="flex items-center gap-3 py-2">
              {date(f.time)}
              <span className="text-fg-muted">{Math.ceil(f.size / 1024)} KB</span>
              <button className="ml-auto rounded-lg bg-primary-soft px-3 py-2 text-xs font-medium text-primary" onClick={() => select(info.dir + "/" + f.name)}>
                选择并核对
              </button>
            </div>
          ))}
        </div>
      </section>
      {(msg || error || busy) && (
        <p role="status" className={error ? "text-xs text-danger" : "text-xs text-primary"}>
          {busy ? "正在处理，请稍候…" : error || msg}
        </p>
      )}
      <section className={panel}>
        <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
          <ShieldCheck size={16} className="text-primary" />
          恢复加密备份
          <button
            className="ml-auto rounded-lg bg-primary-soft px-3 py-2 text-xs font-medium text-primary"
            onClick={() =>
              task(async () => {
                const file = await invoke<string | null>("backup_pick");
                if (file) select(file);
              })
            }
          >
            选择备份文件
          </button>
        </div>
        <p className={hint}>
          仅支持 LiteWarden 加密 JSON。校验后只新增个人条目，不恢复分组、附件、通行密钥或桌面规则。
        </p>
        {path && (
          <>
            <p className="break-all text-fg-muted">{path}</p>
            <div className="flex flex-wrap gap-2">
              <SecretInput
                label="恢复备份密码"
                wrapperClassName="flex-1"
                className="h-auto bg-bg py-2 text-xs"
                value={secret}
                placeholder="备份密码，未单独设置时用导出时的主密码"
                onChange={(e) => {
                  setSecret(e.target.value);
                  setPreview(undefined);
                  setConfirmed(false);
                }}
              />
              <button
                className={btn}
                disabled={!secret}
                onClick={() =>
                  task(async () => {
                    setPreview(undefined);
                    setConfirmed(false);
                    setPreview(
                      await invoke<Preview>("backup_restore", {
                        path,
                        password: secret,
                        confirmation: null,
                      }),
                    );
                  })
                }
              >
                校验并预览
              </button>
              <button className="text-fg-muted" onClick={() => select("")}>
                清除
              </button>
            </div>
            {preview && (
              <>
                <p className="font-medium text-success">
                  校验通过 · 新增 {count("新增")} · 重复 {count("重复")} · 冲突 {count("冲突")}
                </p>
                <div className="max-h-52 overflow-auto rounded-lg border border-border">
                  {preview.items.map((r, i) => (
                    <div className="flex gap-2 p-2" key={i}>
                      <span className="flex-1 truncate">
                        {r.name} {r.user}
                      </span>
                      {r.status}
                    </div>
                  ))}
                </div>
                <p className={hint}>
                  按条目 ID 或网站和账号等信息核对。重复及冲突全部跳过，不覆盖、不合并。新增条目放入未分组。
                </p>
                {count("新增") > 0 && (
                  <div className="flex flex-wrap items-center gap-3">
                    <label>
                      <input
                        type="checkbox"
                        checked={confirmed}
                        onChange={(e) => setConfirmed(e.target.checked)}
                      />{" "}
                      已核对，允许写入并同步
                    </label>
                    <button
                      className={btn}
                      disabled={!confirmed}
                      onClick={() =>
                        task(async () => {
                          const confirmation = preview.token;
                          setPreview(undefined);
                          setConfirmed(false);
                          try {
                            const result = await invoke<{ added: number; failed: number }>(
                              "backup_restore",
                              { path, password: secret, confirmation },
                            );
                            select("");
                            setMsg("已新增 " + result.added + " 条，失败 " + result.failed + " 条");
                          } finally {
                            setSecret("");
                          }
                        })
                      }
                    >
                      恢复 {count("新增")} 条
                    </button>
                  </div>
                )}
              </>
            )}
          </>
        )}
      </section>
    </fieldset>
  );
}
