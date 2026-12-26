import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { VaultCipher as Item, VaultSnapshot } from "../lib/tauri";

const storageKey = "vault.list.shortcuts.v1";
const defaults = ["U", "P", "M"];
const labels = ["复制账号", "复制密码", "批量管理"];
const button =
  "rounded-md px-2 py-1 hover:bg-primary-soft disabled:opacity-40 text-left";
const panel =
  "m-auto w-[min(520px,92vw)] rounded-xl border border-border bg-surface p-5 text-sm text-fg shadow-xl backdrop:bg-black/40";
const writable = (item: Item) =>
  !item.deleted && !item.organizationId && !!item.revisionDate;

function shortcuts(): string[] {
  try {
    const keys = JSON.parse(localStorage.getItem(storageKey) || "null");
    if (
      Array.isArray(keys) &&
      keys.length === labels.length &&
      new Set(keys).size === keys.length &&
      keys.every((k) => typeof k === "string" && /^[A-Z]$/.test(k))
    )
      return keys;
  } catch {
    /* Use defaults if browser storage is unavailable. */
  }
  return defaults;
}

function duplicates(items: Item[]) {
  const groups = new Map<string, Item[]>();
  for (const c of items) {
    if (
      c.cipherType !== 1 ||
      !c.username ||
      !c.password ||
      !c.uris.length ||
      c.passkeys.length ||
      c.desktopRules.length ||
      c.hasTotp ||
      c.totpSecret
    )
      continue;
    const key = JSON.stringify([
      c.name,
      c.username,
      c.password,
      c.uris,
      c.uriEntries,
      c.notes,
      c.fields,
    ]);
    const group = groups.get(key) ?? [];
    group.push(c);
    groups.set(key, group);
  }
  return [...groups.values()].filter((g) => g.length > 1);
}

type Action =
  | { kind: "favorite"; value: boolean }
  | { kind: "folder"; value: string | null }
  | { kind: "trash" };
type Props = {
  rows: Item[];
  snapshot: VaultSnapshot;
  copy: (value: string, label: string, secret: boolean) => Promise<boolean>;
  toast: (message: string) => void;
  updated: (next: VaultSnapshot) => void;
};

export function useVaultActions({
  rows,
  snapshot,
  copy,
  toast,
  updated,
}: Props) {
  const [keys, setKeys] = useState(shortcuts);
  const [menu, setMenu] = useState<{ id: string; x: number; y: number } | null>(
    null,
  );
  const [mode, setMode] = useState<"manage" | "duplicates" | "keys">("manage");
  const [groups, setGroups] = useState<Item[][]>([]);
  const [ids, setIds] = useState(new Set<string>());
  const [folder, setFolder] = useState("");
  const [pending, setPending] = useState<Action | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const running = useRef(false);
  const current = rows.find((c) => c.id === menu?.id);
  const selected = groups.flat().filter((c) => ids.has(c.id));
  const busy = progress !== null;
  const cleanup = mode === "duplicates";
  const canClean = groups.every((group) => group.some((c) => !ids.has(c.id)));
  const folderName = (id?: string | null) =>
    snapshot.folders.find((f) => f.id === id)?.name ?? "未分组";

  useEffect(() => {
    if (!menu) return;
    const close = () => setMenu(null);
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("blur", close);
    window.addEventListener("keydown", escape);
    return () => {
      window.removeEventListener("blur", close);
      window.removeEventListener("keydown", escape);
    };
  }, [menu]);

  function open(next: typeof mode, item?: Item) {
    if (running.current) return;
    setMenu(null);
    setMode(next);
    setPending(null);
    setFolder("");
    const items = rows.filter(writable);
    setGroups(
      next === "keys"
        ? []
        : next === "duplicates"
          ? duplicates(items)
          : [items],
    );
    setIds(new Set(item && writable(item) ? [item.id] : []));
    dialog.current?.showModal();
  }

  async function apply(action: Action, list: Item[]) {
    if (
      running.current ||
      !list.length ||
      (action.kind === "trash" && (!cleanup || !canClean))
    )
      return;
    running.current = true;
    setProgress(0);
    let count = 0;
    try {
      for (const item of list) {
        if (!dialog.current) return;
        const next = await invoke<VaultSnapshot>("change_vault_metadata", {
          cipherId: item.id,
          revision: item.revisionDate,
          action,
        });
        if (!dialog.current) return;
        updated(next);
        setProgress(++count);
      }
      toast("已处理 " + count + " 条");
    } catch {
      if (dialog.current)
        toast(
          "已完成 " + count + "/" + list.length + " 条，操作中止，请同步后核对",
        );
    } finally {
      running.current = false;
      setProgress(null);
      dialog.current?.close();
    }
  }

  function run(index: number, item: Item) {
    setMenu(null);
    if (index === 2) return open("manage", item);
    const value = index === 0 ? item.username : item.password;
    if (!item.deleted && value)
      void copy(value, index === 0 ? "用户名" : "密码", index === 1);
  }

  function shortcut(e: React.KeyboardEvent, item: Item) {
    if (
      e.target !== e.currentTarget ||
      !e.ctrlKey ||
      !e.altKey ||
      e.shiftKey ||
      e.metaKey ||
      e.repeat ||
      e.nativeEvent.isComposing ||
      document.querySelector("dialog[open],[aria-modal=true]")
    )
      return;
    const index = keys.indexOf(e.key.toUpperCase());
    if (index >= 0) {
      e.preventDefault();
      run(index, item);
    }
  }

  function context(e: React.MouseEvent, item: Item) {
    e.preventDefault();
    if (!item.deleted && !running.current)
      setMenu({
        id: item.id,
        x: Math.max(0, Math.min(e.clientX, innerWidth - 220)),
        y: Math.max(0, Math.min(e.clientY, innerHeight - 180)),
      });
  }
  const toolbar = (
    <>
      <div className="flex flex-wrap items-center gap-1 border-b border-border px-2 py-1 text-xs text-fg-muted">
        <button className={button} onClick={() => open("manage")}>
          批量管理
        </button>
        <button className={button} onClick={() => open("duplicates")}>
          查找重复
        </button>
        <button className={button + " ml-auto"} onClick={() => open("keys")}>
          快捷键
        </button>
      </div>
      {current && menu && (
        <div
          className="fixed inset-0 z-[90]"
          onClick={() => setMenu(null)}
          onContextMenu={(e) => {
            e.preventDefault();
            setMenu(null);
          }}
        >
          <div
            className="absolute flex w-52 flex-col rounded-lg border border-border bg-surface p-1 text-xs text-fg shadow-lg"
            style={{ left: menu.x, top: menu.y }}
          >
            <strong className="truncate px-2 py-1">{current.name}</strong>
            {labels.map((label, i) => (
              <button
                key={label}
                className={button}
                disabled={
                  ![current.username, current.password, writable(current)][i]
                }
                onClick={() => run(i, current)}
              >
                <span className="float-right text-fg-subtle">
                  Ctrl+Alt+{keys[i]}
                </span>
                {label}
              </button>
            ))}
            <button
              disabled={!writable(current)}
              className={button}
              onClick={() =>
                void apply({ kind: "favorite", value: !current.favorite }, [
                  current,
                ])
              }
            >
              {current.favorite ? "取消收藏" : "加入收藏"}
            </button>
          </div>
        </div>
      )}
      <dialog
        ref={dialog}
        className={panel}
        aria-label={
          cleanup ? "查找重复" : mode === "keys" ? "快捷键" : "批量管理"
        }
        onCancel={(e) => {
          if (running.current) e.preventDefault();
        }}
        onClose={() => {
          setGroups([]);
          setIds(new Set());
          setPending(null);
        }}
      >
        <div className="mb-3 flex items-center justify-between">
          <strong>
            {cleanup
              ? "疑似重复的登录项"
              : mode === "keys"
                ? "列表快捷键"
                : "批量管理"}
          </strong>
          <button
            className={button}
            disabled={busy}
            onClick={() => dialog.current?.close()}
          >
            关闭
          </button>
        </div>
        {mode === "keys" ? (
          <>
            <p className="mb-3 text-xs text-fg-muted">
              仅在条目获得键盘焦点时生效。按 Tab 可聚焦列表条目。
            </p>
            {labels.map((label, i) => (
              <label
                key={label}
                className="flex items-center justify-between py-2"
              >
                {label}
                <span>
                  Ctrl + Alt +{" "}
                  <select
                    className="rounded border border-border bg-surface p-1"
                    value={keys[i]}
                    onChange={(e) => {
                      const next = keys.map((k, n) =>
                        n === i ? e.target.value : k,
                      );
                      try {
                        localStorage.setItem(storageKey, JSON.stringify(next));
                        setKeys(next);
                      } catch {
                        toast("快捷键保存失败");
                      }
                    }}
                  >
                    {Array.from("ABCDEFGHIJKLMNOPQRSTUVWXYZ", (k) => (
                      <option
                        key={k}
                        disabled={keys.includes(k) && keys[i] !== k}
                      >
                        {k}
                      </option>
                    ))}
                  </select>
                </span>
              </label>
            ))}
          </>
        ) : (
          <>
            <p className="mb-2 text-xs text-fg-muted">
              {cleanup
                ? "仅比较当前列表中名称、账号、密码、网址、备注和自定义字段相同的个人登录项。跳过通行密钥、动态码和桌面规则。每组至少保留一条。"
                : "仅列出当前列表中可修改的个人条目。"}{" "}
              已选 {selected.length} 条
            </p>
            {!cleanup && !pending && (
              <button
                className={button}
                onClick={() =>
                  setIds(
                    ids.size
                      ? new Set()
                      : new Set(groups.flat().map((c) => c.id)),
                  )
                }
              >
                {ids.size ? "清空选择" : "全选"}
              </button>
            )}
            <div className="lw-scroll my-2 max-h-[44vh] overflow-auto">
              {!groups.flat().length && (
                <p className="py-5 text-center text-fg-muted">
                  {cleanup ? "未找到疑似重复项" : "没有可修改的条目"}
                </p>
              )}
              {groups.map((group, i) => (
                <div key={i} className="border-b border-border py-1">
                  {cleanup && !pending && (
                    <strong className="text-xs text-primary">
                      第 {i + 1} 组
                    </strong>
                  )}
                  {group
                    .filter((c) => !pending || ids.has(c.id))
                    .map((c) => (
                      <label
                        key={c.id}
                        className="flex items-center gap-3 rounded-md p-2 hover:bg-surface-muted"
                      >
                        <input
                          type="checkbox"
                          checked={ids.has(c.id)}
                          disabled={!!pending}
                          onChange={() => {
                            const next = new Set(ids);
                            if (next.has(c.id)) next.delete(c.id);
                            else next.add(c.id);
                            setIds(next);
                          }}
                        />
                        <span className="min-w-0">
                          <span className="block truncate">
                            {c.favorite && "★ "}
                            {c.name} · {c.username}
                          </span>
                          <span className="block truncate text-xs text-fg-muted">
                            {folderName(c.folderId)} ·{" "}
                            {new Date(c.revisionDate!).toLocaleString()}
                          </span>
                        </span>
                      </label>
                    ))}
                </div>
              ))}
            </div>
            {busy ? (
              <p role="status">
                正在处理 {progress} / {selected.length}
              </p>
            ) : pending ? (
              <div className="flex flex-wrap items-center justify-end gap-2">
                <button className={button} onClick={() => setPending(null)}>
                  返回
                </button>
                <button
                  className="rounded-md bg-primary px-3 py-2 text-primary-fg"
                  onClick={() => void apply(pending, selected)}
                >
                  确认
                  {pending.kind === "trash"
                    ? "移入回收站"
                    : pending.kind === "folder"
                      ? "移至「" + folderName(pending.value) + "」"
                      : pending.value
                        ? "收藏"
                        : "取消收藏"}
                  （{selected.length} 条）
                </button>
              </div>
            ) : cleanup ? (
              <button
                className={button}
                disabled={!selected.length || !canClean}
                onClick={() => setPending({ kind: "trash" })}
              >
                {canClean ? "将勾选项移入回收站" : "每组请至少保留一条"}
              </button>
            ) : (
              <fieldset
                disabled={!selected.length}
                className="flex flex-wrap items-center gap-1"
              >
                <select
                  className="max-w-40 rounded border border-border bg-surface p-1"
                  value={folder}
                  onChange={(e) => setFolder(e.target.value)}
                >
                  <option value="">未分组</option>
                  {snapshot.folders.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
                <button
                  className={button}
                  onClick={() =>
                    setPending({ kind: "folder", value: folder || null })
                  }
                >
                  移动
                </button>
                <button
                  className={button}
                  onClick={() => setPending({ kind: "favorite", value: true })}
                >
                  收藏
                </button>
                <button
                  className={button}
                  onClick={() => setPending({ kind: "favorite", value: false })}
                >
                  取消收藏
                </button>
              </fieldset>
            )}
          </>
        )}
      </dialog>
    </>
  );
  return { toolbar, context, shortcut };
}
