import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  FolderInput,
  Keyboard,
  ListChecks,
  Star,
  StarOff,
  X,
} from "lucide-react";
import type { VaultCipher as Item, VaultSnapshot } from "../lib/tauri";

const storageKey = "vault.list.shortcuts.v1";
const defaults = ["U", "P", "M"];
const labels = ["复制账号", "复制密码", "批量管理"];
const button =
  "rounded-md px-2 py-1 hover:bg-primary-soft disabled:opacity-40 text-left";
const panel =
  "m-auto max-h-[calc(100dvh-2rem)] flex-col rounded-xl border border-border bg-surface text-sm text-fg shadow-xl open:flex backdrop:bg-black/40";
const favoriteButton =
  "flex h-8 items-center gap-1.5 rounded-md border border-border bg-surface px-2.5 hover:bg-surface-hover disabled:opacity-50";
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

export function duplicateGroups(items: Item[]) {
  const groups = new Map<string, Item[]>();
  for (const c of items) {
    if (
      !writable(c) ||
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
  inVault: boolean;
  snapshot: VaultSnapshot;
  copy: (value: string, label: string, secret: boolean) => Promise<boolean>;
  toast: (message: string, favoriteId?: string) => void;
  updated: (next: VaultSnapshot) => void;
};

export function useVaultActions({
  rows,
  inVault,
  snapshot,
  copy,
  toast,
  updated,
}: Props) {
  const [keys, setKeys] = useState(shortcuts);
  const [keyError, setKeyError] = useState("");
  const [menu, setMenu] = useState<{ id: string; x: number; y: number } | null>(
    null,
  );
  const [mode, setMode] = useState<"manage" | "duplicates" | "keys">("manage");
  const [managing, setManaging] = useState(false);
  const [groups, setGroups] = useState<Item[][]>([]);
  const [ids, setIds] = useState(new Set<string>());
  const [folder, setFolder] = useState("");
  const [pending, setPending] = useState<Action | null>(null);
  const [failure, setFailure] = useState("");
  const [progress, setProgress] = useState<number | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);
  const running = useRef(false);
  const current = rows.find((c) => c.id === menu?.id);
  const items = groups.flat();
  const visible = managing ? rows.filter(writable) : [];
  const chosen = managing
    ? snapshot.ciphers.filter((c) => ids.has(c.id) && writable(c))
    : [];
  const selected = items.filter((c) => ids.has(c.id));
  const busy = progress !== null;
  const cleanup = mode === "duplicates";
  const canClean = groups.every((group) => group.some((c) => !ids.has(c.id)));
  const folderName = (id?: string | null) =>
    snapshot.folders.find((f) => f.id === id)?.name ?? "未分组";

  useEffect(() => {
    if (!menu) return;
    if (!inVault) return setMenu(null);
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
  }, [menu, inVault]);

  function finish() {
    setFailure("");
    setManaging(false);
    setIds(new Set());
    setFolder("");
  }

  useEffect(() => {
    if (!managing) return;
    if (!inVault) return finish();
    const escape = (e: KeyboardEvent) => {
      if (
        e.key === "Escape" &&
        !e.defaultPrevented &&
        !document.querySelector("dialog[open],[aria-modal=true]")
      ) {
        e.preventDefault();
        finish();
      }
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [managing, inVault]);

  function manage(item?: Item) {
    if (running.current) return;
    setMenu(null);
    setManaging(true);
    setIds(new Set(item && writable(item) ? [item.id] : []));
  }

  function toggle(item: Item) {
    if (!writable(item)) return;
    setIds((previous) => {
      const next = new Set(previous);
      if (next.has(item.id)) next.delete(item.id);
      else next.add(item.id);
      return next;
    });
  }

  function open(
    next: typeof mode,
    groups: Item[][] = [],
    action: Action | null = null,
  ) {
    if (running.current) return;
    setMenu(null);
    setMode(next);
    setPending(action);
    setGroups(groups);
    if (next === "keys") setIds(new Set());
    dialog.current?.showModal();
  }

  async function refreshSelection() {
    let fresh: VaultSnapshot;
    try {
      fresh = await invoke<VaultSnapshot>("sync_vault");
    } catch (error) {
      // 手动同步有冷却时间，此时直接使用刚同步的会话快照。
      if (typeof error !== "string" || !error.startsWith("刚刚已同步过"))
        throw error;
      const status = await invoke<{ snapshot: VaultSnapshot | null }>(
        "get_app_status",
      );
      if (!status.snapshot) throw error;
      fresh = status.snapshot;
    }
    if (
      !dialog.current ||
      fresh.profile.id !== snapshot.profile.id ||
      fresh.profile.serverUrl !== snapshot.profile.serverUrl
    ) {
      throw "无法核对当前账号，请重新打开密码库";
    }
    updated(fresh);
    return new Map(fresh.ciphers.map((c) => [c.id, c]));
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
    setFailure("");
    const done = new Set<string>();
    const size = action.kind === "trash" ? 1 : 4;
    let fresh: Map<string, Item> | undefined;
    const submit = (batch: Item[]) =>
      invoke<{
        snapshot: VaultSnapshot;
        completed: string[];
        error: string | null;
      }>("change_vault_metadata", {
        targets: batch.map((item) => {
          if (!fresh) return { id: item.id, revision: item.revisionDate };
          const current = fresh.get(item.id);
          if (
            !current ||
            !writable(current) ||
            current.cipherType !== item.cipherType ||
            current.name !== item.name ||
            current.username !== item.username ||
            (action.kind === "folder" &&
              current.folderId !== item.folderId &&
              current.folderId !== action.value)
          ) {
            throw "条目已变更或不可修改，已刷新列表，请重新核对勾选项";
          }
          return { id: item.id, revision: current.revisionDate };
        }),
        action,
      });
    try {
      for (let start = 0; start < list.length; start += size) {
        if (!dialog.current) return;
        const batch = list.slice(start, start + size);
        const {
          snapshot: next,
          completed,
          error,
        } = await submit(batch).catch(async (err) => {
          // 后端在整批预检通过前不会发出写请求。仅处理明确未写入的版本冲突。
          if (
            fresh ||
            action.kind === "trash" ||
            typeof err !== "string" ||
            !err.startsWith("条目版本已变化或无法核对，未写入")
          )
            throw err;
          fresh = await refreshSelection();
          return submit(batch);
        });
        if (!dialog.current) return;
        updated(next);
        for (const id of completed) {
          const saved = next.ciphers.find((c) => c.id === id);
          if (action.kind === "favorite" && saved?.favorite !== action.value)
            continue;
          if (
            action.kind === "folder" &&
            (!saved || (saved.folderId ?? null) !== action.value)
          )
            continue;
          done.add(id);
        }
        setProgress(done.size);
        if (error || done.size !== start + batch.length) {
          throw error || "返回的条目状态不一致，请同步后核对";
        }
      }
      const verb =
        action.kind === "favorite"
          ? action.value
            ? "已收藏"
            : "已取消收藏"
          : action.kind === "folder"
            ? "已移动"
            : "已移入回收站";
      toast(
        `${verb} ${done.size} 条`,
        action.kind === "favorite" && action.value ? list[0].id : undefined,
      );
      if (managing) finish();
    } catch (error) {
      if (dialog.current) {
        const reason =
          typeof error === "string" &&
          /^(云端|条目|无法核对|分组|本地密码库|已提交|请求已发出|返回的条目)/.test(
            error,
          )
            ? error
            : "请同步后核对";
        const message = `未全部完成，成功 ${done.size}/${list.length} 条。${reason}`;
        if (managing) {
          setIds(new Set(list.filter((c) => !done.has(c.id)).map((c) => c.id)));
          setFailure(message);
        } else toast(message);
      }
    } finally {
      running.current = false;
      setProgress(null);
      dialog.current?.close();
    }
  }

  function run(index: number, item: Item) {
    setMenu(null);
    if (index === 2) return manage(item);
    const value = index === 0 ? item.username : item.password;
    if (!item.deleted && value)
      void copy(value, index === 0 ? "用户名" : "密码", index === 1);
  }

  function setShortcut(index: number, value: string) {
    if (!/^[a-zA-Z]$/.test(value)) {
      setKeyError("请输入一个英文字母 A–Z");
      return;
    }
    const key = value.toUpperCase();
    const used = keys.indexOf(key);
    if (used !== -1 && used !== index) {
      setKeyError(`${key} 已用于「${labels[used]}」`);
      return;
    }
    const next = keys.map((old, i) => (i === index ? key : old));
    try {
      localStorage.setItem(storageKey, JSON.stringify(next));
      setKeys(next);
      setKeyError("");
    } catch {
      setKeyError("快捷键保存失败");
    }
  }

  function shortcut(e: React.KeyboardEvent, item: Item) {
    if (
      managing ||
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
    if (!managing && !item.deleted && !running.current)
      setMenu({
        id: item.id,
        x: Math.max(0, Math.min(e.clientX, innerWidth - 220)),
        y: Math.max(0, Math.min(e.clientY, innerHeight - 180)),
      });
  }
  const toolbar = managing ? (
    <button className={button + " text-xs text-primary"} onClick={finish}>
      完成
    </button>
  ) : (
    <div className="flex shrink-0 items-center text-fg-muted">
      <button
        title="批量管理"
        aria-label="批量管理"
        className={button}
        onClick={() => manage()}
      >
        <ListChecks size={16} />
      </button>
      <button
        title="快捷键"
        aria-label="快捷键"
        className={button}
        onClick={() => open("keys")}
      >
        <Keyboard size={16} />
      </button>
    </div>
  );
  const selection = managing && (
    <>
      {failure && (
        <div
          role="alert"
          className="flex items-start gap-2 bg-danger-soft px-3 py-2 text-xs text-danger"
        >
          <span className="flex-1">{failure}</span>
          <button aria-label="关闭错误提示" onClick={() => setFailure("")}>
            <X size={14} />
          </button>
        </div>
      )}
      <div className="flex shrink-0 items-center gap-1 border-b border-border bg-primary-soft px-3 py-1.5 text-xs">
        <span className="mr-auto font-medium tabular-nums" aria-live="polite">
          已选 {chosen.length} 条
        </span>
        <button
          className={button + " text-primary"}
          disabled={!visible.some((c) => !ids.has(c.id))}
          onClick={() => setIds(new Set([...ids, ...visible.map((c) => c.id)]))}
        >
          全选当前
        </button>
        <button
          className={button}
          disabled={!ids.size}
          onClick={() => setIds(new Set())}
        >
          清空
        </button>
      </div>
    </>
  );
  const footer = managing && (
    <fieldset
      disabled={!chosen.length}
      className="flex min-w-0 shrink-0 flex-wrap items-center gap-2 border-t border-border p-3 text-xs"
    >
      <div className="flex min-w-0 basis-full gap-2">
        <select
          aria-label="目标分组"
          className="h-8 min-w-0 flex-1 rounded-md border border-border bg-surface px-2 disabled:opacity-60"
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
          className="flex h-8 items-center gap-1.5 rounded-md bg-primary px-3 text-primary-fg hover:bg-primary-hover disabled:opacity-50"
          onClick={() =>
            open("manage", [chosen], { kind: "folder", value: folder || null })
          }
        >
          <FolderInput size={14} /> 移动
        </button>
      </div>
      <button
        className={favoriteButton + " flex-1 justify-center whitespace-nowrap"}
        onClick={() =>
          open("manage", [chosen], { kind: "favorite", value: true })
        }
      >
        <Star size={14} /> 收藏
      </button>
      <button
        className={favoriteButton + " flex-1 justify-center whitespace-nowrap"}
        onClick={() =>
          open("manage", [chosen], { kind: "favorite", value: false })
        }
      >
        <StarOff size={14} /> 取消收藏
      </button>
    </fieldset>
  );
  const overlays = (
    <>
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
        className={
          panel +
          (mode === "keys"
            ? " w-[min(520px,92vw)] p-5"
            : " w-[min(640px,94vw)]")
        }
        aria-label={
          cleanup ? "查找重复" : mode === "keys" ? "快捷键" : "批量管理"
        }
        onCancel={(e) => {
          if (running.current) e.preventDefault();
        }}
        onClose={() => {
          setGroups([]);
          if (cleanup) setIds(new Set());
          setPending(null);
        }}
      >
        <div
          className={`flex shrink-0 items-center justify-between ${mode === "keys" ? "mb-3" : "px-4 pt-3"}`}
        >
          <strong className="text-base">
            {cleanup
              ? "确认移入回收站"
              : mode === "keys"
                ? "列表快捷键"
                : "确认批量操作"}
          </strong>
          <button
            className="rounded-md p-1.5 text-fg-muted hover:bg-surface-hover hover:text-fg"
            disabled={busy}
            onClick={() => dialog.current?.close()}
          >
            <X size={17} />
            <span className="sr-only">关闭</span>
          </button>
        </div>
        {mode === "keys" ? (
          <>
            <p className="mb-3 text-xs text-fg-muted">
              点击输入框后按 A–Z，自动保存。按 Tab 聚焦列表条目后可使用快捷键。
            </p>
            {labels.map((label, i) => (
              <label
                key={label}
                className="flex items-center justify-between py-2"
              >
                {label}
                <span className="flex items-center gap-2">
                  Ctrl + Alt +
                  <input
                    type="text"
                    aria-label={label + "快捷键"}
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={1}
                    className="h-8 w-10 rounded-md border border-border bg-surface-muted text-center font-medium uppercase outline-none focus:border-primary focus:ring-2 focus:ring-primary/30"
                    value={keys[i]}
                    onFocus={(e) => e.currentTarget.select()}
                    onClick={(e) => e.currentTarget.select()}
                    onBlur={() => setKeyError("")}
                    onKeyDown={(e) => {
                      if (e.ctrlKey || e.altKey || e.metaKey || e.nativeEvent.isComposing) return;
                      if (e.key.length !== 1) return;
                      e.preventDefault();
                      if (!e.repeat) setShortcut(i, e.key);
                    }}
                    onChange={(e) => setShortcut(i, e.currentTarget.value)}
                  />
                </span>
              </label>
            ))}
            {keyError && <p role="alert" className="mt-1 text-xs text-danger">{keyError}</p>}
          </>
        ) : (
          <>
            <p className="shrink-0 px-4 pb-3 text-xs text-fg-muted">
              {cleanup
                ? "请核对要移入回收站的重复条目。未勾选的条目会保留。"
                : "请核对全部已选条目，包括当前筛选结果之外的条目。"}
            </p>
            <div className="flex h-9 shrink-0 items-center justify-between border-y border-border bg-surface-muted px-4 text-xs">
              <span className="text-fg-muted">
                {pending ? "确认所选条目" : `共 ${items.length} 条`}
                <span
                  className="ml-3 font-medium text-primary"
                  aria-live="polite"
                >
                  已选 {selected.length} 条
                </span>
              </span>
            </div>
            <div className="lw-scroll min-h-0 max-h-[32rem] overflow-y-auto overscroll-contain">
              {groups.map((group, i) => (
                <div key={i} className="divide-y divide-border">
                  {group
                    .filter((c) => ids.has(c.id))
                    .map((c) => (
                      <div
                        key={c.id}
                        className="flex items-center gap-3 px-4 py-2"
                      >
                        <span className="min-w-0 flex-1">
                          <span className="flex items-center gap-1.5">
                            <span
                              className="truncate font-medium"
                              title={c.name}
                            >
                              {c.name}
                            </span>
                            {c.favorite && (
                              <Star
                                size={13}
                                className="shrink-0 fill-current text-amber"
                                aria-label="已收藏"
                              />
                            )}
                          </span>
                          {c.username && (
                            <span
                              className="block truncate text-xs text-fg-muted"
                              title={c.username}
                            >
                              {c.username}
                            </span>
                          )}
                        </span>
                        <span className="max-w-[38%] text-right text-xs text-fg-muted">
                          <span
                            className="block truncate"
                            title={folderName(c.folderId)}
                          >
                            {folderName(c.folderId)}
                          </span>
                          <span
                            className="block truncate text-fg-subtle tabular-nums"
                            title={new Date(c.revisionDate!).toLocaleString()}
                          >
                            {new Date(c.revisionDate!).toLocaleString()}
                          </span>
                        </span>
                      </div>
                    ))}
                </div>
              ))}
            </div>
            <div className="shrink-0 border-t border-border px-4 py-3 text-xs">
              {busy ? (
                <p role="status">
                  正在处理 {progress} / {selected.length}
                </p>
              ) : pending ? (
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <button
                    className={button}
                    onClick={() => dialog.current?.close()}
                  >
                    返回
                  </button>
                  <button
                    className="max-w-full rounded-md bg-primary px-3 py-2 wrap-anywhere text-primary-fg"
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
              ) : null}
            </div>
          </>
        )}
      </dialog>
    </>
  );
  return {
    toolbar,
    selection,
    footer,
    overlays,
    context,
    shortcut,
    managing,
    toggle,
    writable,
    checked: (item: Item) => writable(item) && ids.has(item.id),
    reviewDuplicates: (groups: Item[][], marked: Set<string>) => {
      if (
        running.current ||
        !marked.size ||
        groups.some((group) => group.every((c) => marked.has(c.id)))
      )
        return;
      setIds(marked);
      open("duplicates", groups, { kind: "trash" });
    },
  };
}
