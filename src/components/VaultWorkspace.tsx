import { isDatabase, databaseType, databaseSearch } from "@/lib/databaseEntry";
import { useVaultActions } from "./VaultActions";
import { titleScore, usePronunciation } from "@/lib/vaultSearch";
import { invoke } from "@tauri-apps/api/core";
import { Suspense, lazy, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { subscribe } from "@/lib/events";
import {
  AlertCircle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  CreditCard,
  Database,
  FileText,
  Fingerprint,
  Folder,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  Star,
  Trash2,
  User,
  Wand2,
  ShieldAlert,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { CipherDetail } from "@/components/CipherDetail";
import type { GeneratorHistoryItem } from "@/components/GeneratorView";

const CipherEditor = lazy(() =>
  import("@/components/CipherEditor").then((m) => ({ default: m.CipherEditor })),
);
const DraftsView = lazy(() => import("./DraftsView"));
const SecurityCenter = lazy(() => import("./SecurityCenter"));
const GeneratorView = lazy(() =>
  import("@/components/GeneratorView").then((m) => ({ default: m.GeneratorView })),
);
const SettingsView = lazy(() =>
  import("@/components/SettingsView").then((m) => ({ default: m.SettingsView })),
);

function SectionLoadingFallback() {
  return (
    <div className="flex h-full items-center justify-center text-xs text-fg-muted">
      正在加载界面...
    </div>
  );
}
import {
  api,
  type QuickFillResultDto,
  type VaultCipher,
  type VaultSnapshot,
  type VaultUri,
} from "@/lib/tauri";

type NavSection = "drafts" | "tools" | "vault" | "generator" | "settings";
type VaultFilter =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "logins" }
  | { kind: "cards" }
  | { kind: "identities" }
  | { kind: "passkeys" }
  | { kind: "databases" }
  | { kind: "notes" }
  | { kind: "trash" }
  | { kind: "folder"; folderId: string };

function formatIdentityName(id: VaultCipher["identity"]): string {
  if (!id) return "";
  const parts = [id.firstName, id.middleName, id.lastName].filter(
    (s): s is string => Boolean(s && s.trim()),
  );
  if (parts.length === 0) return "";
  const joined = parts.join(" ");
  // 全中文姓名习惯“姓+名”无缝拼接
  const hasCjk = /[\u4e00-\u9fff]/.test(joined);
  if (hasCjk && id.lastName && id.firstName && !id.middleName) {
    return `${id.lastName}${id.firstName}`;
  }
  return joined;
}

const LIST_AVATAR_TINTS = [
  "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/25",
  "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/25",
  "bg-violet-500/15 text-violet-600 dark:text-violet-400 border-violet-500/25",
  "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/25",
  "bg-indigo-500/15 text-indigo-600 dark:text-indigo-400 border-indigo-500/25",
  "bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/25",
] as const;

export function getAvatarTint(name: string): string {
  let hash = 0;
  for (let i = 0; i < name.length; i += 1) {
    hash = (hash * 31 + name.charCodeAt(i)) | 0;
  }
  return LIST_AVATAR_TINTS[Math.abs(hash) % LIST_AVATAR_TINTS.length];
}

function getCipherSubtitle(item: VaultCipher): string {
  if (item.cipherType === 2) return isDatabase(item) ? "数据库" : "安全笔记";
  if (item.cipherType === 3) {
    const numberDigits = item.card?.number?.replace(/\s+/g, "") ?? "";
    const last4 = numberDigits.length >= 4 ? `•••• ${numberDigits.slice(-4)}` : "";
    const parts = [item.card?.brand, last4].filter(Boolean);
    if (parts.length > 0) return parts.join(" · ");
    return item.card?.cardholderName || "卡片";
  }
  if (item.cipherType === 4) {
    const fullName = formatIdentityName(item.identity);
    return fullName || item.identity?.email || item.identity?.phone || item.identity?.company || "身份";
  }
  return item.username || "无用户名";
}

interface VaultWorkspaceProps {
  snapshot: VaultSnapshot;
  sidebarCollapsed?: boolean;
  onSnapshotUpdated: (snapshot: VaultSnapshot) => void;
  onLocked: () => void;
  onLoggedOut: () => void;
}

function formatRelativeSyncTime(iso: string | null | undefined, nowMs: number): string {
  if (!iso) return "尚未同步";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "已同步";
  const diffSecs = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSecs < 60) return "刚刚";
  const mins = Math.floor(diffSecs / 60);
  if (mins < 60) return `${mins}分钟前`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}小时前`;
  const days = Math.floor(hours / 24);
  return `${days}天前`;
}

export function VaultWorkspace({
  snapshot,
  sidebarCollapsed = false,
  onSnapshotUpdated,
  onLocked,
  onLoggedOut,
}: VaultWorkspaceProps) {
  const [section, setSection] = useState<NavSection>("vault");
  const [securityReturn, setSecurityReturn] = useState("");
  useEffect(() => {
    if (section !== "vault") setSecurityReturn("");
  }, [section]);
  const [filter, setFilter] = useState<VaultFilter>({ kind: "all" });
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(
    snapshot.ciphers.find((c) => !c.deleted)?.id ?? null,
  );
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const syncCooldownUntilRef = useRef<number>(0);
  const [nowTick, setNowTick] = useState(() => Date.now());
  const [toast, setToast] = useState<{ message: string; favoriteId?: string } | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const settingsScroll = useRef<number | null>(null);
  function openSettings() {
    settingsScroll.current = listRef.current?.scrollTop ?? 0;
    setSection("settings");
  }
  useLayoutEffect(() => {
    if (section === "vault" && listRef.current && settingsScroll.current !== null) {
      listRef.current.scrollTop = settingsScroll.current;
      settingsScroll.current = null;
    }
  }, [section]);
  const [editorState, setEditorState] = useState<
    | null
    | { mode: "create"; initialUsername?: string; initialPassword?: string }
    | { mode: "edit"; cipher: VaultCipher }
  >(null);
  const [genHistory, setGenHistory] = useState<GeneratorHistoryItem[]>([]);
  const [creatingFolder, setCreatingFolder] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renamingFolderId, setRenamingFolderId] = useState<string | null>(null);
  const [renameFolderDraft, setRenameFolderDraft] = useState("");
  const [folderBusy, setFolderBusy] = useState(false);
  const [listWidth, setListWidth] = useState<number>(() => {
    try {
      const saved = Number(window.localStorage.getItem("lw_list_pane_width"));
      if (Number.isFinite(saved) && saved >= 230 && saved <= 420) return saved;
    } catch {
      // 忽略异常
    }
    return 304;
  });
  const listWidthRef = useRef(listWidth);
  listWidthRef.current = listWidth;
  const searchInputRef = useRef<HTMLInputElement>(null);

  const toastTimer = useRef<number | undefined>(undefined);
  const focusSearch = useRef(false);
  const showToast = (msg: string, favoriteId?: string) => {
    window.clearTimeout(toastTimer.current);
    setToast({ message: msg, favoriteId });
    toastTimer.current = window.setTimeout(() => setToast(null), favoriteId ? 6500 : 2600);
  };

  useEffect(() => {
    let disposed = false;
    const check = async () => {
      try {
        const { last } = await invoke<{ last: number }>("backup_status", { mode: "tick" });
        if (disposed || (last && Date.now() / 1000 - last < 30 * 86400)) return;
        const key = "backupNotice:" + JSON.stringify([snapshot.profile.serverUrl, snapshot.profile.id]);
        if (Date.now() - Number(localStorage.getItem(key)) < 7 * 86400000) return;
        showToast(last ? "超过 30 天未备份，请查看设置中的存储与备份" : "本机暂无加密备份记录，建议前往设置备份");
        localStorage.setItem(key, String(Date.now()));
      } catch {
        if (!disposed) showToast("备份检查未完成，请查看设置中的存储与备份");
      }
    };
    const timer = window.setTimeout(check, 3000);
    return () => {
      disposed = true;
      window.clearTimeout(timer);
    };
  }, [snapshot.profile.id, snapshot.profile.serverUrl]);

  useEffect(() => {
    if (focusSearch.current && section === "vault" && !mobileDetailOpen) {
      searchInputRef.current?.focus();
      focusSearch.current = false;
    }
  }, [section, mobileDetailOpen]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (searchInputRef.current?.offsetWidth) {
          searchInputRef.current.focus();
        } else {
          focusSearch.current = true;
          setSection("vault");
          setMobileDetailOpen(false);
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);

    let disposed = false;
    const unsubscribe = [
      subscribe<QuickFillResultDto>("autotype-finished", (event) => {
        showToast(event.payload.message);
      }),
      subscribe("vault-sync-started", () => {
        setSyncing(true);
        setSyncError(null);
      }),
      subscribe("vault-synced", () => {
        setSyncing(false);
        setSyncError(null);
        setNowTick(Date.now());
      }),
      subscribe<string>("vault-sync-error", (event) => {
        setSyncing(false);
        setSyncError(event.payload || "同步失败");
      }),
      subscribe("vault-snapshot-updated", () => {
        void api.getAppStatus().then((st) => {
          if (!disposed && st.snapshot) {
            onSnapshotUpdated(st.snapshot);
          }
        }).catch(() => {});
      }),
    ];

    let relTimer: number | undefined;
    const updateClock = () => {
      window.clearInterval(relTimer);
      if (document.hidden) return;
      setNowTick(Date.now());
      relTimer = window.setInterval(() => setNowTick(Date.now()), 30_000);
    };
    updateClock();
    document.addEventListener("visibilitychange", updateClock);

    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.clearInterval(relTimer);
      document.removeEventListener("visibilitychange", updateClock);
      disposed = true;
      window.clearTimeout(toastTimer.current);
      unsubscribe.forEach((off) => off());
    };
  }, []);

  const folderMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const f of snapshot.folders) {
      map.set(f.id, f.name);
    }
    return map;
  }, [snapshot.folders]);

  const counts = useMemo(() => {
    const active = snapshot.ciphers.filter((c) => !c.deleted);
    return {
      all: active.length,
      favorites: active.filter((c) => c.favorite).length,
      logins: active.filter((c) => c.cipherType === 1).length,
      cards: active.filter((c) => c.cipherType === 3).length,
      identities: active.filter((c) => c.cipherType === 4).length,
      passkeys: active.filter((c) => c.passkeys.length > 0).length,
      databases: active.filter(isDatabase).length,
      notes: active.filter((c) => c.cipherType === 2 && !isDatabase(c)).length,
      trash: snapshot.ciphers.filter((c) => c.deleted).length,
    };
  }, [snapshot.ciphers]);

  const pronounce = usePronunciation(query);
  const filteredCiphers = useMemo(() => {
    const q = query.trim().toLowerCase();
    const scores = new Map<string, number>();
    const rows = snapshot.ciphers.filter((c) => {
      if (filter.kind === "trash") {
        if (!c.deleted) return false;
      } else {
        if (c.deleted) return false;
        if (filter.kind === "favorites" && !c.favorite) return false;
        if (filter.kind === "logins" && c.cipherType !== 1) return false;
        if (filter.kind === "cards" && c.cipherType !== 3) return false;
        if (filter.kind === "identities" && c.cipherType !== 4) return false;
        if (filter.kind === "passkeys" && c.passkeys.length === 0) return false;
        if (filter.kind === "databases" && !isDatabase(c)) return false;
        if (filter.kind === "notes" && (c.cipherType !== 2 || isDatabase(c))) return false;
        if (filter.kind === "folder" && c.folderId !== filter.folderId) return false;
      }

      if (!q) return true;
      const score = titleScore(q, c, pronounce);
      const fieldsMatch = (
        databaseSearch(c).toLowerCase().includes(q) ||
        (c.username?.toLowerCase().includes(q) ?? false) ||
        (c.notes?.toLowerCase().includes(q) ?? false) ||
        c.uris.some((u) => u.toLowerCase().includes(q)) ||
        (c.card?.cardholderName?.toLowerCase().includes(q) ?? false) ||
        (c.card?.brand?.toLowerCase().includes(q) ?? false) ||
        (c.card?.number?.replace(/\s+/g, "").toLowerCase().includes(q) ?? false) ||
        formatIdentityName(c.identity).toLowerCase().includes(q) ||
        (c.identity?.email?.toLowerCase().includes(q) ?? false) ||
        (c.identity?.phone?.toLowerCase().includes(q) ?? false) ||
        (c.identity?.company?.toLowerCase().includes(q) ?? false) ||
        (c.identity?.ssn?.toLowerCase().includes(q) ?? false) ||
        (c.identity?.address1?.toLowerCase().includes(q) ?? false) ||
        c.passkeys.some(
          (p) =>
            p.rpId.toLowerCase().includes(q) ||
            (p.rpName?.toLowerCase().includes(q) ?? false) ||
            (p.userName?.toLowerCase().includes(q) ?? false),
        )
      );
      scores.set(c.id, Math.max(score, fieldsMatch ? 550 : 0));
      return fieldsMatch || score > 0;
    });
    if (q) rows.sort((a, b) => (scores.get(b.id) ?? 0) - (scores.get(a.id) ?? 0));
    return rows;
  }, [snapshot.ciphers, filter, query, pronounce]);

  const selectedCipher = useMemo(
    () =>
      filteredCiphers.find((c) => c.id === selectedId) ??
      filteredCiphers[0] ??
      null,
    [filteredCiphers, selectedId],
  );

  const handleSync = async () => {
    if (syncing) return;
    if (!syncError) {
      const remainMs = syncCooldownUntilRef.current - Date.now();
      if (remainMs > 0) {
        const waitSecs = Math.ceil(remainMs / 1000);
        showToast(`刚刚已同步过，请 ${waitSecs} 秒后再试`);
        return;
      }
    }
    setSyncing(true);
    setSyncError(null);
    try {
      const next = await api.syncVault();
      syncCooldownUntilRef.current = Date.now() + 10_000;
      onSnapshotUpdated(next);
      setNowTick(Date.now());
      showToast(`同步完成，共 ${next.ciphers.length} 条记录`);
    } catch (err) {
      const msg = typeof err === "string" ? err : String(err);
      setSyncError(msg);
      showToast(`同步失败：${msg}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleLock = async () => {
    await api.lockVault();
    onLocked();
  };

  const handleLogout = async () => {
    await api.logoutVault();
    onLoggedOut();
  };

  const handleToggleFavorite = async (cipher: VaultCipher) => {
    try {
      const next = await api.toggleCipherFavorite(cipher.id, !cipher.favorite);
      onSnapshotUpdated(next);
      if (next.ciphers.find(c => c.id === cipher.id)?.favorite !== !cipher.favorite) {
        showToast("收藏状态未确认，请同步后核对");
        return;
      }
      showToast(!cipher.favorite ? "已加入收藏夹" : "已取消收藏", !cipher.favorite ? cipher.id : undefined);
    } catch (err) {
      showToast(`操作失败：${typeof err === "string" ? err : String(err)}`);
    }
  };

  const handleQuickUpdateUris = async (
    cipher: VaultCipher,
    nextUris: string[],
    successMsg: string,
    nextUriEntries?: VaultUri[],
  ) => {
    const next = await api.updateCipher(cipher.id, {
      cipherType: cipher.cipherType,
      folderId: cipher.folderId ?? null,
      name: cipher.name,
      favorite: cipher.favorite,
      username: cipher.username ?? null,
      password: cipher.password ?? null,
      totpSecret: cipher.totpSecret ?? null,
      notes: cipher.notes ?? null,
      uris: nextUris,
      uriEntries: nextUriEntries ?? null,
      fields: cipher.fields,
      card: cipher.card ?? null,
      identity: cipher.identity ?? null,
    }, cipher.revisionDate);
    onSnapshotUpdated(next);
    showToast(successMsg);
  };

  const handleSoftDelete = async (cipher: VaultCipher) => {
    try {
      const next = await api.softDeleteCipher(cipher.id);
      onSnapshotUpdated(next);
      setEditorState(null);
      showToast(`已将「${cipher.name}」移入回收站`);
    } catch (err) {
      showToast(`删除失败：${typeof err === "string" ? err : String(err)}`);
    }
  };

  const handleRestore = async (cipher: VaultCipher) => {
    try {
      const next = await api.restoreCipher(cipher.id);
      onSnapshotUpdated(next);
      showToast(`已还原「${cipher.name}」`);
    } catch (err) {
      showToast(`还原失败：${typeof err === "string" ? err : String(err)}`);
    }
  };

  const handlePermanentDelete = async (cipher: VaultCipher) => {
    try {
      const next = await api.permanentDeleteCipher(cipher.id);
      onSnapshotUpdated(next);
      showToast(`已永久删除「${cipher.name}」`);
    } catch (err) {
      showToast(`永久删除失败：${typeof err === "string" ? err : String(err)}`);
    }
  };

  const handleCreateFolder = async () => {
    const trimmed = newFolderName.trim();
    if (!trimmed || folderBusy) return;
    setFolderBusy(true);
    try {
      const next = await api.createFolder(trimmed);
      onSnapshotUpdated(next);
      setNewFolderName("");
      setCreatingFolder(false);
      showToast(`已创建分组「${trimmed}」`);
    } catch (err) {
      showToast(`创建分组失败：${typeof err === "string" ? err : String(err)}`);
    } finally {
      setFolderBusy(false);
    }
  };

  const handleRenameFolder = async (folderId: string) => {
    const trimmed = renameFolderDraft.trim();
    if (!trimmed || folderBusy) return;
    setFolderBusy(true);
    try {
      const next = await api.renameFolder(folderId, trimmed);
      onSnapshotUpdated(next);
      setRenamingFolderId(null);
      setRenameFolderDraft("");
      showToast(`分组已重命名为「${trimmed}」`);
    } catch (err) {
      showToast(`重命名失败：${typeof err === "string" ? err : String(err)}`);
    } finally {
      setFolderBusy(false);
    }
  };

  const handleDeleteFolder = async (folderId: string, folderName: string) => {
    if (folderBusy) return;
    setFolderBusy(true);
    try {
      const next = await api.deleteFolder(folderId);
      onSnapshotUpdated(next);
      if (filter.kind === "folder" && filter.folderId === folderId) {
        setFilter({ kind: "all" });
      }
      showToast(`已删除分组「${folderName}」（分组内条目已保留在全部条目中）`);
    } catch (err) {
      showToast(`删除分组失败：${typeof err === "string" ? err : String(err)}`);
    } finally {
      setFolderBusy(false);
    }
  };

  const handleCopy = async (text: string, label: string, isSecret: boolean) => {
    try {
      const clearSecs = await api.copySecret(text, isSecret);
      showToast(
        isSecret
          ? clearSecs > 0
            ? `已安全复制${label}（排除剪贴板历史，${clearSecs} 秒后自动清空）`
            : `已安全复制${label}（排除剪贴板历史）`
          : `已复制${label}`,
      );
      return true;
    } catch {
      showToast(`复制${label}失败，请稍后重试`);
      return false;
    }
  };

  const actions = useVaultActions({ rows: filteredCiphers, inVault: section === "vault", snapshot, copy: handleCopy, toast: showToast, updated: onSnapshotUpdated });

  const isFilterActive = (target: VaultFilter) => {
    if (section !== "vault" || filter.kind !== target.kind) return false;
    if (filter.kind === "folder" && target.kind === "folder") {
      return filter.folderId === target.folderId;
    }
    return true;
  };

  const categories = [
    { f: { kind: "all" } as VaultFilter, label: "全部条目", count: counts.all, icon: ShieldCheck },
    { f: { kind: "favorites" } as VaultFilter, label: "已收藏", count: counts.favorites, icon: Star },
    { f: { kind: "logins" } as VaultFilter, label: "登录账号", count: counts.logins, icon: KeyRound },
    { f: { kind: "cards" } as VaultFilter, label: "卡片", count: counts.cards, icon: CreditCard },
    { f: { kind: "identities" } as VaultFilter, label: "身份", count: counts.identities, icon: User },
    { f: { kind: "passkeys" } as VaultFilter, label: "通行密钥", count: counts.passkeys, icon: Fingerprint },
    { f: { kind: "databases" } as VaultFilter, label: "数据库", count: counts.databases, icon: Database },
    { f: { kind: "notes" } as VaultFilter, label: "安全笔记", count: counts.notes, icon: FileText },
    { f: { kind: "trash" } as VaultFilter, label: "回收站", count: counts.trash, icon: Trash2 },
  ] as const;
  const filterLabel = filter.kind === "folder"
    ? folderMap.get(filter.folderId)
    : categories.find(({ f }) => f.kind === filter.kind)?.label;

  const syncStatus = (
    <div className="pt-1">
      <button
        type="button"
        disabled={syncing}
        onClick={() => void handleSync()}
        title={
          syncError
            ? `同步失败：${syncError}\n账号：${snapshot.profile.email}\n点击重试同步`
            : `${
                snapshot.syncedAt
                  ? `已是最新（${formatRelativeSyncTime(snapshot.syncedAt, nowTick)}）\n上次同步：${new Date(snapshot.syncedAt).toLocaleString("zh-CN")}`
                  : "尚未同步"
              }\n账号：${snapshot.profile.email}\n点击立即同步`
        }
        className={`flex w-full items-center rounded-lg border border-border/70 bg-surface-muted/50 transition-colors hover:bg-surface-muted disabled:opacity-75 cursor-pointer ${
          sidebarCollapsed ? "justify-center py-2 px-0" : "gap-2 px-2.5 py-1.5 text-left"
        }`}
      >
        {syncing ? (
          <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-primary" />
        ) : syncError ? (
          <AlertCircle className="h-4 w-4 shrink-0 text-amber" />
        ) : (
          <CheckCircle2 className="h-4 w-4 shrink-0 text-success" />
        )}
        {!sidebarCollapsed && (
          <div className="min-w-0 flex-1 leading-tight">
            <div
              className={`truncate text-[11px] font-medium ${
                syncing ? "text-primary" : syncError ? "text-amber" : "text-success"
              }`}
            >
              {syncing ? "正在同步..." : syncError ? "同步失败" : snapshot.syncedAt ? "已同步" : "等待同步"}
            </div>
            <div className="truncate text-[11px] text-fg-subtle">
              {syncing
                ? "连接云端..."
                : syncError
                  ? "点击重试"
                  : formatRelativeSyncTime(snapshot.syncedAt, nowTick)}
            </div>
          </div>
        )}
      </button>
    </div>
  );

  return (
    <div className="flex h-full flex-col bg-bg text-fg md:flex-row">
      {/* 左侧导航栏 */}
      <aside
        className={`hidden shrink-0 flex-col border-r border-border bg-surface-muted/60 transition-[width] duration-150 ${section === "settings" ? "" : "md:flex"} ${
          sidebarCollapsed ? "w-14" : "w-40 lg:w-46"
        }`}
      >
        {/* 上半区：分类筛选 + 分组 */}
        <nav className="lw-scroll flex-1 space-y-4 overflow-y-auto px-2 py-3 text-[13px]">
          {!sidebarCollapsed && <h2 className="px-2 pb-2 text-xs font-semibold text-fg-subtle">密码库</h2>}
          <div className="space-y-1">
            {categories.map((item) => {
              const Icon = item.icon;
              const active = isFilterActive(item.f);
              return (
                <button
                  key={item.label}
                  type="button"
                  title={`${item.label} (${item.count})`}
                  onClick={() => {
                    setSection("vault");
                    if (!actions.managing && item.f.kind === "favorites") {
                      setQuery("");
                      listRef.current?.scrollTo(0, 0);
                    }
                    setFilter(item.f);
                  }}
                  className={`flex w-full items-center rounded-lg py-2 font-medium transition-colors cursor-pointer ${
                    sidebarCollapsed ? "justify-center px-0" : "justify-between px-2"
                  } ${
                    active
                      ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
                      : "text-fg-muted hover:bg-surface-muted hover:text-fg"
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <Icon className="h-4 w-4 shrink-0" />
                    {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                  </span>
                  {!sidebarCollapsed && (
                    <span className="ml-1 shrink-0 text-xs tabular-nums opacity-80">
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          {!sidebarCollapsed ? (
            <div className="space-y-0.5 border-t border-border/60 pt-2">
              <div className="flex items-center justify-between px-2 pb-0.5">
                <span className="text-[11px] font-medium text-fg-subtle">分组</span>
                <button
                  type="button"
                  title="新建分组"
                  onClick={() => {
                    setCreatingFolder((v) => !v);
                    setNewFolderName("");
                  }}
                  className="rounded p-0.5 text-fg-subtle hover:bg-surface-muted hover:text-fg cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5" />
                </button>
              </div>

              {creatingFolder && (
                <div className="flex items-center gap-1 px-1 pb-1.5">
                  <Input
                    autoFocus
                    placeholder="新分组名"
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") void handleCreateFolder();
                      if (e.key === "Escape") setCreatingFolder(false);
                    }}
                    className="h-7 px-2 text-xs"
                  />
                  <button
                    type="button"
                    disabled={folderBusy || !newFolderName.trim()}
                    onClick={() => void handleCreateFolder()}
                    className="rounded bg-primary p-1 text-primary-fg disabled:opacity-40 cursor-pointer"
                  >
                    <Check className="h-3.5 w-3.5" />
                  </button>
                </div>
              )}

              {snapshot.folders.map((folder) => {
                const target: VaultFilter = { kind: "folder", folderId: folder.id };
                const active = isFilterActive(target);
                if (renamingFolderId === folder.id) {
                  return (
                    <div key={folder.id} className="flex items-center gap-1 px-1 py-0.5">
                      <Input
                        autoFocus
                        value={renameFolderDraft}
                        onChange={(e) => setRenameFolderDraft(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") void handleRenameFolder(folder.id);
                          if (e.key === "Escape") setRenamingFolderId(null);
                        }}
                        className="h-7 px-2 text-xs"
                      />
                      <button
                        type="button"
                        disabled={folderBusy || !renameFolderDraft.trim()}
                        onClick={() => void handleRenameFolder(folder.id)}
                        className="rounded bg-primary p-1 text-primary-fg disabled:opacity-40 cursor-pointer"
                      >
                        <Check className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                }
                return (
                  <div
                    key={folder.id}
                    className={`group flex w-full items-center justify-between gap-1 rounded-lg px-2 py-1.5 font-medium transition-colors ${
                      active
                        ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
                        : "text-fg-muted hover:bg-surface-muted hover:text-fg"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSection("vault");
                        setFilter(target);
                        setEditorState(null);
                      }}
                      className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
                    >
                      <Folder className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">{folder.name}</span>
                    </button>
                    <div className="hidden shrink-0 items-center gap-0.5 group-hover:flex group-focus-within:flex">
                      <button
                        type="button"
                        title="重命名分组"
                        onClick={() => {
                          setRenamingFolderId(folder.id);
                          setRenameFolderDraft(folder.name);
                        }}
                        className="rounded p-0.5 text-fg-subtle hover:text-fg cursor-pointer"
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        type="button"
                        title="删除分组（仅删除分组，不删除内部条目）"
                        onClick={() => void handleDeleteFolder(folder.id, folder.name)}
                        className="rounded p-0.5 text-fg-subtle hover:text-danger cursor-pointer"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            snapshot.folders.length > 0 && (
              <div className="space-y-0.5 border-t border-border/60 pt-2">
                {snapshot.folders.map((folder) => {
                  const target: VaultFilter = { kind: "folder", folderId: folder.id };
                  const active = isFilterActive(target);
                  return (
                    <button
                      key={folder.id}
                      type="button"
                      title={`分组：${folder.name}`}
                      onClick={() => {
                        setSection("vault");
                        setFilter(target);
                        setEditorState(null);
                      }}
                      className={`flex w-full items-center justify-center rounded-lg py-1.5 transition-colors cursor-pointer ${
                        active
                          ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
                          : "text-fg-muted hover:bg-surface-muted hover:text-fg"
                      }`}
                    >
                      <Folder className="h-4 w-4 shrink-0" />
                    </button>
                  );
                })}
              </div>
            )
          )}
        </nav>

        {/* 沉底区：工具入口 + 紧凑同步状态（消除中间大片空白，去掉冗余邮箱行） */}
        <div className="border-t border-border/80 p-2 space-y-1 text-[13px]">
          {navigator.platform.startsWith("Win") && <button
            type="button"
            title="待保存草稿"
            aria-current={section === "drafts" ? "page" : undefined}
            onClick={() => setSection("drafts")}
            className={`flex w-full items-center rounded-lg py-2 font-medium transition-colors ${sidebarCollapsed ? "justify-center" : "gap-2 px-2"} ${section === "drafts"
              ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
              : "text-fg-muted hover:bg-surface-muted hover:text-fg"}`}
          >
            <FileText className="size-4 shrink-0" />
            {!sidebarCollapsed && "待保存草稿"}
          </button>}
          <button
            type="button"
            title="安全中心"
            onClick={() => setSection("tools")}
            className={`flex w-full items-center rounded-lg py-2 font-medium transition-colors cursor-pointer ${
              sidebarCollapsed ? "justify-center px-0" : "gap-2 px-2"
            } ${
              section === "tools"
                ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
                : "text-fg-muted hover:bg-surface-muted hover:text-fg"
            }`}
          >
            <ShieldAlert className="h-4 w-4 shrink-0" />
            {!sidebarCollapsed && <span className="truncate">安全中心</span>}
          </button>
          <button
            type="button"
            title="生成器"
            onClick={() => setSection("generator")}
            className={`flex w-full items-center rounded-lg py-2 font-medium transition-colors cursor-pointer ${
              sidebarCollapsed ? "justify-center px-0" : "gap-2 px-2"
            } ${
              section === "generator"
                ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
                : "text-fg-muted hover:bg-surface-muted hover:text-fg"
            }`}
          >
            <Wand2 className="h-4 w-4 shrink-0" />
            {!sidebarCollapsed && <span className="truncate">生成器</span>}
          </button>
          <button
            type="button"
            title="设置与安全"
            onClick={openSettings}
            className={`flex w-full items-center rounded-lg py-2 font-medium transition-colors cursor-pointer ${
              sidebarCollapsed ? "justify-center px-0" : "gap-2 px-2"
            } ${
              section === "settings"
                ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/15"
                : "text-fg-muted hover:bg-surface-muted hover:text-fg"
            }`}
          >
            <Settings className="h-4 w-4 shrink-0" />
            {!sidebarCollapsed && <span className="truncate">设置与安全</span>}
          </button>

          {syncStatus}
        </div>
      </aside>

      {actions.overlays}
      {/* 主内容区域 */}
      <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
        {/* 从检查结果进入密码库时保留原列表、滚动位置和本次查询结果。 */}
        {(section === "tools" || (section === "vault" && securityReturn)) && (
          <div className={section === "tools" ? "flex min-w-0 flex-1" : "hidden"}>
            <Suspense fallback={<SectionLoadingFallback />}>
              <SecurityCenter
                onDuplicates={actions.reviewDuplicates}
                key={snapshot.profile.id + snapshot.profile.serverUrl}
                snapshot={snapshot}
                onView={(id, category) => {
                  setSecurityReturn(category);
                  setQuery("");
                  setFilter({ kind: "all" });
                  setSelectedId(id);
                  setEditorState(null);
                  setMobileDetailOpen(true);
                  setSection("vault");
                }}
              />
            </Suspense>
          </div>
        )}
        {section === "vault" ? (
          <>
            {/* 中间条目列表 */}
            <div
              style={{ "--lw-list-w": `${listWidth}px` } as React.CSSProperties}
              className={`@container/list w-full flex-col bg-surface md:w-[var(--lw-list-w)] md:max-w-[calc(100%_-_356px)] md:shrink-0 ${
                mobileDetailOpen ? "hidden md:flex" : "flex"
              }`}
            >
              <div className="flex h-15 shrink-0 items-center gap-2 px-3">
                <div className="relative flex-1 min-w-0">
                  <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-fg-subtle" />
                  <Input
                    ref={searchInputRef}
                    type="search"
                    enterKeyHint="search"
                    aria-label="搜索条目"
                    placeholder="搜索条目、拼音或首字母"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    className="h-9 bg-surface-muted/60 pl-8 pr-7 text-[13px] @min-[280px]/list:pr-14"
                  />
                  {query ? (
                    <button
                      type="button"
                      aria-label="清空搜索"
                      onClick={() => setQuery("")}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  ) : (
                    <kbd className="pointer-events-none hidden @min-[280px]/list:inline-flex items-center rounded border border-border bg-surface-muted px-1.5 py-0.5 font-mono text-[11px] text-fg-subtle absolute right-2 top-1/2 -translate-y-1/2">
                      Ctrl+K
                    </kbd>
                  )}
                </div>
                <Button
                  variant="default"
                  size="icon"
                  className="h-9 w-9 shrink-0"
                  title="新建条目"
                  onClick={() => {
                    setEditorState({ mode: "create" });
                    setMobileDetailOpen(true);
                  }}
                >
                  <Plus className="h-4 w-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="md:hidden"
                  title="立即同步"
                  disabled={syncing}
                  onClick={() => void handleSync()}
                >
                  <RefreshCw className={`h-4 w-4 ${syncing ? "animate-spin" : ""}`} />
                </Button>
              </div>

              <div className="flex shrink-0 items-center gap-1 border-b border-border px-3 pb-2">
                <h2 className="hidden truncate text-sm font-semibold md:block">{filterLabel}</h2>
                <select
                  aria-label="筛选条目"
                  className="min-w-0 max-w-1/2 rounded-md bg-surface-muted px-2 py-1 text-sm md:hidden"
                  value={filter.kind === "folder" ? `folder:${filter.folderId}` : filter.kind}
                  onChange={(event) => {
                    const value = event.target.value;
                    if (!actions.managing && value === "favorites") {
                      setQuery("");
                      listRef.current?.scrollTo(0, 0);
                    }
                    const category = categories.find(({ f }) => f.kind === value);
                    setFilter(category?.f ?? { kind: "folder", folderId: value.slice(7) });
                  }}
                >
                  {categories.map(({ f, label }) => <option key={f.kind} value={f.kind}>{label}</option>)}
                  {snapshot.folders.map(({ id, name }) => (
                    <option key={id} value={`folder:${id}`}>分组 · {name}</option>
                  ))}
                </select>
                <span className="ml-auto shrink-0 text-xs tabular-nums text-fg-subtle">
                  {query.trim() ? "找到 " : "共 "}{filteredCiphers.length} 条
                </span>
                {actions.toolbar}
              </div>
              {actions.selection}
              <div ref={listRef} className="lw-scroll flex-1 space-y-1 overflow-y-auto p-2">
                {filteredCiphers.length === 0 ? (
                  <div className="flex h-48 flex-col items-center justify-center text-center text-xs text-fg-subtle">
                    <ShieldCheck className="mb-2 h-8 w-8 opacity-40" />
                    <div>{query.trim() ? "没有匹配的条目" : "此分类暂无条目"}</div>
                    {query.trim() && (
                      <Button variant="ghost" size="sm" className="mt-2 text-primary" onClick={() => setQuery("")}>
                        清空搜索
                      </Button>
                    )}
                  </div>
                ) : (
                  filteredCiphers.map((item) => {
                    const active = actions.managing ? actions.checked(item) : selectedCipher?.id === item.id;
                    const disabled = actions.managing && !actions.writable(item);
                    const activate = () => {
                      if (actions.managing) return actions.toggle(item);
                      setSelectedId(item.id);
                      setEditorState(null);
                      setMobileDetailOpen(true);
                    };
                    const tintClass = active
                      ? "bg-primary text-primary-fg border-transparent"
                      : getAvatarTint(item.name);
                    return (
                      <div
                        key={item.id}
                        onContextMenu={e => actions.context(e, item)}
                        aria-current={!actions.managing && active ? "true" : undefined}
                        role={actions.managing ? "checkbox" : "button"}
                        aria-checked={actions.managing ? active : undefined}
                        aria-disabled={disabled}
                        title={disabled ? "仅可批量修改未删除的个人条目" : undefined}
                        tabIndex={disabled ? -1 : 0}
                        onClick={activate}
                        onKeyDown={(e) => {
                          actions.shortcut(e, item);
                          if (e.target !== e.currentTarget) return;
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            activate();
                          }
                        }}
                        className={`${actions.managing ? "" : "group"} flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2.5 text-left transition-colors ${disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer"} ${
                          active
                            ? "bg-primary-soft ring-1 ring-primary/30"
                            : "hover:bg-surface-muted"
                        }`}
                      >
                        {actions.managing && (
                          <input type="checkbox" aria-hidden="true" tabIndex={-1} readOnly
                            checked={active} disabled={disabled} className="pointer-events-none size-4 shrink-0 accent-primary" />
                        )}
                        <div
                          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border text-xs font-semibold ${tintClass}`}
                        >
                          {item.cipherType === 3 ? (
                            <CreditCard className="h-4 w-4" />
                          ) : item.cipherType === 4 ? (
                            <User className="h-4 w-4" />
                          ) : isDatabase(item) ? (
                            <Database className="size-4" />
                          ) : item.cipherType === 2 ? (
                            <FileText className="h-4 w-4" />
                          ) : (
                            item.name.slice(0, 1).toUpperCase() || "?"
                          )}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-sm font-medium text-fg">
                              {item.name}
                            </span>
                            {item.favorite && (
                              <Star className="h-3 w-3 shrink-0 fill-amber text-amber" />
                            )}
                          </div>
                          <div className="mt-0.5 flex items-center gap-1.5 text-xs text-fg-muted">
                            <span className="truncate">
                              {getCipherSubtitle(item)}
                            </span>
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1 group-hover:hidden group-focus-within:hidden">
                          {item.passkeys.length > 0 && (
                            <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                              PK
                            </Badge>
                          )}
                          {item.hasTotp && (
                            <Badge variant="primary" className="px-1.5 py-0 text-[10px]">
                              2FA
                            </Badge>
                          )}
                        </div>
                        {!actions.managing && (item.username || item.password) && (
                          <div
                            className="hidden shrink-0 items-center gap-1 group-hover:flex group-focus-within:flex"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {item.username && (
                              <button
                                type="button"
                                title="快速复制账号"
                                onClick={() => void handleCopy(item.username!, "用户名", false)}
                                className="rounded-md border border-border bg-bg p-1 text-fg-muted hover:text-fg cursor-pointer"
                              >
                                <User className="h-3.5 w-3.5" />
                              </button>
                            )}
                            {item.password && (
                              <button
                                type="button"
                                title="快速安全复制密码"
                                onClick={() => void handleCopy(item.password!, "密码", true)}
                                className="rounded-md border border-border bg-bg p-1 text-primary hover:bg-primary/15 cursor-pointer"
                              >
                                <Copy className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
              {actions.footer}
            </div>

            {/* 可拖拽列表宽度分割线（仅桌面端显示） */}
            <div
              role="separator"
              aria-orientation="vertical"
              title="左右拖拽调节列表宽度"
              onPointerDown={(event) => {
                if (event.button !== 0) return;
                event.currentTarget.setPointerCapture(event.pointerId);
              }}
              onPointerMove={(event) => {
                const bar = event.currentTarget;
                if (!bar.hasPointerCapture(event.pointerId)) return;
                const bounds = bar.parentElement!.getBoundingClientRect();
                const width = Math.round(event.clientX - bounds.left);
                setListWidth(Math.max(230, Math.min(420, bounds.width - 356, width)));
              }}
              onLostPointerCapture={() => {
                try {
                  window.localStorage.setItem("lw_list_pane_width", String(listWidthRef.current));
                } catch {
                  // 忽略受限存储环境
                }
              }}
              className="hidden md:flex w-1.5 shrink-0 touch-none select-none cursor-col-resize items-center justify-center border-r border-border bg-surface hover:bg-primary/25 transition-colors"
            >
              <div className="h-8 w-0.5 rounded-full bg-border" />
            </div>

            {/* 右侧详情 / 编辑面板 */}
            <main
              className={`min-w-0 flex-1 bg-bg ${
                mobileDetailOpen ? "flex flex-col" : "hidden md:flex md:flex-col"
              }`}
            >
              {securityReturn && !editorState && (
                <button
                  className="flex shrink-0 items-center gap-2 border-b border-border bg-surface px-4 py-2 text-sm text-primary hover:bg-primary-soft"
                  onClick={() => setSection("tools")}
                >
                  <ArrowLeft size={16} />返回{securityReturn}列表
                </button>
              )}
              {editorState ? (
                <Suspense fallback={<SectionLoadingFallback />}>
                  <CipherEditor
                    key={
                      editorState.mode === "edit"
                        ? editorState.cipher.id
                        : `create-new-${filter.kind}-${editorState.initialPassword ?? ""}-${editorState.initialUsername ?? ""}`
                    }
                    mode={editorState.mode}
                    initialCipher={editorState.mode === "edit" ? editorState.cipher : null}
                    initialUsername={
                      editorState.mode === "create" ? editorState.initialUsername : undefined
                    }
                    initialPassword={
                      editorState.mode === "create" ? editorState.initialPassword : undefined
                    }
                    defaultCipherType={
                      editorState.mode === "create" &&
                      (editorState.initialPassword || editorState.initialUsername)
                        ? 1
                        : filter.kind === "cards"
                          ? 3
                          : filter.kind === "identities"
                            ? 4
                            : filter.kind === "databases" ? databaseType
                            : filter.kind === "notes"
                              ? 2
                              : 1
                    }
                    defaultFolderId={filter.kind === "folder" ? filter.folderId : null}
                    folders={snapshot.folders}
                    onSaved={(cipherId, nextSnap, msg) => {
                      onSnapshotUpdated(nextSnap);
                      setSelectedId(cipherId);
                      setEditorState(null);
                      showToast(msg);
                    }}
                    onCancel={() => {
                      if (editorState.mode === "create") setMobileDetailOpen(false);
                      setEditorState(null);
                    }}
                  />
                </Suspense>
              ) : selectedCipher ? (
                <CipherDetail
                  key={selectedCipher.id}
                  cipher={selectedCipher}
                  folderName={
                    selectedCipher.folderId ? folderMap.get(selectedCipher.folderId) : null
                  }
                  accountEmail={snapshot.profile.email}
                  serverUrl={snapshot.profile.serverUrl}
                  onCopy={handleCopy}
                  onEdit={(cipher) => setEditorState({ mode: "edit", cipher })}
                  onToggleFavorite={handleToggleFavorite}
                  onQuickUpdateUris={handleQuickUpdateUris}
                  onSoftDelete={handleSoftDelete}
                  onRestore={handleRestore}
                  onPermanentDelete={handlePermanentDelete}
                  onBackMobile={() => securityReturn ? setSection("tools") : setMobileDetailOpen(false)}
                />
              ) : (
                <div className="flex h-full flex-col items-center justify-center p-8 text-center text-sm text-fg-subtle">
                  <ShieldCheck className="mb-3 h-10 w-10 opacity-35" />
                  <p>在左侧选择一条密码查看详情，或点击「+」新建条目</p>
                </div>
              )}
            </main>
          </>
        ) : section === "drafts" ? (
          <Suspense fallback={<SectionLoadingFallback />}>
            <DraftsView key={snapshot.profile.id + snapshot.profile.serverUrl} />
          </Suspense>
        ) : section === "tools" ? null : section === "generator" ? (
          <main className="@container/tools min-w-0 flex-1 bg-bg">
            <Suspense fallback={<SectionLoadingFallback />}>
              <GeneratorView
                onCopy={handleCopy}
                history={genHistory}
                onAddHistory={(item) =>
                  setGenHistory((prev) => {
                    const deduped = prev.filter((x) => x.value !== item.value);
                    return [item, ...deduped].slice(0, 20);
                  })
                }
                onClearHistory={() => setGenHistory([])}
                onCreateCipher={({ username, password }) => {
                  setSection("vault");
                  setEditorState({ mode: "create", initialUsername: username, initialPassword: password });
                  setMobileDetailOpen(true);
                }}
              />
            </Suspense>
          </main>
        ) : (
          <main className="@container/tools min-w-0 flex-1 bg-bg">
            <Suspense fallback={<SectionLoadingFallback />}>
              <SettingsView snapshot={snapshot} onLock={handleLock} onLogout={handleLogout}
                onBack={() => setSection("vault")} sidebarCollapsed={sidebarCollapsed} syncStatus={syncStatus} />
            </Suspense>
          </main>
        )}
      </div>

      {/* 手机端底部导航栏（适配底部安全区） */}
      <nav className="flex shrink-0 items-center justify-around border-t border-border bg-surface px-2 pt-1.5 pb-[max(0.5rem,env(safe-area-inset-bottom))] md:hidden">
        {(
          [
            { id: "vault" as const, label: "密码库", icon: ShieldCheck },
            { id: "tools" as const, label: "安全", icon: ShieldAlert },
            { id: "generator" as const, label: "生成器", icon: Wand2 },
            { id: "settings" as const, label: "设置", icon: Settings },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = section === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                if (tab.id === "settings") openSettings();
                else setSection(tab.id);
                setMobileDetailOpen(false);
              }}
              className={`flex flex-col items-center gap-0.5 rounded-lg px-4 py-1 text-[11px] font-medium cursor-pointer ${
                active ? "text-primary" : "text-fg-muted"
              }`}
            >
              <Icon className="h-5 w-5" />
              {tab.label}
            </button>
          );
        })}
      </nav>

      {/* 轻提示 Toast */}
      {toast && (
        <div
          role="status"
          className="fixed bottom-16 left-1/2 z-50 w-max max-w-[90vw] break-all -translate-x-1/2 rounded-full border border-border-strong bg-surface px-4 py-2 text-xs font-medium text-fg shadow-lg md:bottom-5"
        >
          {toast.message}
          {toast.favoriteId && section === "vault" && !actions.managing && !editorState && (
            <button
              className="ml-3 font-medium text-primary hover:underline"
              onClick={() => {
                setQuery("");
                setFilter({ kind: "favorites" });
                setSelectedId(toast.favoriteId!);
                setMobileDetailOpen(false);
                setToast(null);
                requestAnimationFrame(() => {
                  listRef.current?.querySelector('[aria-current="true"]')?.scrollIntoView({ block: "center" });
                });
              }}
            >
              查看已收藏
            </button>
          )}
        </div>
      )}
    </div>
  );
}
