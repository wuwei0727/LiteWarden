import { isDatabase, databaseType, databaseSearch } from "@/lib/databaseEntry";
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
} from "react";
import { rankRecent, titleScore, usePronunciation } from "@/lib/vaultSearch";
import { fuzzyMatchScore, preferLiteral } from "@/lib/loginSearch";
import { subscribe } from "@/lib/events";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import {
  AlertTriangle,
  ArrowLeft,
  ChevronRight,
  Clock,
  CornerDownLeft,
  CreditCard,
  Eye,
  EyeOff,
  Database,
  FileText,
  Fingerprint,
  GripHorizontal,
  KeyRound,
  Loader2,
  Lock,
  Monitor,
  Pin,
  PinOff,
  Plus,
  Search,
  Send,
  ShieldCheck,
  Star,
  User,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CipherDetail } from "@/components/CipherDetail";
import { CipherEditor } from "@/components/CipherEditor";
import {
  api,
  type AutoTypeSettingsDto,
  type MatchReason,
  type QuickAccessContextDto,
  type VaultFolder,
  type VaultCipher,
} from "@/lib/tauri";

const REASON_LABELS: Record<
  MatchReason,
  { text: string; variant: "primary" | "success" | "amber" | "default" }
> = {
  remembered: { text: "已记住", variant: "success" },
  domainMatch: { text: "域名匹配", variant: "success" },
  exactExe: { text: "应用匹配", variant: "primary" },
  exactTitle: { text: "标题匹配", variant: "primary" },
  regexRule: { text: "正则规则", variant: "amber" },
  recentUsed: { text: "曾在此使用", variant: "amber" },
  smartGuess: { text: "智能推荐", variant: "default" },
};

/** 从条目网址列表提取主展示域名（如 mail.qq.com） */
function extractPrimaryHost(uris: string[]): string | null {
  for (const raw of uris) {
    const lower = raw.trim().toLowerCase();
    if (lower.startsWith("litewarden://") || lower.startsWith("wardtype://")) continue;
    try {
      const u = new URL(raw.includes("://") ? raw : `https://${raw}`);
      if (u.hostname) return u.hostname.replace(/^www\./, "");
    } catch {
      // 忽略非法 URI
    }
  }
  return null;
}

function buildQuickSavePreset(target: QuickAccessContextDto["target"]): {
  name: string;
  uri: string;
} {
  if (!target) return { name: "", uri: "" };
  const rawUrl = target.browserUrl?.trim();
  if (rawUrl) {
    try {
      const u = new URL(rawUrl.includes("://") ? rawUrl : `https://${rawUrl}`);
      if (!["http:", "https:"].includes(u.protocol) || !u.hostname || u.username || u.password) {
        return { name: target.title, uri: "" };
      }
      const host = u.hostname.replace(/^www\./, "");
      return { name: host, uri: u.toString() };
    } catch {
      return { name: target.title, uri: "" };
    }
  }
  const exe = target.exeName?.trim() || "";
  const title = target.title?.trim() || "";
  if (target.isBrowser) return { name: title, uri: "" };
  if (exe) {
    const baseName = exe.replace(/\.exe$/i, "");
    const friendly = title && title.length <= 36 ? title : baseName;
    return {
      name: friendly,
      uri: `litewarden://win/${encodeURIComponent(exe)}?field=exe`,
    };
  }
  return { name: title, uri: "" };
}

function formatIdentityDisplayName(identity: VaultCipher["identity"]): string {
  if (!identity) return "";
  const parts = [identity.firstName, identity.middleName, identity.lastName]
    .map((s) => s?.trim())
    .filter((s): s is string => Boolean(s));
  if (parts.length === 0) return identity.title?.trim() || "";
  const joined = parts.join(" ");
  const hasCjk = /[\u4e00-\u9fff]/.test(joined);
  const core =
    hasCjk && identity.lastName?.trim() && identity.firstName?.trim() && !identity.middleName?.trim()
      ? `${identity.lastName.trim()}${identity.firstName.trim()}`
      : joined;
  return identity.title?.trim() ? `${identity.title.trim()} ${core}` : core;
}

function getQuickEntrySubtitle(cipher: VaultCipher): string {
  if (cipher.cipherType === 2) return isDatabase(cipher) ? "数据库" : "安全笔记";
  if (cipher.cipherType === 3) {
    const digits = cipher.card?.number?.replace(/\s+/g, "") ?? "";
    const last4 = digits.length >= 4 ? `•••• ${digits.slice(-4)}` : "";
    const parts = [cipher.card?.brand, last4].filter(Boolean);
    return parts.join(" · ") || cipher.card?.cardholderName || "卡片";
  }
  if (cipher.cipherType === 4) {
    return (
      formatIdentityDisplayName(cipher.identity) ||
      cipher.identity?.email ||
      cipher.identity?.phone ||
      cipher.identity?.company ||
      "身份"
    );
  }
  return cipher.username || "无用户名";
}

/** 搜索词高亮：优先高亮连续子串，其次高亮模糊子序列命中的字符 */
function HighlightText({ text, query }: { text: string; query: string }): ReactNode {
  const q = query.trim().toLowerCase();
  if (!q || !text) return text;
  const lower = text.toLowerCase();
  const idx = lower.indexOf(q);
  if (idx >= 0) {
    return (
      <>
        {text.slice(0, idx)}
        <mark className="rounded-xs bg-amber/25 px-0.5 text-fg font-semibold">
          {text.slice(idx, idx + q.length)}
        </mark>
        {text.slice(idx + q.length)}
      </>
    );
  }

  // 模糊子序列逐字符高亮
  const positions = new Set<number>();
  let qi = 0;
  for (let ti = 0; ti < lower.length && qi < q.length; ti++) {
    if (lower[ti] === q[qi]) {
      positions.add(ti);
      qi += 1;
    }
  }
  if (qi < q.length) return text;

  const parts: ReactNode[] = [];
  let i = 0;
  while (i < text.length) {
    const matched = positions.has(i);
    let j = i + 1;
    while (j < text.length && positions.has(j) === matched) {
      j += 1;
    }
    const seg = text.slice(i, j);
    parts.push(
      matched ? (
        <mark key={i} className="rounded-xs bg-amber/25 text-fg font-semibold">
          {seg}
        </mark>
      ) : (
        <span key={i}>{seg}</span>
      ),
    );
    i = j;
  }
  return parts;
}

const BADGE_TINTS = [
  "bg-blue-500/18 text-blue-300 border-blue-400/25",
  "bg-emerald-500/18 text-emerald-300 border-emerald-400/25",
  "bg-amber-500/18 text-amber-300 border-amber-400/25",
  "bg-cyan-500/18 text-cyan-300 border-cyan-400/25",
  "bg-rose-500/18 text-rose-300 border-rose-400/25",
  "bg-indigo-500/18 text-indigo-300 border-indigo-400/25",
];

function getBadgeTint(seed: string): string {
  let hash = 0;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash * 31 + seed.charCodeAt(i)) | 0;
  }
  return BADGE_TINTS[Math.abs(hash) % BADGE_TINTS.length];
}

const quickFilters = [
  ["all", "全部"],
  ["password", "密码"],
  ["passkey", "通行密钥"],
  [3, "卡片"],
  [4, "身份"],
  [databaseType, "数据库"],
  [2, "笔记"],
] as const;

type QuickFilter = (typeof quickFilters)[number][0];

function matchesQuickFilter(cipher: VaultCipher, filter: QuickFilter) {
  if (cipher.deleted) return false;
  if (filter === "all") return true;
  if (filter === "password") return cipher.cipherType === 1 && Boolean(cipher.password);
  if (filter === "passkey") return cipher.cipherType === 1 && cipher.passkeys.length > 0;
  return (isDatabase(cipher) ? databaseType : cipher.cipherType) === filter;
}

type FillMode = "smart" | "submit" | "username" | "password" | "totp";

const FILL_MODE_LABELS: Record<FillMode, string> = {
  smart: "填充",
  submit: "填充并提交",
  username: "仅填账号",
  password: "仅填密码",
  totp: "仅填动态码",
};

const FILL_ACTIONS = [
  { mode: "smart", icon: CornerDownLeft, shortcut: "Enter", hint: "按当前填充规则输入登录信息" },
  { mode: "submit", icon: Send, shortcut: "Ctrl+Enter", hint: "填充后按回车提交" },
  { mode: "password", icon: KeyRound, shortcut: "Ctrl+P", hint: "只填入所选账号的密码" },
  { mode: "totp", icon: Clock, shortcut: "Ctrl+T", hint: "只填入当前动态验证码" },
] as const;

export function QuickAccessWindow() {
  const [ctx, setCtx] = useState<QuickAccessContextDto | null>(null);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<QuickFilter>("all");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // 右侧预览状态
  const [idle, setIdle] = useState(false);

  // 锁定态快速解锁（支持 PIN / 主密码切换）
  const [unlockMethod, setUnlockMethod] = useState<"pin" | "master">("master");
  const [unlockSecret, setUnlockSecret] = useState("");
  const [showUnlockPwd, setShowUnlockPwd] = useState(false);
  const [unlocking, setUnlocking] = useState(false);

  // 只在点击新增时捕获初始目标。草稿正文留在同一个 CipherEditor 中。
  const [reviewId, setReviewId] = useState<string | null>(null);
  const [draftsOpen, setDraftsOpen] = useState(false);
  const draftsRef = useRef<HTMLDivElement>(null);
  const draftsTriggerRef = useRef<HTMLButtonElement>(null);
  const [draft, setDraft] = useState<{
    name: string;
    uri: string;
    registrationId?: string;
    signupAccounts?: [string, string] | null;
    username?: string;
    password?: string;
    partial?: boolean;
    folders?: VaultFolder[];
    email: QuickAccessContextDto["email"];
    serverUrl: QuickAccessContextDto["serverUrl"];
  } | null>(null);
  const [draftPaused, setDraftPaused] = useState(false);
  const draftActive = !!draft && !draftPaused;
  useEffect(() => {
    setDraftPaused(false);
  }, [draft]);
  const recent = useRef<string[]>([]);
  const owner = useRef("");
  const rememberUse = useCallback((id: string, account: string) => {
    if (!account || account !== owner.current) return;
    recent.current = [id, ...recent.current.filter(key => key !== id)].slice(0, 8);
  }, []);
  const contextRequest = useRef(0);
  const opening = useRef(false);
  const [editingCipher, setEditingCipher] = useState<VaultCipher | null>(null);
  // 常驻事件回调需要看到最新的编辑状态，避免唤醒时卸载未保存的表单。
  const editorRef = useRef<{ email: QuickAccessContextDto["email"]; serverUrl: QuickAccessContextDto["serverUrl"]; id?: string } | null>(null);
  useLayoutEffect(() => {
    editorRef.current = ctx?.status === "unlocked" && (draft || editingCipher)
      ? { email: ctx.email, serverUrl: ctx.serverUrl, id: editingCipher?.id }
      : null;
  }, [ctx, draft, editingCipher]);

  // 响应式宽度、极小窗钻取、填充模式菜单与偏好气泡
  const [winWidth, setWinWidth] = useState<number>(() =>
    typeof window !== "undefined" ? window.innerWidth : 780,
  );
  const [narrowDetailOpen, setNarrowDetailOpen] = useState(false);
  const [qaListWidth, setQaListWidth] = useState<number>(() => {
    try {
      const saved = Number(window.localStorage.getItem("lw_qa_list_pane_width"));
      if (Number.isFinite(saved) && saved >= 190 && saved <= 380) return saved;
    } catch {
      // 忽略异常
    }
    return 250;
  });
  const qaListWidthRef = useRef(qaListWidth);
  qaListWidthRef.current = qaListWidth;

  const startResizeQaList = (e: React.MouseEvent) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = qaListWidthRef.current;
    document.body.style.cursor = "col-resize";
    const onMove = (mv: MouseEvent) => {
      const maxW = Math.max(220, Math.min(380, window.innerWidth - 260));
      const next = Math.max(190, Math.min(maxW, Math.round(startW + (mv.clientX - startX))));
      setQaListWidth(next);
    };
    const onUp = () => {
      document.body.style.cursor = "";
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
      try {
        window.localStorage.setItem("lw_qa_list_pane_width", String(qaListWidthRef.current));
      } catch {
        // 忽略异常
      }
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  useEffect(() => {
    const onResize = () => setWinWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const searchRef = useRef<HTMLInputElement>(null);
  const unlockRef = useRef<HTMLInputElement>(null);
  const itemRefs = useRef<Array<HTMLDivElement | null>>([]);

  useEffect(() => {
    setDraftsOpen(false);
  }, [ctx?.status, ctx?.email, ctx?.serverUrl, draft, editingCipher, idle]);

  useEffect(() => {
    if (!ctx?.registrations?.length) setDraftsOpen(false);
  }, [ctx?.registrations?.length]);

  useEffect(() => {
    if (!draftsOpen) return;
    draftsRef.current?.querySelector<HTMLButtonElement>("[aria-label='关闭草稿列表']")?.focus();
    const onPointerDown = (event: PointerEvent) => {
      if (event.target instanceof Node && !draftsRef.current?.contains(event.target)) {
        setDraftsOpen(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [draftsOpen]);

  const loadContext = useCallback(async (reason: "open" | "target" | "saved" = "open", savedId?: string) => {
    const request = ++contextRequest.current;
    if (reason !== "target") setError(null);
    try {
      const next = await api.getQuickAccessContext();
      if (request !== contextRequest.current) return;
      const account = next.status === "unlocked" ? JSON.stringify([next.serverUrl, next.email]) : "";
      if (owner.current !== account) recent.current = [];
      owner.current = account;
      next.ranked = rankRecent(next.ranked, recent.current);
      setCtx(next);
      setDraft((prev) =>
        next.status === "unlocked" && prev?.email === next.email && prev?.serverUrl === next.serverUrl
          ? prev : null,
      );
      const editor = editorRef.current;
      if (editor && reason !== "saved" && next.status === "unlocked" &&
          editor.email === next.email && editor.serverUrl === next.serverUrl &&
          (!editor.id || next.ciphers.some(c => c.id === editor.id && !c.deleted))) {
        opening.current = false;
        return;
      }
      setEditingCipher(null);
      setSelectedIndex(savedId ? Math.max(0, next.ranked.findIndex((r) => r.cipherId === savedId)) : 0);
      if (!opening.current && reason === "target" && next.status === "unlocked") return;
      const wasOpening = opening.current;
      opening.current = false;
      setUnlockMethod(next.pinEnabled ? "pin" : "master");
      setUnlockSecret("");
      if (!wasOpening) setQuery("");
      setNarrowDetailOpen(false);
      window.setTimeout(() => {
        if (next.status === "unlocked") {
          searchRef.current?.focus();
        } else if (next.status === "locked") {
          unlockRef.current?.focus();
        }
      }, 20);
    } catch (err) {
      if (request === contextRequest.current && reason !== "target") setError(String(err));
    }
  }, []);

  useEffect(() => {
    const off = [
      subscribe("quick-access-idle", () => {
        const request = contextRequest.current;
        void getCurrentWebviewWindow().isVisible().then(visible => {
          if (!visible && request === contextRequest.current) setIdle(true);
        });
      }),
      subscribe("quick-access-opened", () => {
        setDraftsOpen(false);
        setIdle(false);
        opening.current = true;
        if (!editorRef.current) {
          setQuery("");
          searchRef.current?.focus();
        }
        setCtx(prev => prev && { ...prev, target: null, targetPending: true });
        void loadContext();
      }),
      subscribe("registration-saved", () => {
        void getCurrentWebviewWindow().isVisible().then(visible => { if (visible) void loadContext("target"); });
      }),
      subscribe<string>("registration-review", ({ payload }) => setReviewId(payload)),
      subscribe("quick-access-target-changed", () => {
        void getCurrentWebviewWindow().isVisible().then(visible => { if (visible) void loadContext("target"); });
      }),
      subscribe("vault-locked", () => {
        recent.current = [];
        owner.current = "";
        ++contextRequest.current;
        opening.current = false;
        setReviewId(null);
        setDraft(null);
        setEditingCipher(null);
        setCtx(null);
        setUnlockSecret("");
        setQuery("");
        setNotice(null);
        setError(null);
      }),
      subscribe<AutoTypeSettingsDto>("autotype-settings-changed", ({ payload }) => {
        setCtx((prev) =>
          prev ? { ...prev, hideOnBlur: payload.hideOnBlur } : prev,
        );
      }),
    ];
    void getCurrentWebviewWindow().isVisible().then(visible => { if (visible) void loadContext(); });
    return () => {
      ++contextRequest.current;
      off.forEach((unsubscribe) => unsubscribe());
    };
  }, [loadContext]);

  useEffect(() => {
    if (!reviewId || ctx?.status !== "unlocked" || !ctx.registrations?.some(([id]) => id === reviewId)) return;
    if (draft?.registrationId === reviewId) {
      setDraftPaused(false);
      setReviewId(null);
      return;
    }
    if (draft || editingCipher) {
      setError("已有编辑内容，请先处理。注册草稿已保留在快捷浮窗。");
      setReviewId(null);
      return;
    }
    let cancelled = false;
    void api.registrationDraft(reviewId).then((review) => {
      if (cancelled) return;
      if (review && review.email === ctx.email && review.serverUrl === ctx.serverUrl) {
        setDraft({ ...review, registrationId: reviewId });
        setError(null);
      }
      setReviewId(null);
    }).catch((error) => {
      if (!cancelled) { setError(String(error)); setReviewId(null); }
    });
    return () => { cancelled = true; };
  }, [ctx, reviewId, draft, editingCipher]);

  const finishDraft = async (savedId?: string) => {
    if (draft?.registrationId) {
      try {
        await api.registrationDraft(draft.registrationId, true);
      } catch (error) {
        setError(String(error));
        return;
      }
    }
    setDraft(null);
    if (savedId || draft?.registrationId) void loadContext("saved", savedId);
    else window.setTimeout(() => searchRef.current?.focus(), 20);
  };

  const showTempNotice = useCallback((msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((prev) => (prev === msg ? null : prev));
    }, 2000);
  }, []);

  const pronounce = usePronunciation(query);
  const siteOnly = Boolean(ctx?.target?.isBrowser && ctx.target.browserUrl && !query.trim()
    && (typeFilter === "all" || typeFilter === "password"));
  const orderedItems = useMemo(() => {
    if (!ctx || ctx.status !== "unlocked") return [];
    const cipherMap = new Map<string, VaultCipher>();
    for (const c of ctx.ciphers) {
      if (matchesQuickFilter(c, typeFilter)) cipherMap.set(c.id, c);
    }

    const rankScoreById = new Map<string, { reason: MatchReason | null; score: number }>();
    for (const r of ctx.ranked) {
      rankScoreById.set(r.cipherId, { reason: r.reason ?? null, score: r.score });
    }

    const q = query.trim().toLowerCase();
    const list: Array<{
      cipher: VaultCipher;
      reason: MatchReason | null;
      score: number;
      primaryHost: string | null;
      searchScore: number;
    }> = [];

    if (!q) {
      const seen = new Set<string>();
      for (const r of ctx.ranked) {
        if (siteOnly && r.reason !== "domainMatch") continue;
        const cipher = cipherMap.get(r.cipherId);
        if (!cipher) continue;
        seen.add(cipher.id);
        list.push({
          cipher,
          reason: r.reason ?? null,
          score: r.score,
          primaryHost: extractPrimaryHost(cipher.uris),
          searchScore: 0,
        });
      }
      if (siteOnly) return list;
      // 当前窗口匹配优先，其他条目按本次解锁期间的使用顺序和收藏排序。
      const recency = new Map(recent.current.map((id, index) => [id, index]));
      const extraCiphers = Array.from(cipherMap.values())
        .filter((c) => !seen.has(c.id))
        .sort(
          (a, b) =>
            (recency.get(a.id) ?? 8) - (recency.get(b.id) ?? 8) ||
            Number(b.favorite) - Number(a.favorite) ||
            a.cipherType - b.cipherType ||
            a.name.localeCompare(b.name),
        );
      for (const cipher of extraCiphers) {
        list.push({
          cipher,
          reason: null,
          score: 0,
          primaryHost: extractPrimaryHost(cipher.uris),
          searchScore: 0,
        });
      }
      return list;
    }

    const qCompact = q.replace(/[\s-]+/g, "");

    for (const cipher of cipherMap.values()) {
      const rankedMeta = rankScoreById.get(cipher.id);
      const primaryHost = extractPrimaryHost(cipher.uris);
      const nameScore = titleScore(q, cipher, pronounce) * 1.3;
      const userScore = fuzzyMatchScore(q, cipher.username ?? "") * 1.05;
      const hostScore = fuzzyMatchScore(q, primaryHost ?? "") * 1.15;
      const uriScore = cipher.uris.reduce(
        (best, u) => Math.max(best, fuzzyMatchScore(q, u)),
        0,
      );
      const cardDigits = cipher.card?.number?.replace(/[\s-]+/g, "") ?? "";
      const cardExpShort =
        cipher.card?.expMonth && cipher.card?.expYear
          ? `${cipher.card.expMonth.trim().padStart(2, "0")}/${cipher.card.expYear.trim().slice(-2)}`
          : "";
      const cardText = [
        cipher.card?.cardholderName,
        cipher.card?.brand,
        cipher.card?.number,
        cardDigits,
        cardDigits.slice(-4),
        cardExpShort,
      ]
        .filter(Boolean)
        .join(" ");
      const idName = formatIdentityDisplayName(cipher.identity);
      const idText = [
        idName,
        cipher.identity?.email,
        cipher.identity?.phone,
        cipher.identity?.company,
        cipher.identity?.username,
      ]
        .filter(Boolean)
        .join(" ");
      const extraText =
        cipher.cipherType === 3
          ? cardText
          : cipher.cipherType === 4
            ? idText
            : cipher.cipherType === 2
              ? databaseSearch(cipher) + " " + (cipher.notes ?? "")
              : "";
      const extraScore = extraText ? fuzzyMatchScore(q, extraText) * 1.1 : 0;
      const compactCardScore =
        qCompact && cardDigits
          ? cardDigits.includes(qCompact)
            ? 260
            : fuzzyMatchScore(qCompact, cardDigits) * 1.15
          : 0;
      const comboScore = fuzzyMatchScore(
        q,
        `${cipher.name} ${cipher.username ?? ""} ${primaryHost ?? ""} ${extraText}`,
      );
      const bestSearch = Math.max(
        nameScore,
        userScore,
        hostScore,
        uriScore,
        extraScore,
        compactCardScore,
        comboScore,
      );
      if (bestSearch <= 0) continue;
      const rScore = rankedMeta?.score ?? 0;
      list.push({
        cipher,
        reason: rankedMeta?.reason ?? null,
        score: rScore,
        primaryHost,
        searchScore: bestSearch + (rScore > 0 ? 120 : 0) + (cipher.favorite ? 25 : 0),
      });
    }

    if (q) {
      list.sort(
        (a, b) =>
          b.searchScore - a.searchScore ||
          b.score - a.score ||
          a.cipher.name.localeCompare(b.cipher.name),
      );
    }

    if (list.some(item => item.cipher.cipherType !== 1)) return list;
    return preferLiteral(list, q, ({ cipher }) => [
      cipher.name, cipher.username ?? "", ...cipher.uris,
    ]);
  }, [ctx, query, typeFilter, pronounce, siteOnly]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  useEffect(() => {
    itemRefs.current[selectedIndex]?.scrollIntoView({ block: "nearest" });
  }, [selectedIndex]);

  // 释放隐藏快捷窗的列表和密码库副本，保留正在编辑的表单。
  useEffect(() => {
    if (!idle || draft || editingCipher || busy || reviewId || !ctx) return;
    ++contextRequest.current;
    setCtx(null);
    setUnlockSecret("");
    setQuery("");
    setError(null);
    itemRefs.current = [];
  }, [idle, draft, editingCipher, busy, reviewId, ctx]);

  const activeItem = orderedItems[selectedIndex] ?? null;
  const activeCipher = activeItem?.cipher ?? null;

  const copyField = useCallback(
    async (_key: string, value: string, sensitive: boolean, label: string, hideAfter = false) => {
      if (!value) {
        showTempNotice(`该条目没有可复制的${label}`);
        return false;
      }
      try {
        const account = owner.current;
        await api.copySecret(value, sensitive);
        if (activeCipher) rememberUse(activeCipher.id, account);
        if (hideAfter) {
          await api.hideQuickAccess(true);
        } else {
          showTempNotice(`已复制${label}`);
        }
        return true;
      } catch (err) {
        setError(typeof err === "string" ? err : String(err));
        return false;
      }
    },
    [showTempNotice, activeCipher, rememberUse],
  );

  const runFill = useCallback(
    async (mode: FillMode) => {
      if (!activeItem || busy || ctx?.targetPending) return;
      if (activeItem.cipher.cipherType !== 1) {
        showTempNotice("卡片、身份、数据库与笔记仅支持右侧复制，不支持自动键入");
        return;
      }
      if (!ctx?.target) {
        setError(
          `当前没有捕获到外部窗口，请先切换到目标窗口，再按 ${ctx?.hotkeyLabel || "Ctrl + Alt + Space"} 呼出`,
        );
        return;
      }
      setBusy(true);
      setError(null);
      try {
        const account = owner.current;
        const result = await api.executeQuickFill(
          ctx.targetGeneration,
          activeItem.cipher.id,
          mode,
          mode === "totp" ? undefined : ctx.codeSites?.[activeItem.cipher.id],
        );
        if (result.completed) rememberUse(activeItem.cipher.id, account);
      } catch (err) {
        setError(typeof err === "string" ? err : String(err));
      } finally {
        setBusy(false);
      }
    },
    [
      activeItem,
      rememberUse,
      busy,
      ctx?.codeSites,
      ctx?.hotkeyLabel,
      ctx?.targetGeneration,
      ctx?.targetPending,
      ctx?.target,
      showTempNotice,
    ],
  );

  const boundSelection = useRef<string | null>(null);
  useLayoutEffect(() => {
    if (!boundSelection.current) return;
    const index = orderedItems.findIndex(item => item.cipher.id === boundSelection.current);
    boundSelection.current = null;
    if (index >= 0) setSelectedIndex(index);
  }, [orderedItems]);

  const runBindTarget = useCallback(async () => {
    if (!ctx?.target || ctx.target.isBrowser || ctx.targetPending || busy ||
        activeItem?.cipher.cipherType !== 1 || activeItem.reason === "remembered") return;
    setBusy(true);
    try {
      const msg = await api.bindTargetToCipher(activeItem.cipher.id);
      showTempNotice(msg);
      const next = await api.getQuickAccessContext();
      // 记住后推荐顺序会变化，继续选中刚才的账号。
      boundSelection.current = activeItem.cipher.id;
      setCtx(next);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setBusy(false);
    }
  }, [activeItem, busy, ctx?.target, ctx?.targetPending, showTempNotice]);

  const runForgetRecommendation = useCallback(
    async (cipherId: string) => {
      try {
        const msg = await api.forgetWindowRecommendation(cipherId);
        showTempNotice(msg);
        const next = await api.getQuickAccessContext();
        setCtx(next);
      } catch (err) {
        setError(typeof err === "string" ? err : String(err));
      }
    },
    [showTempNotice],
  );

  const handleQuickWinHelloUnlock = async () => {
    setUnlocking(true);
    setError(null);
    try {
      await api.unlockVaultWithWinHello();
      setUnlockSecret("");
      await loadContext();
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setUnlocking(false);
    }
  };

  const handleQuickUnlock = async (e: FormEvent) => {
    e.preventDefault();
    if (!unlockSecret) return;
    setUnlocking(true);
    setError(null);
    try {
      if (unlockMethod === "pin" && ctx?.pinEnabled) {
        await api.unlockVaultWithPin(unlockSecret);
      } else {
        await api.unlockVault(unlockSecret);
      }
      setUnlockSecret("");
      await loadContext();
    } catch (err) {
      const msg = typeof err === "string" ? err : String(err);
      setError(msg);
      if (unlockMethod === "pin") {
        setUnlockSecret("");
        if (
          msg.includes("已自动销毁") ||
          msg.includes("已自动清除") ||
          msg.includes("未启用快速 PIN")
        ) {
          setCtx((prev) =>
            prev ? { ...prev, pinEnabled: false, pinRemainingAttempts: 0 } : prev,
          );
          setUnlockMethod("master");
        }
      }
    } finally {
      setUnlocking(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (draftActive) return; // 新增时由编辑器处理 Esc，其他按键交给表单。
      if (draftsOpen) {
        if (e.key === "Escape") {
          e.preventDefault();
          setDraftsOpen(false);
          draftsTriggerRef.current?.focus();
        } else if (e.ctrlKey && e.key.toLowerCase() === "k") {
          e.preventDefault();
          setDraftsOpen(false);
          searchRef.current?.focus();
          searchRef.current?.select();
        }
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        if (editingCipher) {
          setEditingCipher(null);
          return;
        }
        void api.hideQuickAccess(true);
        return;
      }

      if (ctx?.status !== "unlocked" || editingCipher || idle) return;
      if (e.repeat && e.ctrlKey && ["p", "t", "u", "b", "c"].includes(e.key.toLowerCase())) return;

      if (
        e.key === "Enter" &&
        !e.ctrlKey &&
        e.target instanceof Element &&
        e.target.closest("[data-fill-actions] button, [data-fill-actions] input, [data-draft-access]")
      ) return;

      const keyLower = e.key.toLowerCase();

      if (e.ctrlKey && keyLower === "k") {
        e.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
      } else if (e.key === "PageDown" || e.key === "PageUp") {
        e.preventDefault();
        setSelectedIndex(i => Math.max(0, Math.min(orderedItems.length - 1, i + (e.key === "PageDown" ? 6 : -6))));
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          orderedItems.length === 0 ? 0 : (prev + 1) % orderedItems.length,
        );
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((prev) =>
          orderedItems.length === 0
            ? 0
            : (prev - 1 + orderedItems.length) % orderedItems.length,
        );
      } else if (e.key === "Enter" && e.ctrlKey) {
        e.preventDefault();
        if (!e.repeat) void runFill("submit");
      } else if (e.key === "Enter") {
        e.preventDefault();
        if (!e.repeat) void runFill("smart");
      } else if (e.ctrlKey && e.altKey && keyLower === "c") {
        e.preventDefault();
        if (idle || e.repeat) return;
        if (activeCipher?.totpSecret) {
          void api.getTotp(activeCipher.totpSecret).then(({ code }) => {
            if (!cancelled) void copyField("totp", code, true, "动态验证码", true);
          }).catch(() => {
            if (!cancelled) showTempNotice("无法生成动态码，请检查条目设置");
          });
        } else {
          showTempNotice("该条目未配置 2FA 动态验证码");
        }
      } else if (e.ctrlKey && e.shiftKey && keyLower === "c") {
        e.preventDefault();
        void copyField("password", activeCipher?.password ?? "", true, "密码", true);
      } else if (e.ctrlKey && !e.shiftKey && !e.altKey && keyLower === "c") {
        // 仅当输入框和页面未选中文本时，Ctrl+C 快捷复制当前条目用户名
        const inputEl = searchRef.current;
        const hasInputSelection =
          document.activeElement === inputEl &&
          inputEl !== null &&
          inputEl.selectionStart !== inputEl.selectionEnd;
        const hasPageSelection = (window.getSelection()?.toString().length ?? 0) > 0;
        if (!hasInputSelection && !hasPageSelection && activeCipher?.username) {
          e.preventDefault();
          void copyField("username", activeCipher.username, false, "用户名", true);
        }
      } else if (e.ctrlKey && !e.shiftKey && keyLower === "u") {
        e.preventDefault();
        void runFill("username");
      } else if (e.ctrlKey && !e.shiftKey && keyLower === "p") {
        e.preventDefault();
        void runFill("password");
      } else if (e.ctrlKey && !e.shiftKey && keyLower === "t") {
        e.preventDefault();
        void runFill("totp");
      } else if (e.ctrlKey && !e.shiftKey && keyLower === "b") {
        e.preventDefault();
        void runBindTarget();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => {
      cancelled = true;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [
    activeCipher?.password,
    activeCipher?.username,
    copyField,
    ctx?.status,
    draftActive,
    draftsOpen,
    editingCipher,
    activeCipher?.id,
    activeCipher?.totpSecret,
    idle,
    orderedItems.length,
    runBindTarget,
    runFill,
    showTempNotice,
  ]);

  const toggleHideOnBlur = async () => {
    if (!ctx) return;
    const nextVal = !ctx.hideOnBlur;
    try {
      const updated = await api.setAutoTypeSettings({ hideOnBlur: nextVal });
      setCtx((prev) =>
        prev
          ? { ...prev, hideOnBlur: updated.hideOnBlur }
          : prev,
      );
      showTempNotice(nextVal ? "已开启：失焦后自动隐藏浮窗" : "已钉住：失焦后保持浮窗不关闭");
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  };

  const target = ctx?.target;
  const targetHost = useMemo(() => {
    if (!target?.browserUrl) return null;
    return extractPrimaryHost([target.browserUrl]);
  }, [target?.browserUrl]);

  const isSmall = winWidth < 560;
  const clampedQaWidth = Math.max(190, Math.min(qaListWidth, Math.max(220, winWidth - 260)));

  const renderTargetPill = (compact: boolean) => {
    if (!target) {
      return (
        <span className="truncate text-[11px] text-fg-subtle">
          {ctx?.targetPending ? "正在识别目标窗口…" : `按 ${ctx?.hotkeyLabel || "Ctrl + Alt + Space"} 捕获窗口`}
        </span>
      );
    }
    return (
      <div
        className="inline-flex h-6 shrink-0 items-center gap-1.5 rounded-full border border-border/80 bg-surface/85 px-2.5 text-xs shadow-2xs"
        title={`${target.exeName || "未知应用"}${targetHost ? ` · ${targetHost}` : target.title ? ` · ${target.title}` : ""}`}
      >
        {target.appIconDataUrl ? (
          <img
            src={target.appIconDataUrl}
            alt=""
            className="h-3.5 w-3.5 shrink-0 rounded-sm object-contain"
          />
        ) : (
          <Monitor className="h-3.5 w-3.5 shrink-0 text-primary" />
        )}
        {(!compact || !targetHost) && (
          <span className="max-w-[140px] truncate font-mono text-[11px] font-medium text-fg/90">
            {target.exeName || "应用"}
          </span>
        )}
        {targetHost ? (
          <>
            {!compact && <span className="text-[10px] text-fg-subtle/60">·</span>}
            <span className="max-w-[160px] truncate text-[11px] font-medium text-success">
              {targetHost}
            </span>
          </>
        ) : target.isBrowser ? (
          <>
            <span className="text-[10px] text-fg-subtle/60">·</span>
            <span className="text-[11px] text-fg-subtle">浏览器</span>
          </>
        ) : null}
      </div>
    );
  };

  const renderWindowControls = () => (
    <div className="flex shrink-0 items-center gap-1">
      <button
        type="button"
        title={
          ctx?.hideOnBlur
            ? "当前：失焦自动关闭（点击切换为钉住不关闭）"
            : "当前：已钉住，失焦不关闭（点击恢复失焦自动关闭）"
        }
        onClick={() => void toggleHideOnBlur()}
        className={`flex h-6 w-6 items-center justify-center rounded-md transition-colors cursor-pointer ${
          ctx && !ctx.hideOnBlur
            ? "bg-primary-soft text-primary ring-1 ring-inset ring-primary/30"
            : "text-fg-subtle hover:bg-surface-hover hover:text-fg"
        }`}
      >
        {ctx && !ctx.hideOnBlur ? (
          <Pin className="h-3.5 w-3.5" />
        ) : (
          <PinOff className="h-3.5 w-3.5" />
        )}
      </button>
      <button
        type="button"
        aria-label="关闭快捷浮窗"
        onClick={() => void api.hideQuickAccess(true)}
        className="flex h-6 w-6 items-center justify-center rounded-md text-fg-subtle transition-colors hover:bg-danger/15 hover:text-danger cursor-pointer"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );

  const handleWindowDragMouseDown = useCallback((e: ReactMouseEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    const targetEl = e.target as HTMLElement | null;
    if (
      targetEl?.closest(
        "button, input, textarea, select, a, label, [role='button'], [data-no-drag='true']",
      )
    ) {
      return;
    }
    e.preventDefault();
    void getCurrentWebviewWindow().startDragging();
  }, []);

  return (
    <div className="flex h-full flex-col overflow-hidden rounded-2xl border border-border-strong bg-surface/95 text-fg shadow-2xl backdrop-blur-xl">
      {/* 全状态统一的顶部拖动标题条：抓手 + 目标窗口胶囊 + 钉住/关闭 */}
      <div
        onMouseDown={handleWindowDragMouseDown}
        className={`flex shrink-0 cursor-grab active:cursor-grabbing select-none items-center justify-between gap-2 bg-surface-muted/30 px-3.5 text-xs ${
          ctx?.status === "locked" || ctx?.status === "logged_out"
            ? "h-9 border-b border-border/70"
            : "pt-2.5 pb-1.5"
        }`}
      >
        <div className="pointer-events-none flex min-w-0 items-center gap-2">
          <GripHorizontal className="h-3.5 w-3.5 shrink-0 text-fg-subtle/75" />
          {draftActive ? (
            <span className="truncate text-fg-muted">{draft.registrationId ? "待保存草稿 · 确认后写入密码库" : "临时编辑 · 锁库后清除"}</span>
          ) : renderTargetPill(winWidth < 700)}
        </div>
        {renderWindowControls()}
      </div>

      {/* UIPI 管理员提权窗口提醒 */}
      {!draftActive && target?.isElevated && (
        <div className="flex items-center justify-between gap-2 border-b border-amber/30 bg-amber-soft px-3.5 py-1.5 text-xs text-amber">
          <div className="flex min-w-0 items-center gap-1.5">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              目标软件为管理员权限（UIPI 拦截键入），可直接复制或提权重启
            </span>
          </div>
          <Button
            size="sm"
            variant="outline"
            className="h-6 shrink-0 border-amber/40 px-2 text-[11px] text-amber"
            onClick={async () => {
              try {
                const st = await api.getAdminPrivilegeStatus();
                if (!st.taskAuthorized) {
                  await api.setAdminPrivilegeMode(true, true);
                } else {
                  await api.relaunchAsAdmin();
                }
              } catch (err) {
                setError(typeof err === "string" ? err : String(err));
              }
            }}
          >
            管理员重启
          </Button>
        </div>
      )}

      {/* 主体：锁定态 / 未登录态 / 已解锁 */}
      {!ctx ? (
        <div className="m-auto text-xs text-fg-muted">{error || "正在读取密码库…"}</div>
      ) : ctx.status === "locked" ? (
        <div className="flex flex-1 flex-col items-center justify-center p-6">
          <form onSubmit={handleQuickUnlock} className="w-full max-w-sm space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-medium text-fg">
                <Lock className="h-4 w-4 text-primary" />
                密码库已锁定
              </div>
              {ctx.pinEnabled && (
                <div className="flex rounded-md bg-surface-muted p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => {
                      setUnlockMethod("pin");
                      setUnlockSecret("");
                      setError(null);
                      unlockRef.current?.focus();
                    }}
                    className={`rounded px-2 py-0.5 font-medium cursor-pointer ${
                      unlockMethod === "pin" ? "bg-surface text-primary shadow-xs" : "text-fg-muted"
                    }`}
                  >
                    PIN
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setUnlockMethod("master");
                      setUnlockSecret("");
                      setError(null);
                      unlockRef.current?.focus();
                    }}
                    className={`rounded px-2 py-0.5 font-medium cursor-pointer ${
                      unlockMethod === "master"
                        ? "bg-surface text-primary shadow-xs"
                        : "text-fg-muted"
                    }`}
                  >
                    主密码
                  </button>
                </div>
              )}
            </div>
            <div className="text-xs text-fg-muted">{ctx.email}</div>
            {ctx.winhelloEnabled && (
              <Button
                type="button"
                variant="outline"
                disabled={unlocking}
                onClick={() => void handleQuickWinHelloUnlock()}
                className="w-full border-primary/40 bg-primary-soft/60 text-primary hover:bg-primary-soft"
              >
                {unlocking ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Fingerprint className="h-3.5 w-3.5" />
                )}
                使用 Windows Hello 解锁
              </Button>
            )}
            <div className="relative">
              <Input
                ref={unlockRef}
                type={showUnlockPwd ? "text" : "password"}
                autoComplete={unlockMethod === "pin" ? "off" : "current-password"}
                placeholder={
                  unlockMethod === "pin" && ctx.pinEnabled
                    ? "输入快速 PIN 码并按回车"
                    : "输入主密码并按回车"
                }
                value={unlockSecret}
                onChange={(e) => setUnlockSecret(e.target.value)}
                className="pr-9"
              />
              <button
                type="button"
                onClick={() => setShowUnlockPwd((v) => !v)}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
              >
                {showUnlockPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            {error && <div className="text-xs text-danger">{error}</div>}
            <Button type="submit" className="w-full" disabled={unlocking || !unlockSecret}>
              {unlocking && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              {unlockMethod === "pin" && ctx.pinEnabled
                ? "使用 PIN 解锁并继续"
                : "使用主密码解锁并继续"}
            </Button>
          </form>
        </div>
      ) : ctx?.status === "logged_out" ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center text-xs text-fg-muted">
          <ShieldCheck className="h-8 w-8 opacity-40" />
          <div>尚未登录密码库，请先在 LiteWarden 主窗口完成登录同步。</div>
        </div>
      ) : (
        <>
          {/* 一体化顶部搜索与分类过滤区（空白区支持拖动窗口） */}
          {!draftActive && (
            <div
              onMouseDown={handleWindowDragMouseDown}
              className="shrink-0 border-b border-border/70 bg-surface-muted/30 px-3.5 pb-2.5 pt-0.5 select-none"
            >
              <div className="flex min-w-0 items-center gap-2">
                <div className="flex h-9 min-w-0 flex-1 items-center gap-2 rounded-xl border border-border/80 bg-surface/85 px-3 shadow-2xs transition-all focus-within:border-primary/60 focus-within:bg-surface focus-within:ring-2 focus-within:ring-primary/15">
                  <Search className="h-4 w-4 shrink-0 text-fg-subtle" />
                  <input
                    ref={searchRef}
                    type="text"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder={
                      isSmall ? "搜索条目或缩写..." : "搜索条目、账号、拼音或首字母 (Ctrl+K)"
                    }
                    className="min-w-0 flex-1 bg-transparent text-sm text-fg placeholder:text-fg-subtle/80 focus:outline-none focus-visible:outline-none"
                  />
                  {busy && <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-primary" />}
                  {query && (
                    <button
                      type="button"
                      onClick={() => {
                        setQuery("");
                        searchRef.current?.focus();
                      }}
                      aria-label="清空搜索词"
                      className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-fg-subtle transition-colors hover:bg-surface-hover hover:text-fg cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <Button
                  type="button"
                  data-draft-access
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setEditingCipher(null);
                    setError(null);
                    setNotice(null);
                    if (draft) {
                      setDraftPaused(false);
                      return;
                    }
                    setDraft({ ...buildQuickSavePreset(ctx.target), email: ctx.email, serverUrl: ctx.serverUrl });
                  }}
                  className="h-9 shrink-0 gap-1.5 rounded-xl border border-border/80 bg-surface/85 px-3 text-xs font-medium text-fg shadow-2xs transition-colors hover:border-primary/40 hover:bg-primary-soft/60 hover:text-primary"
                >
                  <Plus className="h-3.5 w-3.5 text-primary" />
                  {draft ? "继续编辑" : "新增"}
                </Button>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-1 pb-0.5">
                {quickFilters.map(([tVal, label]) => {
                  const allCiphers = ctx?.ciphers ?? [];
                  const count = allCiphers.filter((c) => matchesQuickFilter(c, tVal)).length;
                  const active = typeFilter === tVal;
                  if (!active && tVal !== "all" && count === 0) return null;
                  return (
                    <button
                      key={String(tVal)}
                      type="button"
                      onClick={() => {
                        setTypeFilter(tVal);
                        setSelectedIndex(0);
                      }}
                      className={`inline-flex h-6 shrink-0 items-center gap-1 rounded-lg px-1.5 text-[11px] transition-all cursor-pointer ${
                        active
                          ? "bg-primary/15 font-medium text-primary ring-1 ring-inset ring-primary/30"
                          : "text-fg-muted hover:bg-surface/70 hover:text-fg"
                      }`}
                    >
                      <span>{label}</span>
                      <span
                        className={`tabular-nums text-[10px] ${
                          active ? "text-primary/85" : "text-fg-subtle"
                        }`}
                      >
                        {count}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {!draftActive && !editingCipher && !!ctx.registrations?.length && (
            <div
              ref={draftsRef}
              data-draft-access
              onBlur={(event) => {
                if (event.relatedTarget instanceof Node && !event.currentTarget.contains(event.relatedTarget)) {
                  setDraftsOpen(false);
                }
              }}
              className="relative shrink-0 border-b border-border/70 bg-primary-soft/40 text-xs"
            >
              <button
                ref={draftsTriggerRef}
                type="button"
                aria-expanded={draftsOpen}
                aria-controls="quick-access-drafts"
                className="flex w-full items-center justify-between gap-2 px-3.5 py-2 text-fg-muted hover:bg-primary-soft hover:text-fg"
                onClick={() => setDraftsOpen(open => !open)}
              >
                <span className="flex items-center gap-1.5"><FileText className="size-3.5" />待保存草稿 <span className="tabular-nums text-primary">{ctx.registrations.length} 条</span></span>
                <span className="flex items-center gap-1 text-primary">{draftsOpen ? "收起" : "查看"}<ChevronRight className={`size-3.5 transition-transform ${draftsOpen ? "rotate-90" : ""}`} /></span>
              </button>
              {draftsOpen && (
                <section id="quick-access-drafts" aria-label="待保存草稿" className="absolute inset-x-2 top-full z-40 mt-1 overflow-hidden rounded-xl border border-border-strong bg-surface shadow-2xl">
                  <div className="flex items-center justify-between gap-2 border-b px-3 py-2">
                    <span className="text-fg-muted">本机草稿 · {ctx.registrations.length} 条</span>
                    <button type="button" aria-label="关闭草稿列表" className="rounded-md p-1 text-fg-muted hover:bg-surface-hover hover:text-fg" onClick={() => { setDraftsOpen(false); draftsTriggerRef.current?.focus(); }}><X className="size-3.5" /></button>
                  </div>
                  <ul className="lw-scroll max-h-[min(16rem,40dvh)] space-y-1 overflow-y-auto p-2">
                    {ctx.registrations.map(([id, site], index) => (
                      <li key={id} className="flex min-w-0 rounded-lg bg-surface-muted/50">
                        <button type="button" title={site} className="min-w-0 flex-1 truncate rounded-l-lg px-2.5 py-2 text-left hover:bg-surface-hover" onClick={() => { setDraftsOpen(false); draftsTriggerRef.current?.focus(); if (draft?.registrationId === id) { setDraftPaused(false); return; } void invoke("login_save", { request: { id, op: "open" } }).catch(() => setReviewId(id)); }}>{index === 0 ? "最新 · " : ""}{site} · 继续保存</button>
                        <button type="button" aria-label={`查看 ${site} 草稿详情`} className="shrink-0 rounded-r-lg border-l px-2.5 text-primary hover:bg-surface-hover" onClick={() => { setDraftsOpen(false); draftsTriggerRef.current?.focus(); setReviewId(id); }}>详情</button>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
            </div>
          )}
          {draftActive && draft?.registrationId && (
            <div className="shrink-0 border-b bg-primary-soft px-3 py-1.5 text-xs">
              {draft.partial ? "网页未完整填入，请核对两次密码。" : "注册草稿尚未保存。"} 请确认注册成功、账号和网址无误后保存。
            </div>
          )}

          {/* 提示或错误条 */}
          {(error || notice) && (
            <div
              className={`border-b px-3.5 py-1.5 text-xs ${
                error
                  ? "border-danger/30 bg-danger-soft text-danger"
                  : "border-success/30 bg-success-soft text-success"
              }`}
            >
              {error || notice}
            </div>
          )}

          {draft ? (
            <div className={draftPaused ? "hidden" : "min-h-0 flex-1 overflow-hidden bg-surface-muted/15"}>
              <CipherEditor
                mode="create"
                active={draftActive}
                initialName={draft.name}
                initialUsername={draft.username}
                signupAccounts={draft.signupAccounts}
                initialPassword={draft.password}
                initialUris={draft.uri ? [draft.uri] : []}
                quickTargetUri={draft.registrationId ? draft.uri : buildQuickSavePreset(ctx.target).uri}
                folders={draft.folders ?? []}
                onSaved={(savedId, _snap, msg) => {
                  setQuery("");
                  showTempNotice(msg);
                  void finishDraft(savedId);
                }}
                onCancel={() => void finishDraft()}
                onBack={() => {
                  setDraftPaused(true);
                  window.setTimeout(() => searchRef.current?.focus(), 20);
                }}
              />
            </div>
          ) : null}
          {!draftActive && (
          <>
          {/* 主体：极小窗 (<560px) 为纯净列表（点 › 钻入详情）；双栏 (>=560px) 左列表 + 右去框详情 */}
          <div className="flex min-h-0 flex-1">
            {(!isSmall || !narrowDetailOpen) && (
              <div
                style={isSmall ? undefined : { width: `${clampedQaWidth}px` }}
                className={`lw-scroll shrink-0 overflow-y-auto p-2 space-y-1 ${
                  isSmall ? "w-full" : ""
                }`}
              >
                {orderedItems.length === 0 ? (
                  <div className="flex h-full flex-col items-center justify-center text-xs text-fg-subtle">
                    {siteOnly ? "本站暂无匹配账号，输入关键词搜索全部条目" : "没有匹配的条目"}
                  </div>
                ) : (
                  orderedItems.map((entry, idx) => {
                    const selected = idx === selectedIndex;
                    const badge = entry.reason ? REASON_LABELS[entry.reason] : null;
                    const tint = getBadgeTint(entry.primaryHost || entry.cipher.name);
                    return (
                      <div
                        key={entry.cipher.id}
                        ref={(el) => {
                          itemRefs.current[idx] = el;
                        }}
                        role="button"
                        tabIndex={-1}
                        onClick={() => {
                          setEditingCipher(null);
                          setSelectedIndex(idx);
                        }}
                        onDoubleClick={() => {
                          setSelectedIndex(idx);
                          void runFill("smart");
                        }}
                        className={`relative flex w-full items-center justify-between gap-2 rounded-xl px-2.5 py-2 text-left transition-colors cursor-pointer select-none ${
                          selected
                            ? "bg-primary-soft ring-1 ring-primary/30"
                            : "hover:bg-surface-muted/45"
                        }`}
                      >
                        <div className="flex min-w-0 items-center gap-2.5">
                          <div
                            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border text-xs font-bold ${
                              selected ? "bg-primary text-primary-fg border-transparent" : tint
                            }`}
                          >
                            {entry.cipher.cipherType === 3 ? (
                              <CreditCard className="h-3.5 w-3.5" />
                            ) : entry.cipher.cipherType === 4 ? (
                              <User className="h-3.5 w-3.5" />
                            ) : isDatabase(entry.cipher) ? (
                            <Database className="size-4" />
                          ) : entry.cipher.cipherType === 2 ? (
                              <FileText className="h-3.5 w-3.5" />
                            ) : (
                              entry.cipher.name.slice(0, 1).toUpperCase() || "?"
                            )}
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1">
                              <span className="truncate text-[13px] font-medium text-fg">
                                <HighlightText text={entry.cipher.name} query={query} />
                              </span>
                              {entry.cipher.favorite && (
                                <Star className="h-3 w-3 shrink-0 fill-amber text-amber" />
                              )}
                              {badge &&
                                (entry.reason === "recentUsed" || entry.reason === "remembered" ? (
                                  <button
                                    type="button"
                                    title="点击忘掉该条目的当前窗口推荐记录"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void runForgetRecommendation(entry.cipher.id);
                                    }}
                                    className="group inline-flex shrink-0 items-center cursor-pointer"
                                  >
                                    <Badge
                                      variant={badge.variant}
                                      className="gap-0.5 px-1.5 py-0 text-[10px] group-hover:opacity-80"
                                    >
                                      {badge.text}
                                      <X className="h-2.5 w-2.5 opacity-75 group-hover:opacity-100" />
                                    </Badge>
                                  </button>
                                ) : (
                                  <Badge
                                    variant={badge.variant}
                                    className="shrink-0 px-1.5 py-0 text-[10px]"
                                  >
                                    {badge.text}
                                  </Badge>
                                ))}
                            </div>
                            <div className="truncate text-[11px] text-fg-muted">
                              <HighlightText
                                text={getQuickEntrySubtitle(entry.cipher)}
                                query={query}
                              />
                            </div>
                            {target?.isBrowser && entry.primaryHost && entry.primaryHost !== entry.cipher.name && (
                              <bdi className="block truncate text-[11px] text-fg-muted" title={entry.primaryHost}>{entry.primaryHost}</bdi>
                            )}
                            {ctx.codeSites?.[entry.cipher.id] && (
                              <div className="text-[11px] text-primary">续填动态码至 <bdi>*.{ctx.codeSites[entry.cipher.id]}</bdi></div>
                            )}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-1">
                          {entry.cipher.hasTotp && (!selected || target?.isBrowser) && (
                            <span className="rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary">
                              2FA
                            </span>
                          )}
                          {selected && !isSmall && entry.cipher.cipherType === 1 && (
                            <button
                              type="button"
                              disabled={busy || ctx.targetPending || target?.isElevated}
                              onClick={(e) => {
                                e.stopPropagation();
                                void runFill("smart");
                              }}
                              title={FILL_MODE_LABELS.smart}
                              className="flex items-center gap-0.5 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-primary/25 cursor-pointer disabled:opacity-40"
                            >
                              <CornerDownLeft className="h-2.5 w-2.5" />
                              填充
                            </button>
                          )}
                          {isSmall && (
                            <button
                              type="button"
                              aria-label="查看详细信息"
                              onClick={(e) => {
                                e.stopPropagation();
                                setEditingCipher(null);
                                setSelectedIndex(idx);
                                setNarrowDetailOpen(true);
                              }}
                              className="rounded-lg p-1 text-fg-subtle hover:bg-surface-hover hover:text-fg cursor-pointer"
                            >
                              <ChevronRight className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            )}

            {/* 可拖拽列表宽度分割线（与主窗口一致） */}
            {!isSmall && (
              <div
                role="separator"
                aria-orientation="vertical"
                title="左右拖拽调节列表宽度"
                onMouseDown={startResizeQaList}
                className="flex w-1.5 shrink-0 cursor-col-resize items-center justify-center border-r border-border/70 bg-transparent hover:bg-primary/25 transition-colors"
              >
                <div className="h-8 w-0.5 rounded-full bg-border" />
              </div>
            )}

            {/* 右侧实时详情 / 极小窗钻入详情 */}
            {(!isSmall || narrowDetailOpen) && (
              <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
                {isSmall && narrowDetailOpen && (
                  <div className="flex shrink-0 items-center justify-between border-b border-border/70 px-3.5 py-2 text-xs">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingCipher(null);
                        setNarrowDetailOpen(false);
                      }}
                      className="inline-flex items-center gap-1 text-primary hover:underline cursor-pointer"
                    >
                      <ArrowLeft className="h-3.5 w-3.5" />
                      返回列表
                    </button>
                    <span className="text-fg-subtle">条目详情</span>
                  </div>
                )}
                <div className="min-h-0 flex-1 overflow-hidden">
                  {editingCipher ? (
                    <CipherEditor
                      key={editingCipher.id}
                      mode="edit"
                      initialCipher={editingCipher}
                      folders={[]}
                      onSaved={async (savedId, _snap, msg) => {
                        setEditingCipher(null);
                        try {
                          const refreshed = await api.getQuickAccessContext();
                          setCtx(refreshed);
                          const nextIdx = refreshed.ranked.findIndex((r) => r.cipherId === savedId);
                          if (nextIdx >= 0) setSelectedIndex(nextIdx);
                          showTempNotice(msg);
                        } catch (err) {
                          setError(typeof err === "string" ? err : String(err));
                        }
                      }}
                      onCancel={() => setEditingCipher(null)}
                    />
                  ) : activeCipher ? (
                    <CipherDetail
                      key={activeCipher.id}
                      compactQuick
                      cipher={activeCipher}
                      accountEmail={ctx?.email}
                      serverUrl={ctx?.serverUrl}
                      onCopy={(text, label, isSecret) =>
                        copyField(`detail-${label}`, text, isSecret, label)
                      }
                      onEdit={(cipher) => setEditingCipher(cipher)}
                      onToggleFavorite={async (cipher) => {
                        try {
                          await api.toggleCipherFavorite(cipher.id, !cipher.favorite);
                          const refreshed = await api.getQuickAccessContext();
                          setCtx(refreshed);
                          showTempNotice(!cipher.favorite ? "已设为收藏" : "已取消收藏");
                        } catch (err) {
                          setError(typeof err === "string" ? err : String(err));
                        }
                      }}
                      onQuickUpdateUris={async (cipher, nextUris, successMsg, nextUriEntries) => {
                        try {
                          await api.updateCipher(cipher.id, {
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
                          const refreshed = await api.getQuickAccessContext();
                          setCtx(refreshed);
                          showTempNotice(successMsg);
                        } catch (err) {
                          setError(typeof err === "string" ? err : String(err));
                        }
                      }}
                      onSoftDelete={async (cipher) => {
                        try {
                          await api.softDeleteCipher(cipher.id);
                          const refreshed = await api.getQuickAccessContext();
                          setCtx(refreshed);
                          setSelectedIndex(0);
                          setNarrowDetailOpen(false);
                          showTempNotice("已移入回收站");
                        } catch (err) {
                          setError(typeof err === "string" ? err : String(err));
                        }
                      }}
                    />
                  ) : (
                    <div className="flex h-full flex-col items-center justify-center gap-1.5 text-xs text-fg-subtle">
                      <ShieldCheck className="h-6 w-6 opacity-35" />
                      <span>选择左侧条目以实时预览</span>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          <div
            data-fill-actions
            onMouseDown={handleWindowDragMouseDown}
            className="flex shrink-0 cursor-grab select-none flex-wrap items-center gap-2 border-t border-border/70 bg-surface px-3 py-2 active:cursor-grabbing"
          >
            <div role="group" aria-label="快捷填充操作" className="flex flex-wrap items-center gap-1">
              {FILL_ACTIONS.map(({ mode, icon: Icon, shortcut, hint }) => {
                if (mode === "totp" && !activeCipher?.hasTotp) return null;
                return (
                  <Button
                    key={mode}
                    size="sm"
                    variant={mode === "smart" ? "default" : "ghost"}
                    disabled={busy || ctx.targetPending || target?.isElevated || activeCipher?.cipherType !== 1}
                    title={`${hint}（${shortcut}）`}
                    onClick={() => void runFill(mode)}
                    className="gap-1.5 rounded-lg"
                  >
                    <Icon className="h-3.5 w-3.5" />
                    {FILL_MODE_LABELS[mode]}
                  </Button>
                );
              })}
            </div>
            {target && !target.isBrowser && activeCipher?.cipherType === 1 && (
              activeItem?.reason === "remembered" ? (
                <span className="ml-auto flex h-8 items-center gap-1.5 px-2.5 text-xs text-fg-muted"
                  title="已为当前软件优先推荐此账号，可在列表中取消">
                  <Pin className="h-3.5 w-3.5 fill-current" />
                  已记住
                </span>
              ) : (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy || ctx.targetPending}
                  title="下次在当前软件中优先推荐此账号（Ctrl+B）"
                  onClick={() => void runBindTarget()}
                  className="ml-auto gap-1.5 rounded-lg"
                >
                  <Pin className="h-3.5 w-3.5" />
                  记住此账号
                </Button>
              )
            )}
          </div>
          </>
          )}
        </>
      )}
    </div>
  );
}
