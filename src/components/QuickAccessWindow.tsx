import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import {
  AlertTriangle,
  ArrowLeft,
  Clock,
  CornerDownLeft,
  CreditCard,
  Eye,
  EyeOff,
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
  Save,
  Search,
  ShieldCheck,
  Star,
  User,
  Wand2,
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
  type TotpCode,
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
      const host = u.hostname ? u.hostname.replace(/^www\./, "") : rawUrl;
      return { name: host, uri: u.toString() };
    } catch {
      return { name: rawUrl, uri: rawUrl };
    }
  }
  const exe = target.exeName?.trim() || "";
  const title = target.title?.trim() || "";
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
  if (cipher.cipherType === 2) return "安全笔记";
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

/** 轻量模糊子序列打分：支持连续命中、词首加权与缩写子序列（如 gh -> GitHub，qqm -> qq邮箱 · mail.qq.com） */
function fuzzyMatchScore(query: string, target: string): number {
  if (!query || !target) return 0;
  const q = query.toLowerCase();
  const t = target.toLowerCase();
  const directIdx = t.indexOf(q);
  if (directIdx === 0) return 1000;
  if (directIdx > 0) return 800 - Math.min(directIdx * 4, 200);

  let qi = 0;
  let score = 0;
  let consecutive = 0;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      consecutive += 1;
      const boundary = ti === 0 || /[\s._\-/@:]/.test(t[ti - 1]);
      score += 18 + consecutive * 6 + (boundary ? 20 : 0);
      qi += 1;
    } else {
      consecutive = 0;
    }
  }
  return qi === q.length ? score : 0;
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

type FillMode = "smart" | "submit" | "username" | "password" | "totp";

export function QuickAccessWindow() {
  const [ctx, setCtx] = useState<QuickAccessContextDto | null>(null);
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [copyTotpAfter, setCopyTotpAfter] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // 右侧预览状态
  const [liveTotp, setLiveTotp] = useState<TotpCode | null>(null);

  // 锁定态快速解锁（支持 PIN / 主密码切换）
  const [unlockMethod, setUnlockMethod] = useState<"pin" | "master">("master");
  const [unlockSecret, setUnlockSecret] = useState("");
  const [showUnlockPwd, setShowUnlockPwd] = useState(false);
  const [unlocking, setUnlocking] = useState(false);

  // 快速保存模式（零扩展保存网页 / 桌面应用账号密码）
  const [quickSaveOpen, setQuickSaveOpen] = useState(false);
  const [editingCipher, setEditingCipher] = useState<VaultCipher | null>(null);
  const [qsName, setQsName] = useState("");
  const [qsUsername, setQsUsername] = useState("");
  const [qsPassword, setQsPassword] = useState("");
  const [qsUri, setQsUri] = useState("");
  const [qsNotes, setQsNotes] = useState("");
  const [qsShowPwd, setQsShowPwd] = useState(false);
  const [qsBusy, setQsBusy] = useState(false);

  const searchRef = useRef<HTMLInputElement>(null);
  const unlockRef = useRef<HTMLInputElement>(null);
  const qsUserRef = useRef<HTMLInputElement>(null);
  const itemRefs = useRef<Array<HTMLDivElement | null>>([]);

  const loadContext = useCallback(async () => {
    setError(null);
    try {
      const next = await api.getQuickAccessContext();
      setCtx(next);
      setUnlockMethod(next.pinEnabled ? "pin" : "master");
      setUnlockSecret("");
      setQuery("");
      setSelectedIndex(0);
      setQuickSaveOpen(false);
      setEditingCipher(null);
      window.setTimeout(() => {
        if (next.status === "unlocked") {
          searchRef.current?.focus();
        } else if (next.status === "locked") {
          unlockRef.current?.focus();
        }
      }, 20);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }, []);

  useEffect(() => {
    void loadContext();
    let unlistenOpen: (() => void) | undefined;
    let unlistenTarget: (() => void) | undefined;
    let unlistenSettings: (() => void) | undefined;
    void listen("quick-access-opened", () => {
      void loadContext();
    }).then((fn) => {
      unlistenOpen = fn;
    });
    void listen("quick-access-target-changed", () => {
      // 钉住态切到新外部软件时无感刷新目标与推荐，不抢焦点也不清搜索词
      void api
        .getQuickAccessContext()
        .then((next) => {
          setCtx(next);
          setSelectedIndex(0);
        })
        .catch(() => {});
    }).then((fn) => {
      unlistenTarget = fn;
    });
    void listen<AutoTypeSettingsDto>("autotype-settings-changed", (event) => {
      setCtx((prev) =>
        prev
          ? {
              ...prev,
              hideOnBlur: event.payload.hideOnBlur,
              clearBeforeType: event.payload.clearBeforeType,
            }
          : prev,
      );
    }).then((fn) => {
      unlistenSettings = fn;
    });
    return () => {
      if (unlistenOpen) unlistenOpen();
      if (unlistenTarget) unlistenTarget();
      if (unlistenSettings) unlistenSettings();
    };
  }, [loadContext]);

  const showTempNotice = useCallback((msg: string) => {
    setNotice(msg);
    window.setTimeout(() => {
      setNotice((prev) => (prev === msg ? null : prev));
    }, 2000);
  }, []);

  const orderedItems = useMemo(() => {
    if (!ctx || ctx.status !== "unlocked") return [];
    const cipherMap = new Map<string, VaultCipher>();
    for (const c of ctx.ciphers) {
      cipherMap.set(c.id, c);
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
      for (const r of ctx.ranked) {
        const cipher = cipherMap.get(r.cipherId);
        if (!cipher) continue;
        list.push({
          cipher,
          reason: r.reason ?? null,
          score: r.score,
          primaryHost: extractPrimaryHost(cipher.uris),
          searchScore: 0,
        });
      }
      return list;
    }

    // 有搜索词时：覆盖全部未删除条目（登录、卡片、身份、安全笔记）
    for (const cipher of ctx.ciphers) {
      if (cipher.deleted) continue;
      const rankedMeta = rankScoreById.get(cipher.id);
      const primaryHost = extractPrimaryHost(cipher.uris);
      const nameScore = fuzzyMatchScore(q, cipher.name) * 1.3;
      const userScore = fuzzyMatchScore(q, cipher.username ?? "") * 1.05;
      const hostScore = fuzzyMatchScore(q, primaryHost ?? "") * 1.15;
      const uriScore = cipher.uris.reduce(
        (best, u) => Math.max(best, fuzzyMatchScore(q, u)),
        0,
      );
      const cardDigits = cipher.card?.number?.replace(/\s+/g, "") ?? "";
      const cardText = [
        cipher.card?.cardholderName,
        cipher.card?.brand,
        cardDigits.slice(-4),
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
              ? (cipher.notes ?? "")
              : "";
      const extraScore = extraText ? fuzzyMatchScore(q, extraText) * 1.1 : 0;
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

    return list;
  }, [ctx, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  useEffect(() => {
    itemRefs.current[selectedIndex]?.scrollIntoView({ block: "nearest" });
  }, [selectedIndex]);

  const activeItem = orderedItems[selectedIndex] ?? null;
  const activeCipher = activeItem?.cipher ?? null;

  // 右侧预览实时 2FA 动态码倒计时（含下一周期预览码）
  useEffect(() => {
    const secret = activeCipher?.totpSecret;
    if (!secret) {
      setLiveTotp(null);
      return;
    }
    let cancelled = false;
    const refresh = () => {
      void api
        .getTotp(secret)
        .then((res) => {
          if (!cancelled) setLiveTotp(res);
        })
        .catch(() => {
          if (!cancelled) setLiveTotp(null);
        });
    };
    refresh();
    const timer = window.setInterval(refresh, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeCipher?.id, activeCipher?.totpSecret]);

  const copyField = useCallback(
    async (_key: string, value: string, sensitive: boolean, label: string, hideAfter = false) => {
      if (!value) {
        showTempNotice(`该条目没有可复制的${label}`);
        return;
      }
      try {
        await api.copySecret(value, sensitive);
        if (hideAfter) {
          await api.hideQuickAccess(true);
        } else {
          showTempNotice(`已复制${label}`);
        }
      } catch (err) {
        setError(typeof err === "string" ? err : String(err));
      }
    },
    [showTempNotice],
  );

  const runFill = useCallback(
    async (mode: FillMode) => {
      if (!activeItem || busy) return;
      if (activeItem.cipher.cipherType !== 1) {
        showTempNotice("卡片、身份与笔记仅支持右侧复制，不支持自动键入");
        return;
      }
      if (!ctx?.target) {
        setError(
          `当前没有捕获到外部窗口，请先点进要填充的软件输入框，再按 ${ctx?.hotkeyLabel || "Ctrl + Alt + Space"} 呼出`,
        );
        return;
      }
      setBusy(true);
      setError(null);
      try {
        await api.executeQuickFill(
          activeItem.cipher.id,
          mode,
          copyTotpAfter,
          ctx.clearBeforeType,
        );
      } catch (err) {
        setError(typeof err === "string" ? err : String(err));
      } finally {
        setBusy(false);
      }
    },
    [
      activeItem,
      busy,
      copyTotpAfter,
      ctx?.clearBeforeType,
      ctx?.hotkeyLabel,
      ctx?.target,
      showTempNotice,
    ],
  );

  const runBindTarget = useCallback(async () => {
    if (!activeItem) return;
    try {
      const msg = await api.bindTargetToCipher(activeItem.cipher.id);
      showTempNotice(msg);
      const next = await api.getQuickAccessContext();
      setCtx(next);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  }, [activeItem, showTempNotice]);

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
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        if (editingCipher) {
          setEditingCipher(null);
          return;
        }
        if (quickSaveOpen) {
          setQuickSaveOpen(false);
          window.setTimeout(() => searchRef.current?.focus(), 20);
          return;
        }
        void api.hideQuickAccess(true);
        return;
      }

      if (ctx?.status !== "unlocked" || quickSaveOpen || editingCipher) return;

      const keyLower = e.key.toLowerCase();

      if (e.key === "ArrowDown") {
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
        void runFill("submit");
      } else if (e.key === "Enter") {
        e.preventDefault();
        void runFill("smart");
      } else if (e.ctrlKey && e.altKey && keyLower === "c") {
        e.preventDefault();
        if (liveTotp?.code) {
          void copyField("totp", liveTotp.code, true, "动态验证码", true);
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
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    activeCipher?.password,
    activeCipher?.username,
    copyField,
    ctx?.status,
    liveTotp?.code,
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
          ? { ...prev, hideOnBlur: updated.hideOnBlur, clearBeforeType: updated.clearBeforeType }
          : prev,
      );
      showTempNotice(nextVal ? "已开启：失焦后自动隐藏浮窗" : "已钉住：失焦后保持浮窗不关闭");
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  };

  const toggleClearBeforeType = async () => {
    if (!ctx) return;
    const nextVal = !ctx.clearBeforeType;
    try {
      const updated = await api.setAutoTypeSettings({ clearBeforeType: nextVal });
      setCtx((prev) =>
        prev
          ? { ...prev, hideOnBlur: updated.hideOnBlur, clearBeforeType: updated.clearBeforeType }
          : prev,
      );
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    }
  };

  const target = ctx?.target;
  const targetHost = useMemo(() => {
    if (!target?.browserUrl) return null;
    return extractPrimaryHost([target.browserUrl]);
  }, [target?.browserUrl]);

  return (
    <div className="flex h-full flex-col overflow-hidden rounded-xl border border-border-strong bg-surface text-fg shadow-2xl">
      {/* 顶部目标窗口上下文栏（支持按住任意拖动面板位置） */}
      <div
        data-tauri-drag-region
        onMouseDown={(e) => {
          if (e.button === 0 && !(e.target as HTMLElement).closest("button")) {
            void getCurrentWebviewWindow().startDragging();
          }
        }}
        title="按住顶栏可自由拖动浮窗位置"
        className="flex cursor-grab active:cursor-grabbing select-none items-center justify-between gap-2 border-b border-border bg-surface-muted/60 px-3.5 py-2 text-xs"
      >
        <div className="flex min-w-0 items-center gap-2 pointer-events-none">
          <GripHorizontal className="h-3.5 w-3.5 shrink-0 text-fg-subtle" />
          {target?.appIconDataUrl ? (
            <img
              src={target.appIconDataUrl}
              alt=""
              className="h-6 w-6 shrink-0 rounded-md object-contain"
            />
          ) : (
            <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-primary text-primary-fg">
              <ShieldCheck className="h-3.5 w-3.5" />
            </div>
          )}
          {target ? (
            <div className="flex min-w-0 items-center gap-1.5">
              {!target.appIconDataUrl && (
                <Monitor className="h-3.5 w-3.5 shrink-0 text-primary" />
              )}
              <span className="shrink-0 font-mono font-medium text-fg">
                {target.exeName || "未知应用"}
              </span>
              {targetHost ? (
                <Badge variant="success" className="max-w-52 truncate font-mono">
                  {targetHost}
                </Badge>
              ) : target.title ? (
                <span className="truncate text-fg-muted">· {target.title}</span>
              ) : null}
              {target.isBrowser && !targetHost && <Badge>浏览器</Badge>}
            </div>
          ) : (
            <span className="text-fg-muted">
              未捕获外部窗口（在目标软件内按 {ctx?.hotkeyLabel || "Ctrl + Alt + Space"}）
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            title={
              ctx?.hideOnBlur
                ? "当前：失焦自动关闭（点击切换为钉住不关闭）"
                : "当前：已钉住，失焦不关闭（点击恢复失焦自动关闭）"
            }
            onClick={() => void toggleHideOnBlur()}
            className={`rounded-md p-1 transition-colors cursor-pointer ${
              ctx && !ctx.hideOnBlur
                ? "bg-primary-soft text-primary"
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
            className="rounded-md p-1 text-fg-subtle hover:bg-surface-hover hover:text-fg cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* UIPI 管理员提权窗口提醒 */}
      {target?.isElevated && (
        <div className="flex items-center justify-between gap-2 border-b border-amber/30 bg-amber-soft px-3.5 py-1.5 text-xs text-amber">
          <div className="flex min-w-0 items-center gap-1.5">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              目标软件为管理员权限（UIPI 拦截键入），可直接右侧复制或管理员提权重启
            </span>
          </div>
          <Button
            size="sm"
            variant="outline"
            className="h-6 shrink-0 border-amber/40 px-2 text-[11px] text-amber"
            onClick={async () => {
              try {
                await api.relaunchAsAdmin();
              } catch (err) {
                setError(typeof err === "string" ? err : String(err));
              }
            }}
          >
            管理员重启
          </Button>
        </div>
      )}

      {/* 主体：锁定态 / 未登录态 / 已解锁双栏快捷浮窗 */}
      {ctx?.status === "locked" ? (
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
          {/* 搜索输入框 */}
          <div className="flex items-center gap-2 border-b border-border px-3.5 py-2">
            <Search className="h-4 w-4 shrink-0 text-fg-subtle" />
            <input
              ref={searchRef}
              type="text"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                if (quickSaveOpen) setQuickSaveOpen(false);
              }}
              placeholder="输入名称、账号或网址快速筛选（支持缩写如 gh、qqm），回车立即填充..."
              className="w-full bg-transparent text-sm text-fg placeholder:text-fg-subtle focus:outline-none"
            />
            {query && (
              <button
                type="button"
                onClick={() => {
                  setQuery("");
                  searchRef.current?.focus();
                }}
                aria-label="清空搜索词"
                className="rounded p-0.5 text-fg-subtle hover:bg-surface-hover hover:text-fg cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
            <Button
              type="button"
              size="sm"
              variant={quickSaveOpen ? "secondary" : "outline"}
              onClick={() => {
                if (quickSaveOpen) {
                  setQuickSaveOpen(false);
                  window.setTimeout(() => searchRef.current?.focus(), 20);
                  return;
                }
                const preset = buildQuickSavePreset(ctx?.target ?? null);
                setQsName(preset.name);
                setQsUri(preset.uri);
                setQsUsername("");
                setQsPassword("");
                setQsNotes("");
                setQsShowPwd(false);
                setError(null);
                setNotice(null);
                setQuickSaveOpen(true);
                window.setTimeout(() => qsUserRef.current?.focus(), 20);
              }}
              className="h-7 shrink-0 gap-1 px-2.5 text-xs"
            >
              {quickSaveOpen ? (
                <>
                  <ArrowLeft className="h-3.5 w-3.5" />
                  返回列表
                </>
              ) : (
                <>
                  <Plus className="h-3.5 w-3.5 text-primary" />
                  快速保存
                </>
              )}
            </Button>
            {busy && <Loader2 className="h-4 w-4 shrink-0 animate-spin text-primary" />}
          </div>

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

          {quickSaveOpen ? (
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (!qsName.trim() || qsBusy) return;
                setQsBusy(true);
                setError(null);
                setNotice(null);
                try {
                  const res = await api.createCipher({
                    cipherType: 1,
                    folderId: null,
                    name: qsName.trim(),
                    favorite: false,
                    username: qsUsername.trim() || null,
                    password: qsPassword || null,
                    totpSecret: null,
                    notes: qsNotes.trim() || null,
                    uris: qsUri.trim() ? [qsUri.trim()] : [],
                    fields: [],
                  });
                  const refreshed = await api.getQuickAccessContext();
                  setCtx(refreshed);
                  setQuickSaveOpen(false);
                  setQuery("");
                  const idx = refreshed.ranked.findIndex(
                    (c) => c.cipherId === res.cipherId,
                  );
                  setSelectedIndex(idx >= 0 ? idx : 0);
                  setNotice("已保存并同步到云端密码库");
                  window.setTimeout(() => searchRef.current?.focus(), 20);
                } catch (err) {
                  setError(typeof err === "string" ? err : String(err));
                } finally {
                  setQsBusy(false);
                }
              }}
              className="lw-scroll flex-1 overflow-y-auto p-4 space-y-3"
            >
              <div className="flex items-center justify-between">
                <div className="text-xs font-semibold text-fg">
                  快速保存新账号密码（自动关联当前窗口目标）
                </div>
                <span className="text-[11px] text-fg-muted">保存后立即加密同步</span>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="text-[11px] text-fg-muted">条目名称 *</label>
                  <Input
                    value={qsName}
                    onChange={(e) => setQsName(e.target.value)}
                    placeholder="例如 GitHub、Steam、公司内网"
                    className="h-8 text-xs"
                    required
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] text-fg-muted">账号 / 邮箱 / 手机号</label>
                  <Input
                    ref={qsUserRef}
                    value={qsUsername}
                    onChange={(e) => setQsUsername(e.target.value)}
                    placeholder="输入注册或登录账号"
                    className="h-8 text-xs"
                  />
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-[11px] text-fg-muted">密码</label>
                <div className="flex gap-1.5">
                  <div className="relative flex-1">
                    <Input
                      type={qsShowPwd ? "text" : "password"}
                      value={qsPassword}
                      onChange={(e) => setQsPassword(e.target.value)}
                      placeholder="输入密码或点击右侧生成强密码"
                      className="h-8 pr-8 font-mono text-xs"
                    />
                    <button
                      type="button"
                      onClick={() => setQsShowPwd((v) => !v)}
                      className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                      title={qsShowPwd ? "隐藏密码" : "显示密码"}
                    >
                      {qsShowPwd ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-8 shrink-0 gap-1 px-2.5 text-xs"
                    onClick={async () => {
                      try {
                        let pwdOpts = {
                          length: 18,
                          uppercase: true,
                          lowercase: true,
                          digits: true,
                          symbols: true,
                          avoidAmbiguous: true,
                          excludeStrictSymbols: false,
                        };
                        try {
                          const raw = window.localStorage.getItem("litewarden.generator.prefs.v1");
                          if (raw) {
                            const parsed = JSON.parse(raw) as { password?: Partial<typeof pwdOpts> };
                            if (parsed.password) {
                              pwdOpts = { ...pwdOpts, ...parsed.password };
                            }
                          }
                        } catch {
                          // 忽略本地配置读取异常
                        }
                        const pwd = await api.generatePassword(pwdOpts);
                        setQsPassword(pwd);
                        setQsShowPwd(true);
                      } catch (err) {
                        setError(typeof err === "string" ? err : String(err));
                      }
                    }}
                  >
                    <Wand2 className="h-3.5 w-3.5 text-primary" />
                    随机生成
                  </Button>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <div className="space-y-1">
                  <label className="text-[11px] text-fg-muted">匹配网址或桌面规则 URI</label>
                  <Input
                    value={qsUri}
                    onChange={(e) => setQsUri(e.target.value)}
                    placeholder="https://... 或 litewarden://win/app.exe?field=exe"
                    className="h-8 font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] text-fg-muted">备注（可选）</label>
                  <Input
                    value={qsNotes}
                    onChange={(e) => setQsNotes(e.target.value)}
                    placeholder="绑定邮箱、用途说明等"
                    className="h-8 text-xs"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={qsBusy}
                  onClick={() => {
                    setQuickSaveOpen(false);
                    window.setTimeout(() => searchRef.current?.focus(), 20);
                  }}
                >
                  取消
                </Button>
                <Button type="submit" size="sm" variant="outline" disabled={qsBusy || !qsName.trim()}>
                  {qsBusy ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Save className="h-3.5 w-3.5" />
                  )}
                  保存并同步
                </Button>
                <Button
                  type="button"
                  size="sm"
                  disabled={qsBusy || !qsName.trim() || (!qsUsername.trim() && !qsPassword)}
                  onClick={async () => {
                    if (!qsName.trim() || qsBusy) return;
                    setQsBusy(true);
                    setError(null);
                    try {
                      const res = await api.createCipher({
                        cipherType: 1,
                        folderId: null,
                        name: qsName.trim(),
                        favorite: false,
                        username: qsUsername.trim() || null,
                        password: qsPassword || null,
                        totpSecret: null,
                        notes: qsNotes.trim() || null,
                        uris: qsUri.trim() ? [qsUri.trim()] : [],
                        fields: [],
                      });
                      setQuickSaveOpen(false);
                      await api.executeQuickFill(res.cipherId, "smart", false);
                    } catch (err) {
                      setError(typeof err === "string" ? err : String(err));
                    } finally {
                      setQsBusy(false);
                    }
                  }}
                >
                  <CornerDownLeft className="h-3.5 w-3.5" />
                  保存并立即填充
                </Button>
              </div>
            </form>
          ) : (
          <>
          {/* 中间左右双栏区域：左侧候选列表 + 右侧实时详情预览 */}
          <div className="flex min-h-0 flex-1">
            {/* 左侧列表 */}
            <div className="lw-scroll w-[46%] shrink-0 overflow-y-auto border-r border-border p-1.5 space-y-0.5">
              {orderedItems.length === 0 ? (
                <div className="flex h-full flex-col items-center justify-center text-xs text-fg-subtle">
                  没有匹配的登录条目
                </div>
              ) : (
                orderedItems.slice(0, 60).map((entry, idx) => {
                  const selected = idx === selectedIndex;
                  const badge = entry.reason ? REASON_LABELS[entry.reason] : null;
                  const showSubHost =
                    entry.primaryHost &&
                    entry.primaryHost.toLowerCase() !== entry.cipher.name.trim().toLowerCase();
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
                      className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition-colors cursor-pointer select-none ${
                        selected
                          ? "bg-primary-soft ring-1 ring-primary/40"
                          : "hover:bg-surface-muted/70"
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <div
                          className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-xs font-semibold ${
                            selected
                              ? "bg-primary text-primary-fg"
                              : "bg-surface-muted text-fg-muted"
                          }`}
                        >
                          {entry.cipher.cipherType === 3 ? (
                            <CreditCard className="h-3.5 w-3.5" />
                          ) : entry.cipher.cipherType === 4 ? (
                            <User className="h-3.5 w-3.5" />
                          ) : entry.cipher.cipherType === 2 ? (
                            <FileText className="h-3.5 w-3.5" />
                          ) : (
                            entry.cipher.name.slice(0, 1).toUpperCase() || "?"
                          )}
                        </div>
                        <div className="min-w-0">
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
                                  className="inline-flex shrink-0 items-center cursor-pointer group"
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
                            {entry.cipher.cipherType === 1 && showSubHost ? (
                              <span className="text-fg-subtle">
                                {" · "}
                                <HighlightText text={entry.primaryHost!} query={query} />
                              </span>
                            ) : null}
                          </div>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1">
                        {entry.cipher.hasTotp && !selected && (
                          <span className="rounded bg-primary-soft px-1 py-0.5 text-[9px] font-medium text-primary">
                            2FA
                          </span>
                        )}
                        {selected && entry.cipher.cipherType === 1 && (
                          <button
                            type="button"
                            disabled={busy || target?.isElevated}
                            onClick={(e) => {
                              e.stopPropagation();
                              void runFill("smart");
                            }}
                            title="立即自动填充 (Enter)"
                            className="flex items-center gap-0.5 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-primary/25 cursor-pointer disabled:opacity-40"
                          >
                            <CornerDownLeft className="h-2.5 w-2.5" />
                            填充
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* 右侧实时详情预览 / 就地编辑（与主界面右侧详情面板一致） */}
            <div className="min-w-0 flex-1 overflow-hidden bg-surface-muted/15">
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
                      });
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

          {/* 底部极简单行动作栏 */}
          <div className="flex h-11 shrink-0 items-center justify-between gap-2 border-t border-border bg-surface-muted/40 px-3">
            {/* 左侧：核心填充动作 */}
            <div className="flex min-w-0 items-center gap-1.5">
              <Button
                size="sm"
                variant={
                  target?.isElevated || activeCipher?.cipherType !== 1 ? "secondary" : "default"
                }
                disabled={
                  !activeItem || busy || target?.isElevated || activeCipher?.cipherType !== 1
                }
                onClick={() => void runFill("smart")}
                title="标准填充 (Enter)"
                className="h-7 px-2.5 text-xs"
              >
                <span>标准填充</span>
                <kbd className="ml-1 rounded bg-black/20 px-1 py-0.2 font-mono text-[10px] leading-tight">
                  ↵
                </kbd>
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={
                  !activeItem || busy || target?.isElevated || activeCipher?.cipherType !== 1
                }
                onClick={() => void runFill("submit")}
                title="填充并提交 (Ctrl+Enter)"
                className="h-7 px-2.5 text-xs text-fg"
              >
                填充并提交
              </Button>
              <Button
                size="sm"
                variant="ghost"
                disabled={
                  !activeItem || busy || target?.isElevated || activeCipher?.cipherType !== 1
                }
                onClick={() => void runFill("password")}
                title="仅填充密码 (Ctrl+P)"
                className="h-7 px-2 text-xs text-fg-muted hover:text-fg"
              >
                <KeyRound className="h-3.5 w-3.5" />
                仅密码
              </Button>
              {activeCipher?.hasTotp && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={!activeItem || busy || target?.isElevated}
                  onClick={() => void runFill("totp")}
                  title="仅填充动态验证码 (Ctrl+T)"
                  className="h-7 px-2 text-xs text-fg-muted hover:text-fg"
                >
                  <Clock className="h-3.5 w-3.5" />
                  2FA
                </Button>
              )}
              {target && !target.isBrowser && activeItem?.reason !== "remembered" && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={!activeItem}
                  onClick={() => void runBindTarget()}
                  title="记住此应用优先推荐当前条目 (Ctrl+B)"
                  className="h-7 px-2 text-xs text-fg-muted hover:text-fg"
                >
                  <Pin className="h-3.5 w-3.5" />
                  记住
                </Button>
              )}
            </div>

            {/* 右侧：紧凑开关 + 快捷键提示 */}
            <div className="flex shrink-0 items-center gap-2.5 text-[11px] text-fg-muted">
              <label
                title="填充前自动清空当前输入框内原有文本"
                className="flex items-center gap-1 cursor-pointer select-none hover:text-fg"
              >
                <input
                  type="checkbox"
                  checked={ctx?.clearBeforeType ?? true}
                  onChange={() => void toggleClearBeforeType()}
                  className="h-3 w-3 accent-primary"
                />
                <span>清空</span>
              </label>
              <label
                title="填充完成后若条目包含 2FA，自动将当前动态码复制到剪贴板"
                className="flex items-center gap-1 cursor-pointer select-none hover:text-fg"
              >
                <input
                  type="checkbox"
                  checked={copyTotpAfter}
                  onChange={(e) => setCopyTotpAfter(e.target.checked)}
                  className="h-3 w-3 accent-primary"
                />
                <span>复制 2FA</span>
              </label>
              <span
                title="Ctrl+C 复制账号 · Ctrl+Shift+C 复制密码 · Ctrl+Alt+C 复制 2FA · Esc 关闭"
                className="hidden sm:inline-flex items-center gap-1 border-l border-border/80 pl-2.5 text-[10px] text-fg-subtle cursor-help"
              >
                <kbd className="rounded border border-border/80 bg-surface px-1 py-0.5 font-mono">
                  Esc
                </kbd>
                关闭
              </span>
            </div>
          </div>
          </>
          )}
        </>
      )}
    </div>
  );
}
