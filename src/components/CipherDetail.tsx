import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { emit } from "@tauri-apps/api/event";
import QRCode from "qrcode";
import {
  ArrowLeft,
  Building2,
  Check,
  Copy,
  CreditCard,
  Crosshair,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  Globe,
  KeyRound,
  Loader2,
  MapPin,
  Monitor,
  Pencil,
  Plus,
  QrCode,
  RotateCcw,
  Smartphone,
  Star,
  Trash2,
  User,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { DesktopRuleModal } from "@/components/DesktopRuleModal";
import { getAvatarTint } from "@/components/VaultWorkspace";
import {
  api,
  getUriMatchLabel,
  hasExplicitPort,
  type PasskeySelfTestResult,
  type TargetWindowInfo,
  type TotpCode,
  type VaultCipher,
  type VaultUri,
} from "@/lib/tauri";

function isOpenableWebUrl(raw: string): boolean {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return false;
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) return true;
  if (!trimmed.includes("://") && (trimmed.includes(".") || trimmed.startsWith("localhost"))) {
    return true;
  }
  return false;
}

function isMobileAppUri(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  return lower.startsWith("androidapp://") || lower.startsWith("iosapp://");
}

function encodeRuleSegment(value: string): string {
  return value
    .replace(/%/g, "%25")
    .replace(/\//g, "%2F")
    .replace(/\?/g, "%3F")
    .replace(/#/g, "%23")
    .replace(/&/g, "%26");
}

function formatServerHost(serverUrl?: string | null): string {
  if (!serverUrl) return "";
  try {
    return new URL(serverUrl.includes("://") ? serverUrl : `https://${serverUrl}`).host;
  } catch {
    return serverUrl;
  }
}

function formatZhDateTime(iso?: string | null): string | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  const y = d.getFullYear();
  const m = d.getMonth() + 1;
  const day = d.getDate();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${y}年${m}月${day}日 ${hh}:${mm}`;
}

/** 渲染网址并突出主机域名（类似 Keyguard 的主域名高亮效果） */
function FormattedUriText({ uri }: { uri: string }) {
  if (isMobileAppUri(uri)) {
    const schemeEnd = uri.indexOf("://") + 3;
    return (
      <span className="truncate font-mono text-xs">
        <span className="text-fg-subtle">{uri.slice(0, schemeEnd)}</span>
        <span className="text-fg">{uri.slice(schemeEnd)}</span>
      </span>
    );
  }
  try {
    const parsed = new URL(uri.includes("://") ? uri : `https://${uri}`);
    const prefix = uri.includes("://") ? `${parsed.protocol}//` : "";
    const rest = uri.includes("://")
      ? uri.slice(prefix.length + parsed.host.length)
      : uri.slice(parsed.host.length);
    return (
      <span className="truncate font-mono text-xs">
        {prefix && <span className="text-fg-subtle">{prefix}</span>}
        <span className="font-medium text-fg">{parsed.host}</span>
        {rest && <span className="text-fg-subtle">{rest}</span>}
      </span>
    );
  } catch {
    return <span className="truncate font-mono text-xs text-fg">{uri}</span>;
  }
}

function maskCardNumber(raw: string): string {
  const digits = raw.replace(/\s+/g, "");
  if (digits.length <= 4) return "••••";
  return `•••• •••• •••• ${digits.slice(-4)}`;
}

function formatCardExpiry(month?: string | null, year?: string | null): string | null {
  const m = month?.trim();
  const y = year?.trim();
  if (!m && !y) return null;
  const paddedMonth = m ? m.padStart(2, "0") : "--";
  return y ? `${paddedMonth} / ${y}` : paddedMonth;
}

function buildCardExpiryCopyTargets(
  month?: string | null,
  year?: string | null,
): { shortValue: string; fullValue: string | null } {
  const m = month?.trim() ?? "";
  const y = year?.trim() ?? "";
  const paddedMonth = m ? m.padStart(2, "0") : "";
  const shortYear = y.length === 4 ? y.slice(-2) : y;

  const shortValue =
    paddedMonth && shortYear
      ? `${paddedMonth}/${shortYear}`
      : paddedMonth || shortYear;
  const fullValue =
    paddedMonth && y && y !== shortYear ? `${paddedMonth}/${y}` : null;

  return { shortValue, fullValue };
}

function formatFullIdentityName(identity: NonNullable<VaultCipher["identity"]>): string | null {
  const rawParts = [identity.firstName, identity.middleName, identity.lastName]
    .map((s) => s?.trim())
    .filter((s): s is string => Boolean(s));
  if (rawParts.length === 0) return identity.title?.trim() || null;
  const joined = rawParts.join(" ");
  const hasCjk = /[\u4e00-\u9fff]/.test(joined);
  const coreName =
    hasCjk && identity.lastName?.trim() && identity.firstName?.trim() && !identity.middleName?.trim()
      ? `${identity.lastName.trim()}${identity.firstName.trim()}`
      : joined;
  return identity.title?.trim() ? `${identity.title.trim()} ${coreName}` : coreName;
}

function formatFullIdentityAddress(identity: NonNullable<VaultCipher["identity"]>): string | null {
  const lines = [
    [identity.country, identity.state, identity.city]
      .map((s) => s?.trim())
      .filter(Boolean)
      .join(" "),
    identity.address1?.trim(),
    identity.address2?.trim(),
    identity.address3?.trim(),
    identity.postalCode?.trim() ? `邮编 ${identity.postalCode.trim()}` : null,
  ].filter((s): s is string => Boolean(s));
  return lines.length > 0 ? lines.join(" ") : null;
}

interface TotpCardProps {
  cipherId: string;
  totpSecret: string;
  pairedWithCreds: boolean;
  onCopy: (text: string, label: string, isSecret: boolean) => Promise<boolean>;
}

/** 独立 TOTP 倒计时卡片：每秒刷新仅局部重绘，不触发整个详情页重渲染 */
function TotpCard({ cipherId, totpSecret, pairedWithCreds, onCopy }: TotpCardProps) {
  const [totp, setTotp] = useState<TotpCode | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let pending = false;
    setTotp(null);
    const refresh = async () => {
      if (pending) return;
      pending = true;
      try {
        const res = await api.getTotp(totpSecret);
        if (!cancelled && !document.hidden) setTotp(res);
      } catch {
        if (!cancelled) setTotp(null);
      } finally {
        pending = false;
      }
    };
    let timer: number | undefined;
    const updateVisibility = () => {
      window.clearInterval(timer);
      if (document.hidden) {
        setTotp(null);
        return;
      }
      void refresh();
      timer = window.setInterval(refresh, 1000);
    };
    updateVisibility();
    document.addEventListener("visibilitychange", updateVisibility);
    return () => {
      cancelled = true;
      document.removeEventListener("visibilitychange", updateVisibility);
      window.clearInterval(timer);
    };
  }, [cipherId, totpSecret]);

  if (!totp) return null;

  return (
    <section
      className={`${
        pairedWithCreds ? "@min-[740px]/detail:col-span-5 flex flex-col justify-between" : ""
      } rounded-xl border border-border bg-surface px-4 py-3`}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-[11px] font-medium text-fg-subtle">
          <KeyRound className="h-3.5 w-3.5 text-primary" />
          动态验证码（TOTP）
        </div>
        <span
          className={`font-mono text-xs font-medium tabular-nums ${
            totp.remainingSecs <= 5 ? "text-danger" : "text-fg-muted"
          }`}
        >
          {totp.remainingSecs}s
        </span>
      </div>

      <div className="my-2 flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="whitespace-nowrap font-mono text-2xl font-semibold tracking-widest text-fg select-text">
            {totp.code}
          </div>
          {totp.nextCode && (
            <div
              title="下一周期验证码预览"
              className="mt-1 inline-flex items-center gap-1.5 whitespace-nowrap rounded-md bg-surface-muted px-2 py-0.5 font-mono text-[11px] text-fg-subtle"
            >
              <span className="select-none">下一组</span>
              <span>{totp.nextCode}</span>
            </div>
          )}
        </div>
        <Button
          variant="secondary"
          size="sm"
          className="shrink-0"
          onClick={async () => {
            if (!(await onCopy(totp.code, "动态验证码", true))) return;
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? (
            <Check className="h-3.5 w-3.5 text-success" />
          ) : (
            <Copy className="h-3.5 w-3.5" />
          )}
          复制
        </Button>
      </div>

      <div className="h-1 w-full overflow-hidden rounded-full bg-surface-muted">
        <div
          className={`h-full rounded-full transition-all duration-500 ${
            totp.remainingSecs <= 5 ? "bg-danger" : "bg-primary"
          }`}
          style={{ width: `${Math.max(4, (totp.remainingSecs / totp.period) * 100)}%` }}
        />
      </div>
    </section>
  );
}

interface CipherDetailProps {
  cipher: VaultCipher;
  folderName?: string | null;
  accountEmail?: string | null;
  serverUrl?: string | null;
  compactQuick?: boolean;
  onCopy: (text: string, label: string, isSecret: boolean) => Promise<boolean>;
  onEdit?: (cipher: VaultCipher) => void;
  onToggleFavorite?: (cipher: VaultCipher) => Promise<void>;
  onQuickUpdateUris?: (
    cipher: VaultCipher,
    nextUris: string[],
    successMsg: string,
    nextUriEntries?: VaultUri[],
  ) => Promise<void>;
  onSoftDelete?: (cipher: VaultCipher) => Promise<void>;
  onRestore?: (cipher: VaultCipher) => Promise<void>;
  onPermanentDelete?: (cipher: VaultCipher) => Promise<void>;
  onBackMobile?: () => void;
}

function HistoryList({c}:{c:VaultCipher}) {
  const [entries, setEntries] = useState<[string, string][]>();
  const [shown, setShown] = useState(-1);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    invoke<[string, string][]>("password_history", { id: c.id, revision: c.revisionDate })
      .then((result) => {
        if (active) setEntries(result);
      })
      .catch(() => {
        if (active) setFailed(true);
      });
    return () => {
      active = false;
    };
  }, [c.id, c.revisionDate]);
  return (
    <div className="mt-3 space-y-2">
      <p className="text-xs text-fg-muted">最近 5 条历史密码，仅供查看。</p>
      {!entries
        ? failed
          ? "读取失败，请同步后重试"
          : "读取中…"
        : !entries.length
          ? "暂无历史记录"
          : entries.slice(0,5).map(([time, pw], i) => (
              <div key={i} className="rounded-lg bg-surface-muted p-2">
                <div className="text-xs text-fg-muted">
                  {time ? new Date(time).toLocaleString() : "时间未知"}
                </div>
                <div className="flex items-center gap-2">
                  <code className="min-w-0 flex-1 break-all">{shown === i ? pw : "••••••••"}</code>
                  <button
                    aria-label={shown === i ? "隐藏密码" : "显示密码"}
                    onClick={() => setShown(shown === i ? -1 : i)}
                  >
                    {shown === i ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>
            ))}
    </div>
  );
}

export function CipherDetail({
  cipher,
  folderName,
  accountEmail,
  serverUrl,
  compactQuick = false,
  onCopy,
  onEdit,
  onToggleFavorite,
  onQuickUpdateUris,
  onSoftDelete,
  onRestore,
  onPermanentDelete,
  onBackMobile,
}: CipherDetailProps) {
  const [showPassword, setShowPassword] = useState(false);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [historyId,setHistoryId]=useState<string|null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [mutating, setMutating] = useState(false);
  const [qrModal, setQrModal] = useState<{ label: string; text: string; dataUrl: string } | null>(
    null,
  );
  const [openUrlErr, setOpenUrlErr] = useState<string | null>(null);

  // 详情页直接快速添加 / 删除桌面规则状态（无需进入编辑页）
  const [draggingProbe, setDraggingProbe] = useState(false);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [modalInitialTarget, setModalInitialTarget] = useState<TargetWindowInfo | null>(null);
  const [editingRuleUri, setEditingRuleUri] = useState<string | null>(null);
  const [confirmDeleteRuleUri, setConfirmDeleteRuleUri] = useState<string | null>(null);
  const [ruleSaving, setRuleSaving] = useState(false);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [probedBrowserChoice, setProbedBrowserChoice] = useState<TargetWindowInfo | null>(null);
  const [pkTestingId, setPkTestingId] = useState<string | null>(null);
  const [pkDeletingId, setPkDeletingId] = useState<string | null>(null);
  const [pkConfirmDeleteId, setPkConfirmDeleteId] = useState<string | null>(null);
  const [pkTestResults, setPkTestResults] = useState<
    Record<string, { ok: boolean; text: string }>
  >({});
  const [expandUris, setExpandUris] = useState(false);

  const isOrgReadOnly = Boolean(cipher.organizationId);
  const canQuickEditRules =
    !isOrgReadOnly && !cipher.deleted && cipher.cipherType === 1 && Boolean(onQuickUpdateUris);

  const handleDeletePasskey = async (credentialId: string) => {
    setPkDeletingId(credentialId);
    try {
      await api.deleteCipherPasskey(cipher.id, credentialId);
      setPkConfirmDeleteId(null);
      await emit("vault-snapshot-updated");
    } catch (err) {
      setPkTestResults((prev) => ({
        ...prev,
        [credentialId]: { ok: false, text: typeof err === "string" ? err : String(err) },
      }));
    } finally {
      setPkDeletingId(null);
    }
  };

  const handleSelfTestPasskey = async (credentialId: string) => {
    setPkTestingId(credentialId);
    try {
      const res: PasskeySelfTestResult = await api.selfTestCipherPasskey(cipher.id, credentialId);
      setPkTestResults((prev) => ({
        ...prev,
        [credentialId]: { ok: res.verified, text: res.message },
      }));
    } catch (err) {
      setPkTestResults((prev) => ({
        ...prev,
        [credentialId]: { ok: false, text: typeof err === "string" ? err : String(err) },
      }));
    } finally {
      setPkTestingId(null);
    }
  };

  const triggerCopy = async (key: string, text: string, label: string, isSecret: boolean) => {
    if (!(await onCopy(text, label, isSecret))) return;
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 1500);
  };

  const showQrFor = async (label: string, text: string) => {
    try {
      const dataUrl = await QRCode.toDataURL(text, {
        width: 240,
        margin: 2,
        errorCorrectionLevel: "M",
      });
      setQrModal({ label, text, dataUrl });
    } catch {
      // 忽略生成失败
    }
  };

  const openInBrowser = async (url: string) => {
    setOpenUrlErr(null);
    try {
      await api.openExternalUrl(url);
    } catch (err) {
      setOpenUrlErr(typeof err === "string" ? err : String(err));
      window.setTimeout(() => setOpenUrlErr(null), 3000);
    }
  };

  const currentUriEntries: VaultUri[] =
    cipher.uriEntries && cipher.uriEntries.length > 0
      ? cipher.uriEntries
      : cipher.uris.map((u) => ({ uri: u, matchType: null }));

  const saveAddedUri = async (
    newUri: string,
    successMsg: string,
    matchType: number | null = null,
  ) => {
    if (!onQuickUpdateUris || ruleSaving) return;
    const trimmed = newUri.trim();
    if (!trimmed) return;
    if (cipher.uris.includes(trimmed)) {
      setRuleError("该规则或地址已存在，无需重复添加");
      window.setTimeout(() => setRuleError(null), 2200);
      return;
    }
    setRuleError(null);
    setRuleSaving(true);
    try {
      const nextEntries: VaultUri[] = [
        ...currentUriEntries,
        { uri: trimmed, matchType },
      ];
      await onQuickUpdateUris(
        cipher,
        nextEntries.map((e) => e.uri),
        successMsg,
        nextEntries,
      );
      setProbedBrowserChoice(null);
    } catch (err) {
      setRuleError(typeof err === "string" ? err : String(err));
    } finally {
      setRuleSaving(false);
    }
  };

  useEffect(() => {
    if (!confirmDeleteRuleUri) return;
    const timer = window.setTimeout(() => setConfirmDeleteRuleUri(null), 3000);
    return () => window.clearTimeout(timer);
  }, [confirmDeleteRuleUri]);

  const openAddRuleModal = () => {
    setEditingRuleUri(null);
    setModalInitialTarget(null);
    setRuleModalOpen(true);
  };

  const openEditRuleModal = (rawUri: string) => {
    setEditingRuleUri(rawUri);
    setModalInitialTarget(null);
    setRuleModalOpen(true);
  };

  const handleRuleDeleteClick = (rawUri: string) => {
    if (confirmDeleteRuleUri !== rawUri) {
      setConfirmDeleteRuleUri(rawUri);
      return;
    }
    setConfirmDeleteRuleUri(null);
    void removeDesktopRuleUri(rawUri);
  };

  const replaceDesktopRuleUri = async (oldUri: string, newUri: string) => {
    if (!onQuickUpdateUris || ruleSaving) return;
    const trimmed = newUri.trim();
    if (!trimmed) return;
    if (trimmed !== oldUri && cipher.uris.includes(trimmed)) {
      setRuleError("该规则已存在，无需重复保存");
      window.setTimeout(() => setRuleError(null), 2200);
      return;
    }
    setRuleError(null);
    setRuleSaving(true);
    try {
      const nextEntries = currentUriEntries.map((e) =>
        e.uri === oldUri ? { ...e, uri: trimmed, matchType: 5 } : e,
      );
      await onQuickUpdateUris(
        cipher,
        nextEntries.map((e) => e.uri),
        "已更新桌面规则并同步到云端",
        nextEntries,
      );
    } catch (err) {
      setRuleError(typeof err === "string" ? err : String(err));
    } finally {
      setRuleSaving(false);
    }
  };

  const removeDesktopRuleUri = async (rawUri: string) => {
    if (!onQuickUpdateUris || ruleSaving) return;
    setRuleError(null);
    setRuleSaving(true);
    try {
      const nextEntries = currentUriEntries.filter((e) => e.uri !== rawUri);
      await onQuickUpdateUris(
        cipher,
        nextEntries.map((e) => e.uri),
        "已移除桌面规则并同步到云端",
        nextEntries,
      );
    } catch (err) {
      setRuleError(typeof err === "string" ? err : String(err));
    } finally {
      setRuleSaving(false);
    }
  };

  const startDetailDragProbe = async () => {
    if (draggingProbe || ruleSaving || !onQuickUpdateUris) return;
    setDraggingProbe(true);
    setRuleError(null);
    setProbedBrowserChoice(null);
    try {
      const info = await api.waitForDragProbe();
      if (!info) {
        setRuleError("未探测到外部窗口，请按住拖到目标软件或浏览器内再松手");
        return;
      }
      setEditingRuleUri(null);
      setModalInitialTarget(info);
      setRuleModalOpen(true);
    } catch (err) {
      setRuleError(typeof err === "string" ? err : String(err));
    } finally {
      setDraggingProbe(false);
    }
  };

  const webUris = currentUriEntries.filter(
    (e) => !e.uri.startsWith("litewarden://") && !e.uri.startsWith("wardtype://"),
  );
  const rawDesktopRuleUris = cipher.uris.filter(
    (u) => u.startsWith("litewarden://") || u.startsWith("wardtype://"),
  );


  return (
    <div className="@container/detail flex h-full flex-col overflow-hidden">
      {/* 顶部标题栏（与左/中栏齐平高度，compactQuick 模式略紧凑） */}
      <div
        className={`flex shrink-0 items-center gap-2.5 border-b border-border bg-surface ${
          compactQuick ? "h-11 px-3.5" : "min-h-15 flex-wrap px-3 py-2 @min-[500px]/detail:px-5"
        }`}
      >
        {onBackMobile && (
          <Button variant="ghost" size="icon" onClick={onBackMobile} className="h-8 w-8 md:hidden">
            <ArrowLeft className="h-4 w-4" />
          </Button>
        )}
        <div
          className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border text-xs font-semibold ${getAvatarTint(cipher.name)}`}
        >
          {cipher.cipherType === 3 ? (
            <CreditCard className="h-4 w-4" />
          ) : cipher.cipherType === 4 ? (
            <User className="h-4 w-4" />
          ) : cipher.cipherType === 2 ? (
            <FileText className="h-4 w-4" />
          ) : (
            cipher.name.slice(0, 1).toUpperCase() || "?"
          )}
        </div>
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
          <h2 title={cipher.name} className="min-w-0 max-w-full truncate text-[15px] font-semibold text-fg">{cipher.name}</h2>
          {cipher.cipherType === 3 && (
            <Badge className="hidden max-w-full @min-[480px]/detail:inline-flex">卡片</Badge>
          )}
          {cipher.cipherType === 4 && (
            <Badge className="hidden max-w-full @min-[480px]/detail:inline-flex">身份</Badge>
          )}
          {cipher.cipherType === 2 && (
            <Badge className="hidden max-w-full @min-[480px]/detail:inline-flex">安全笔记</Badge>
          )}
          {folderName && <Badge className="hidden max-w-full @min-[480px]/detail:inline-flex"><span className="truncate">{folderName}</span></Badge>}
          {cipher.organizationName && (
            <Badge variant="primary" className="hidden max-w-full @min-[480px]/detail:inline-flex">
              <Building2 className="h-3 w-3" />
              <span className="truncate">{cipher.organizationName}</span>（只读）
            </Badge>
          )}
          {cipher.passkeys.length > 0 && (
            <Badge variant="success" className="hidden @min-[620px]/detail:inline-flex">
              <Fingerprint className="h-3 w-3" />
              {cipher.passkeys.length} 通行密钥
            </Badge>
          )}
          {cipher.deleted && <Badge variant="danger" className="shrink-0">回收站</Badge>}
        </div>

        {/* 个人条目写回操作栏（组织共享条目严格保持只读） */}
        {!isOrgReadOnly && (
          <div className="flex shrink-0 items-center gap-1">
            {!cipher.deleted ? (
              <>
                {onToggleFavorite && (
                  <Button
                    variant="ghost"
                    size="icon"
                    disabled={mutating}
                    title={cipher.favorite ? "取消收藏" : "加入收藏夹"}
                    onClick={async () => {
                      setMutating(true);
                      try {
                        await onToggleFavorite(cipher);
                      } finally {
                        setMutating(false);
                      }
                    }}
                  >
                    <Star
                      className={`h-4 w-4 ${
                        cipher.favorite ? "fill-amber text-amber" : "text-fg-muted"
                      }`}
                    />
                  </Button>
                )}
                {onEdit && (
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={mutating}
                    onClick={() => onEdit(cipher)}
                  >
                    <Pencil className="h-3.5 w-3.5" />
                    编辑
                  </Button>
                )}
                {onSoftDelete &&
                  (confirmDelete ? (
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={mutating}
                      onClick={async () => {
                        setMutating(true);
                        try {
                          await onSoftDelete(cipher);
                          setConfirmDelete(false);
                        } finally {
                          setMutating(false);
                        }
                      }}
                    >
                      {mutating ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        "确认移入回收站"
                      )}
                    </Button>
                  ) : (
                    <Button
                      variant="ghost"
                      size="icon"
                      disabled={mutating}
                      title="移入回收站"
                      onClick={() => setConfirmDelete(true)}
                    >
                      <Trash2 className="h-4 w-4 text-fg-muted hover:text-danger" />
                    </Button>
                  ))}
              </>
            ) : (
              <>
                {onRestore && (
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={mutating}
                    onClick={async () => {
                      setMutating(true);
                      try {
                        await onRestore(cipher);
                      } finally {
                        setMutating(false);
                      }
                    }}
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    还原
                  </Button>
                )}
                {onPermanentDelete &&
                  (confirmDelete ? (
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={mutating}
                      onClick={async () => {
                        setMutating(true);
                        try {
                          await onPermanentDelete(cipher);
                          setConfirmDelete(false);
                        } finally {
                          setMutating(false);
                        }
                      }}
                    >
                      {mutating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : "确认永久删除"}
                    </Button>
                  ) : (
                    <Button
                      variant="danger"
                      size="sm"
                      disabled={mutating}
                      onClick={() => setConfirmDelete(true)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      永久删除
                    </Button>
                  ))}
              </>
            )}
          </div>
        )}
      </div>

      {/* 主体详情内容 */}
      <div
        className={`lw-scroll mx-auto w-full max-w-5xl flex-1 overflow-y-auto ${
          compactQuick ? "space-y-3 p-3 sm:p-3.5" : "space-y-4 p-3 @min-[480px]/detail:p-5 @min-[800px]/detail:p-6"
        }`}
      >
        {/* 卡片详情信息 */}
        {cipher.card &&
          (cipher.card.cardholderName ||
            cipher.card.brand ||
            cipher.card.number ||
            cipher.card.expMonth ||
            cipher.card.expYear ||
            cipher.card.code) && (
            <section className="overflow-hidden rounded-xl border border-border bg-surface divide-y divide-border/70">
              <div className="flex items-center gap-1.5 px-4 py-2.5 text-xs font-medium text-fg">
                <CreditCard className="h-3.5 w-3.5 text-primary" />
                卡片信息
              </div>

              {cipher.card.cardholderName && (
                <div className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-medium text-fg-subtle">持卡人姓名</div>
                    <div className="mt-0.5 truncate text-sm text-fg select-text">
                      {cipher.card.cardholderName}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() =>
                      triggerCopy("card-holder", cipher.card!.cardholderName!, "持卡人姓名", false)
                    }
                  >
                    {copiedKey === "card-holder" ? (
                      <Check className="h-3.5 w-3.5 text-success" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    复制
                  </Button>
                </div>
              )}

              {cipher.card.brand && (
                <div className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-medium text-fg-subtle">发卡组织 / 品牌</div>
                    <div className="mt-0.5 truncate text-sm text-fg select-text">
                      {cipher.card.brand}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => triggerCopy("card-brand", cipher.card!.brand!, "发卡品牌", false)}
                  >
                    {copiedKey === "card-brand" ? (
                      <Check className="h-3.5 w-3.5 text-success" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    复制
                  </Button>
                </div>
              )}

              {cipher.card.number && (
                <div className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-medium text-fg-subtle">卡号</div>
                    <div className="mt-0.5 break-all font-mono text-sm text-fg select-text">
                      {revealedSecrets["card-number"]
                        ? cipher.card.number
                        : maskCardNumber(cipher.card.number)}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={revealedSecrets["card-number"] ? "隐藏卡号" : "显示卡号"}
                      onClick={() =>
                        setRevealedSecrets((prev) => ({
                          ...prev,
                          "card-number": !prev["card-number"],
                        }))
                      }
                    >
                      {revealedSecrets["card-number"] ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() =>
                        triggerCopy(
                          "card-number",
                          cipher.card!.number!.replace(/\s+/g, ""),
                          "卡号",
                          true,
                        )
                      }
                    >
                      {copiedKey === "card-number" ? (
                        <Check className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      安全复制
                    </Button>
                  </div>
                </div>
              )}

              {formatCardExpiry(cipher.card.expMonth, cipher.card.expYear) && (() => {
                const { shortValue, fullValue } = buildCardExpiryCopyTargets(
                  cipher.card!.expMonth,
                  cipher.card!.expYear,
                );
                return (
                  <div className="flex items-center justify-between gap-3 px-4 py-3">
                    <div className="min-w-0 flex-1">
                      <div className="text-[11px] font-medium text-fg-subtle">有效期</div>
                      <div className="mt-0.5 font-mono text-sm text-fg select-text">
                        {formatCardExpiry(cipher.card!.expMonth, cipher.card!.expYear)}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      <Button
                        variant="ghost"
                        size="sm"
                        title={`复制 ${shortValue}`}
                        onClick={() =>
                          triggerCopy("card-exp-short", shortValue, `有效期 (${shortValue})`, false)
                        }
                      >
                        {copiedKey === "card-exp-short" ? (
                          <Check className="h-3.5 w-3.5 text-success" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                        复制 {shortValue}
                      </Button>
                      {fullValue && (
                        <Button
                          variant="ghost"
                          size="sm"
                          title={`复制完整格式 ${fullValue}`}
                          className="text-fg-muted"
                          onClick={() =>
                            triggerCopy("card-exp-full", fullValue, `有效期 (${fullValue})`, false)
                          }
                        >
                          {copiedKey === "card-exp-full" ? (
                            <Check className="h-3.5 w-3.5 text-success" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {fullValue}
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })()}

              {cipher.card.code && (
                <div className="flex items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="text-[11px] font-medium text-fg-subtle">安全码（CVV / CVC）</div>
                    <div className="mt-0.5 font-mono text-sm text-fg select-text">
                      {revealedSecrets["card-code"] ? cipher.card.code : "•••"}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={revealedSecrets["card-code"] ? "隐藏安全码" : "显示安全码"}
                      onClick={() =>
                        setRevealedSecrets((prev) => ({
                          ...prev,
                          "card-code": !prev["card-code"],
                        }))
                      }
                    >
                      {revealedSecrets["card-code"] ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => triggerCopy("card-code", cipher.card!.code!, "安全码", true)}
                    >
                      {copiedKey === "card-code" ? (
                        <Check className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      安全复制
                    </Button>
                  </div>
                </div>
              )}
            </section>
          )}

        {/* 身份详情信息 */}
        {cipher.identity &&
          (() => {
            const id = cipher.identity;
            const fullName = formatFullIdentityName(id);
            const fullAddress = formatFullIdentityAddress(id);
            const basicRows = [
              fullName ? { key: "id-name", label: "姓名", value: fullName, secret: false } : null,
              id.company ? { key: "id-company", label: "公司", value: id.company, secret: false } : null,
              id.username ? { key: "id-username", label: "用户名", value: id.username, secret: false } : null,
              id.email ? { key: "id-email", label: "邮箱", value: id.email, secret: false } : null,
              id.phone ? { key: "id-phone", label: "电话", value: id.phone, secret: false } : null,
              id.ssn ? { key: "id-ssn", label: "身份证 / 社保号", value: id.ssn, secret: true } : null,
              id.passportNumber
                ? { key: "id-passport", label: "护照号", value: id.passportNumber, secret: true }
                : null,
              id.licenseNumber
                ? { key: "id-license", label: "驾照号", value: id.licenseNumber, secret: true }
                : null,
            ].filter(
              (r): r is { key: string; label: string; value: string; secret: boolean } => r !== null,
            );

            if (basicRows.length === 0 && !fullAddress) return null;

            return (
              <section className="overflow-hidden rounded-xl border border-border bg-surface divide-y divide-border/70">
                <div className="flex items-center gap-1.5 px-4 py-2.5 text-xs font-medium text-fg">
                  <User className="h-3.5 w-3.5 text-primary" />
                  身份资料
                </div>

                {basicRows.map((row) => {
                  const visible = !row.secret || Boolean(revealedSecrets[row.key]);
                  return (
                    <div key={row.key} className="flex items-center justify-between gap-3 px-4 py-3">
                      <div className="min-w-0 flex-1">
                        <div className="text-[11px] font-medium text-fg-subtle">{row.label}</div>
                        <div className="mt-0.5 break-all font-mono text-sm text-fg select-text">
                          {visible ? row.value : "••••••••••••"}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        {row.secret && (
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={visible ? `隐藏${row.label}` : `显示${row.label}`}
                            onClick={() =>
                              setRevealedSecrets((prev) => ({
                                ...prev,
                                [row.key]: !prev[row.key],
                              }))
                            }
                          >
                            {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                          </Button>
                        )}
                        <Button
                          variant={row.secret ? "secondary" : "ghost"}
                          size="sm"
                          onClick={() => triggerCopy(row.key, row.value, row.label, row.secret)}
                        >
                          {copiedKey === row.key ? (
                            <Check className="h-3.5 w-3.5 text-success" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {row.secret ? "安全复制" : "复制"}
                        </Button>
                      </div>
                    </div>
                  );
                })}

                {fullAddress && (
                  <div className="flex items-start justify-between gap-3 px-4 py-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1 text-[11px] font-medium text-fg-subtle">
                        <MapPin className="h-3 w-3" />
                        联系地址
                      </div>
                      <div className="mt-1 space-y-0.5 text-sm text-fg select-text">
                        {(id.country || id.state || id.city) && (
                          <div>
                            {[id.country, id.state, id.city].filter(Boolean).join(" · ")}
                          </div>
                        )}
                        {id.address1 && <div>{id.address1}</div>}
                        {id.address2 && <div>{id.address2}</div>}
                        {id.address3 && <div>{id.address3}</div>}
                        {id.postalCode && (
                          <div className="font-mono text-xs text-fg-muted">
                            邮编：{id.postalCode}
                          </div>
                        )}
                      </div>
                    </div>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => triggerCopy("id-address", fullAddress, "联系地址", false)}
                    >
                      {copiedKey === "id-address" ? (
                        <Check className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      复制地址
                    </Button>
                  </div>
                )}
              </section>
            );
          })()}

        {/* 账号与密码 + 动态 TOTP 验证码（宽屏并排双栏） */}
        {(cipher.username || cipher.password || Boolean(cipher.totpSecret)) && (
          <div
            className={`grid grid-cols-1 gap-4 items-stretch ${
              (cipher.username || cipher.password) && Boolean(cipher.totpSecret) ? "@min-[740px]/detail:grid-cols-12" : ""
            }`}
          >
            {(cipher.username || cipher.password) && (
              <section
                className={`${
                  cipher.totpSecret ? "@min-[740px]/detail:col-span-7" : ""
                } overflow-hidden rounded-xl border border-border bg-surface divide-y divide-border/70`}
              >
            {cipher.username && (
              <div className="flex items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="text-[11px] font-medium text-fg-subtle">用户名 / 账号</div>
                  <div className="mt-0.5 truncate font-mono text-sm text-fg select-text">
                    {cipher.username}
                  </div>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => triggerCopy("username", cipher.username!, "用户名", false)}
                >
                  {copiedKey === "username" ? (
                    <Check className="h-3.5 w-3.5 text-success" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  复制
                </Button>
              </div>
            )}

            {cipher.password && (
              <div className="flex items-center justify-between gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="text-[11px] font-medium text-fg-subtle">密码</div>
                  <div className="mt-0.5 break-all font-mono text-sm text-fg select-text">
                    {showPassword ? cipher.password : "••••••••••••••••"}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={showPassword ? "隐藏密码" : "显示密码"}
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => triggerCopy("password", cipher.password!, "密码", true)}
                  >
                    {copiedKey === "password" ? (
                      <Check className="h-3.5 w-3.5 text-success" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    安全复制
                  </Button>
                </div>
              </div>
            )}
          </section>
        )}

        {/* 动态 TOTP 验证码卡片（独立局部刷新组件） */}
        {cipher.totpSecret && (
          <TotpCard
            cipherId={cipher.id}
            totpSecret={cipher.totpSecret}
            pairedWithCreds={Boolean(cipher.username || cipher.password)}
            onCopy={onCopy}
          />
        )}
          </div>
        )}

        {/* 通行密钥与桌面自动填充规则（宽屏并排双栏） */}
        {(cipher.passkeys.length > 0 || canQuickEditRules || cipher.desktopRules.length > 0) && (
          <div
            className={`grid grid-cols-1 gap-4 items-stretch ${
              cipher.passkeys.length > 0 && (canQuickEditRules || cipher.desktopRules.length > 0)
                ? "@min-[740px]/detail:grid-cols-2"
                : ""
            }`}
          >
        {/* 通行密钥（Passkey）卡片 */}
        {cipher.passkeys.length > 0 && (
          <section className="overflow-hidden rounded-xl border border-border bg-surface">
            <div className="flex items-center justify-between border-b border-border/70 px-4 py-2.5">
              <div className="flex items-center gap-1.5 text-xs font-medium text-fg">
                <Fingerprint className="h-3.5 w-3.5 text-success" />
                通行密钥（Passkey）
              </div>
              <Badge variant="success">Bitwarden 原生格式</Badge>
            </div>
            <div className="divide-y divide-border/70">
              {cipher.passkeys.map((pk, idx) => {
                const testRes = pkTestResults[pk.credentialId];
                const testing = pkTestingId === pk.credentialId;
                return (
                  <div key={`${pk.credentialId}-${idx}`} className="px-4 py-2.5 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-medium text-fg">
                          {pk.rpName || pk.rpId}
                          {pk.rpName && pk.rpId ? (
                            <span className="ml-1.5 font-normal text-fg-subtle">({pk.rpId})</span>
                          ) : null}
                        </div>
                        <div className="mt-0.5 text-fg-muted">
                          账号：{pk.userName || pk.userDisplayName || "未指定"}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={testing || pkDeletingId === pk.credentialId}
                          onClick={() => void handleSelfTestPasskey(pk.credentialId)}
                          title="离线测试解封该通行密钥私钥并执行一次 W3C WebAuthn ES256 签名验签（不修改云端）"
                          className="h-7 px-2 text-[11px]"
                        >
                          {testing ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Fingerprint className="h-3 w-3" />
                          )}
                          验证签名
                        </Button>
                        {pkConfirmDeleteId === pk.credentialId ? (
                          <Button
                            type="button"
                            variant="danger"
                            size="sm"
                            disabled={pkDeletingId === pk.credentialId}
                            onClick={() => void handleDeletePasskey(pk.credentialId)}
                            className="h-7 px-2 text-[11px]"
                          >
                            {pkDeletingId === pk.credentialId ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <Trash2 className="h-3 w-3" />
                            )}
                            确认移除
                          </Button>
                        ) : (
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            disabled={testing || pkDeletingId !== null}
                            onClick={() => setPkConfirmDeleteId(pk.credentialId)}
                            title="仅从该条目中移除此通行密钥并同步到云端（不影响账号密码）"
                            className="h-7 px-2 text-[11px] text-fg-muted hover:text-danger"
                          >
                            <Trash2 className="h-3 w-3" />
                            移除
                          </Button>
                        )}
                      </div>
                    </div>
                    {testRes && (
                      <div
                        className={`rounded-md px-2.5 py-1 text-[11px] ${
                          testRes.ok
                            ? "bg-success-soft text-success"
                            : "bg-danger-soft text-danger"
                        }`}
                      >
                        {testRes.ok ? "✓ " : "✗ "}
                        {testRes.text}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>
        )}

        {/* 桌面自动填充规则（支持详情页直接拖拽识窗或输入添加，无需先点编辑） */}
        {(canQuickEditRules || cipher.desktopRules.length > 0) && (
          <section className="overflow-hidden rounded-xl border border-border bg-surface">
            <div className="flex items-center justify-between gap-2 border-b border-border/70 px-4 py-2.5">
              <div
                className="flex min-w-0 items-center gap-1.5 text-xs font-medium text-fg"
                title="桌面自动填充规则会随密码库加密同步"
              >
                <Monitor className="h-3.5 w-3.5 shrink-0 text-primary" />
                <span className="truncate">桌面自动填充规则</span>
              </div>
              {canQuickEditRules && (
                <div className="flex shrink-0 items-center gap-1.5">
                  <button
                    type="button"
                    disabled={ruleSaving}
                    onPointerDown={() => void startDetailDragProbe()}
                    className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium select-none transition-colors disabled:opacity-50 ${
                      draggingProbe
                        ? "border-primary bg-primary text-primary-fg cursor-crosshair"
                        : "border-primary/40 bg-primary-soft text-primary hover:bg-primary/15 cursor-grab"
                    }`}
                  >
                    {ruleSaving ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <Crosshair className="h-3 w-3" />
                    )}
                    {draggingProbe ? "拖到目标窗口..." : "准星识窗"}
                  </button>
                  <button
                    type="button"
                    disabled={ruleSaving}
                    onClick={openAddRuleModal}
                    className="inline-flex items-center gap-1 rounded-lg border border-border bg-surface px-2 py-1 text-[11px] font-medium text-fg-muted hover:bg-surface-muted hover:text-fg transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <Plus className="h-3 w-3" />
                    添加
                  </button>
                </div>
              )}
            </div>

            {/* 拖到浏览器窗口后的 1 键直存选择栏 */}
            {probedBrowserChoice && (
              <div className="border-b border-primary/20 bg-primary-soft/50 px-4 py-2.5 text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-fg">
                    已捕获浏览器（{probedBrowserChoice.exeName}）
                  </span>
                  <button
                    type="button"
                    onClick={() => setProbedBrowserChoice(null)}
                    className="rounded p-0.5 text-fg-subtle hover:text-fg cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
                <div className="truncate font-mono text-[11px] text-fg-muted">
                  {probedBrowserChoice.browserUrl || probedBrowserChoice.title}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {probedBrowserChoice.browserUrl && (
                    <Button
                      size="sm"
                      disabled={ruleSaving}
                      onClick={() => {
                        const url = probedBrowserChoice.browserUrl!;
                        const isPortUrl = hasExplicitPort(url);
                        void saveAddedUri(
                          url,
                          isPortUrl
                            ? "已保存网页地址并自动启用「域（含端口）」精确匹配"
                            : "已保存网页地址并同步到云端（支持精确域名匹配）",
                          isPortUrl ? 1 : null,
                        );
                      }}
                    >
                      {hasExplicitPort(probedBrowserChoice.browserUrl)
                        ? "保存为网页地址（域 · 含端口）"
                        : "保存为网页地址（推荐）"}
                    </Button>
                  )}
                  {probedBrowserChoice.title && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={ruleSaving}
                      onClick={() =>
                        void saveAddedUri(
                          `litewarden://win/${encodeRuleSegment(probedBrowserChoice.title)}?field=title`,
                          "已保存浏览器窗口标题规则并同步到云端",
                        )
                      }
                    >
                      保存为窗口标题规则
                    </Button>
                  )}
                </div>
              </div>
            )}

            {/* 已绑定的桌面规则列表 */}
            {cipher.desktopRules.length > 0 && (
              <div className="divide-y divide-border/70">
                {cipher.desktopRules.map((rule, idx) => {
                  const rawUri = rawDesktopRuleUris[idx];
                  return (
                    <div
                      key={`${rule.value}-${idx}`}
                      className="flex items-center justify-between gap-2 px-4 py-2.5 text-xs"
                    >
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <Badge variant="primary">{rule.platform.toUpperCase()}</Badge>
                        <span className="break-all font-mono text-fg">{rule.value}</span>
                        <Badge>{rule.field}</Badge>
                        {rule.isRegex && <Badge variant="amber">正则</Badge>}
                        {rule.sequence && <Badge variant="success">专属序列</Badge>}
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Badge className="text-[10px]">从不</Badge>
                        {canQuickEditRules && rawUri && (() => {
                          const isConfirming = confirmDeleteRuleUri === rawUri;
                          return (
                            <>
                              <button
                                type="button"
                                disabled={ruleSaving}
                                title="编辑该桌面规则"
                                onClick={() => openEditRuleModal(rawUri)}
                                className="rounded p-1 text-fg-subtle hover:bg-surface-hover hover:text-fg cursor-pointer disabled:opacity-40"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                disabled={ruleSaving}
                                title={isConfirming ? "再次点击确认删除" : "移除该桌面规则并同步"}
                                onClick={() => handleRuleDeleteClick(rawUri)}
                                className={`rounded p-1 transition-colors cursor-pointer disabled:opacity-40 ${
                                  isConfirming
                                    ? "bg-danger text-white shadow-xs"
                                    : "text-fg-subtle hover:bg-surface-hover hover:text-danger"
                                }`}
                              >
                                {isConfirming ? (
                                  <Check className="h-3.5 w-3.5" />
                                ) : (
                                  <X className="h-3.5 w-3.5" />
                                )}
                              </button>
                            </>
                          );
                        })()}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {ruleError && (
              <div className="border-t border-danger/20 bg-danger-soft px-4 py-2 text-[11px] text-danger">
                {ruleError}
              </div>
            )}
          </section>
        )}
          </div>
        )}

        <DesktopRuleModal
          open={ruleModalOpen}
          saving={ruleSaving}
          initialTarget={modalInitialTarget}
          initialRuleUri={editingRuleUri}
          onSaveRuleUri={async (ruleUri) => {
            if (editingRuleUri) {
              await replaceDesktopRuleUri(editingRuleUri, ruleUri);
            } else {
              await saveAddedUri(ruleUri, "已添加桌面规则并加密同步到云端", 5);
            }
          }}
          onSaveWebUri={async (webUrl, useHostPortMatch) => {
            await saveAddedUri(
              webUrl,
              useHostPortMatch
                ? "已保存网页地址并自动启用「域（含端口）」精确匹配"
                : "已保存网页地址并同步到云端",
              useHostPortMatch ? 1 : null,
            );
          }}
          onClose={() => {
            setRuleModalOpen(false);
            setModalInitialTarget(null);
            setEditingRuleUri(null);
          }}
        />

        {cipher.cipherType===1 && cipher.revisionDate && !cipher.organizationId && !cipher.deleted && (
          <section className="rounded-xl border border-border bg-surface p-3 text-xs">
            <button type="button" className="flex w-full justify-between text-fg-muted hover:text-primary"
              aria-expanded={historyId===cipher.id}
              onClick={()=>setHistoryId(historyId===cipher.id?null:cipher.id)}>
              密码历史<span>{historyId===cipher.id?"收起":"查看"}</span>
            </button>
            {historyId===cipher.id && <HistoryList key={cipher.id+cipher.revisionDate} c={cipher}/>}
          </section>
        )}

        {/* 关联的 URI（去冗余嵌套卡片，清爽分割线 + 主域名高亮） */}
        {webUris.length > 0 && (
          <section className="overflow-hidden rounded-xl border border-border bg-surface">
            <div className="flex items-center justify-between border-b border-border/70 px-4 py-2.5">
              <div className="flex items-center gap-1.5 text-xs font-medium text-fg">
                <Globe className="h-3.5 w-3.5 text-primary" />
                关联的 URI
              </div>
              <span className="text-[11px] text-fg-subtle">{webUris.length} 项</span>
            </div>
            <div className="divide-y divide-border/70">
              {(expandUris ? webUris : webUris.slice(0, 2)).map((entry, idx) => {
                const u = entry.uri;
                const canOpen = isOpenableWebUrl(u);
                const isMobile = isMobileAppUri(u);
                const matchLabel = getUriMatchLabel(entry.matchType);
                return (
                  <div
                    key={`${u}-${idx}`}
                    className="group flex items-center justify-between gap-2 px-4 py-2.5 transition-colors hover:bg-surface-muted/40"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5" title={u}>
                      {isMobile ? (
                        <Smartphone className="h-3.5 w-3.5 shrink-0 text-fg-subtle" />
                      ) : (
                        <Globe className="h-3.5 w-3.5 shrink-0 text-fg-subtle" />
                      )}
                      <FormattedUriText uri={u} />
                      {matchLabel && (
                        <Badge
                          variant={entry.matchType === 1 ? "primary" : "default"}
                          className="shrink-0 px-1.5 py-0 text-[10px]"
                        >
                          {matchLabel}
                        </Badge>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-0.5">
                      {canOpen && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-fg-muted hover:text-fg"
                          title="在默认浏览器中打开"
                          onClick={() => void openInBrowser(u)}
                        >
                          <ExternalLink className="h-3.5 w-3.5" />
                        </Button>
                      )}
                      {!isMobile && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-fg-muted hover:text-fg"
                          title="显示为二维码"
                          onClick={() => void showQrFor("关联地址", u)}
                        >
                          <QrCode className="h-3.5 w-3.5" />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-fg-muted hover:text-fg"
                        title="复制 URL"
                        onClick={() => triggerCopy(`uri-${idx}`, u, "网址", false)}
                      >
                        {copiedKey === `uri-${idx}` ? (
                          <Check className="h-3.5 w-3.5 text-success" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
            {webUris.length > 2 && (
              <button
                type="button"
                onClick={() => setExpandUris((v) => !v)}
                className="w-full border-t border-border/70 bg-surface-muted/30 py-2 text-center text-[11px] font-medium text-primary hover:bg-surface-muted/60 cursor-pointer"
              >
                {expandUris ? "收起多余 URI" : `展开其余 ${webUris.length - 2} 项 URI`}
              </button>
            )}
            {openUrlErr && (
              <div className="border-t border-danger/20 bg-danger-soft px-4 py-1.5 text-[11px] text-danger">
                {openUrlErr}
              </div>
            )}
          </section>
        )}

        {/* 自定义字段 */}
        {cipher.fields.length > 0 && (
          <section className="overflow-hidden rounded-xl border border-border bg-surface">
            <div className="border-b border-border/70 px-4 py-2.5 text-xs font-medium text-fg">
              自定义字段
            </div>
            <div className="divide-y divide-border/70">
              {cipher.fields.map((field, idx) => (
                <div
                  key={`${field.name}-${idx}`}
                  className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="text-fg-subtle">{field.name || "未命名字段"}</div>
                    <div className="mt-0.5 break-all font-mono text-fg">
                      {field.fieldType === 1 ? "••••••••" : field.value}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-7 w-7 text-fg-muted hover:text-fg"
                    onClick={() =>
                      triggerCopy(
                        `field-${idx}`,
                        field.value,
                        field.name || "字段值",
                        field.fieldType === 1,
                      )
                    }
                  >
                    {copiedKey === `field-${idx}` ? (
                      <Check className="h-3.5 w-3.5 text-success" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                  </Button>
                </div>
              ))}
            </div>
          </section>
        )}

        {/* 备注 */}
        {cipher.notes && (
          <section className="rounded-xl border border-border bg-surface px-4 py-3">
            <div className="mb-1.5 text-[11px] font-medium text-fg-subtle">备注</div>
            <pre className="whitespace-pre-wrap break-words font-sans text-sm leading-relaxed text-fg select-text">
              {cipher.notes}
            </pre>
          </section>
        )}

        {/* 底部归属与时间戳元信息（仅主界面展示，快捷弹窗隐藏以保持紧凑） */}
        {!compactQuick && (
          <footer className="space-y-1 pt-4 pb-3 text-center text-xs text-fg-subtle">
            {(accountEmail || serverUrl) && (
              <div className="pb-0.5">
                保存到{" "}
                <span className="font-medium text-fg-muted">
                  {accountEmail}
                  {accountEmail && serverUrl ? " · " : ""}
                  {formatServerHost(serverUrl)}
                </span>
              </div>
            )}
            {formatZhDateTime(cipher.creationDate) && (
              <div>创建于 {formatZhDateTime(cipher.creationDate)}</div>
            )}
            {formatZhDateTime(cipher.revisionDate) && (
              <div>最后修改于 {formatZhDateTime(cipher.revisionDate)}</div>
            )}
            {formatZhDateTime(cipher.passwordRevisionDate) && (
              <div>密码修改于 {formatZhDateTime(cipher.passwordRevisionDate)}</div>
            )}
          </footer>
        )}
      </div>

      {/* 二维码预览弹窗 */}
      {qrModal && (
        <div
          role="dialog"
          aria-modal="true"
          onClick={() => setQrModal(null)}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-xs"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-xs rounded-2xl border border-border-strong bg-surface p-5 text-center shadow-2xl space-y-3"
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-fg">{qrModal.label}二维码</span>
              <button
                type="button"
                aria-label="关闭二维码弹窗"
                onClick={() => setQrModal(null)}
                className="rounded-md p-1 text-fg-subtle hover:bg-surface-hover hover:text-fg cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mx-auto inline-flex rounded-xl bg-white p-3 shadow-xs">
              <img src={qrModal.dataUrl} alt="二维码" className="h-52 w-52 object-contain" />
            </div>
            <div className="break-all rounded-lg bg-surface-muted/60 px-2.5 py-1.5 font-mono text-[11px] text-fg-muted">
              {qrModal.text}
            </div>
            <div className="flex items-center justify-center gap-2 pt-1">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void triggerCopy("qr-modal", qrModal.text, "网址", false)}
              >
                <Copy className="h-3.5 w-3.5" />
                复制 URL
              </Button>
              {isOpenableWebUrl(qrModal.text) && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void openInBrowser(qrModal.text)}
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  打开浏览器
                </Button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
