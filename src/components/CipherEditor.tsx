import { databaseType, databaseKeys, engines, isDatabase, readDatabase, databaseFields, isSecret } from "@/lib/databaseEntry";
import { IdentityEditor } from "./IdentityEditor";
import { readProfile, writeProfile } from "@/lib/identity";
import { useCallback, useEffect, useId, useRef, useState, type ClipboardEvent, type FormEvent } from "react";
import {
  ArrowLeft,
  Check,
  ClipboardPaste,
  Copy,
  CreditCard,
  Crosshair,
  Eye,
  EyeOff,
  Database,
  FileText,
  Fingerprint,
  Globe,
  ImagePlus,
  KeyRound,
  Link2,
  Type,
  Loader2,
  Lock,
  Mail,
  Monitor,
  Plus,
  Save,
  ScanLine,
  ChevronDown,
  Smartphone,
  SlidersHorizontal,
  Star,
  Trash2,
  User,
  Wand2,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, SecretInput } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { DesktopRuleModal } from "@/components/DesktopRuleModal";
import { loadSavedPrefs } from "@/components/GeneratorView";
import { InlineGeneratorModal } from "@/components/InlineGeneratorModal";
import {
  api,
  hasExplicitPort,
  isMobileAppUri,
  URI_MATCH_OPTIONS,
  type CipherWriteInput,
  type TotpCode,
  type VaultCard,
  type VaultCipher,
  type VaultField,
  type VaultFolder,
  type VaultUri,
} from "@/lib/tauri";

import { CARD_BRANDS, cardBrandLabel } from "@/lib/card";

function CardExpiry({ month, year, onMonth, onYear }: {
  month: string;
  year: string;
  onMonth: (value: string) => void;
  onYear: (value: string) => void;
}) {
  const monthInput = useRef<HTMLInputElement>(null);
  const yearInput = useRef<HTMLInputElement>(null);
  const style = "h-full bg-transparent text-center tabular-nums outline-none placeholder:text-fg-subtle";
  return (
    <fieldset className="min-w-0 space-y-1">
      <legend className="font-medium text-fg-muted">有效期</legend>
      <div className="flex h-9 cursor-text items-center gap-1 rounded-lg border border-border bg-surface px-2 text-sm focus-within:ring-2 focus-within:ring-primary/60"
        onClick={e => { if (e.target === e.currentTarget) (month ? yearInput : monthInput).current?.focus(); }}
        onPaste={e => {
          const parts = e.clipboardData.getData("text").trim().match(/^(0?[1-9]|1[0-2])\s*\/?\s*([0-9]{4})$/);
          if (!parts) return;
          e.preventDefault();
          onMonth(parts[1].padStart(2, "0"));
          onYear(parts[2]);
          yearInput.current?.focus();
        }}>
        <input ref={monthInput} aria-label="到期月份" className={style + " w-6"} inputMode="numeric"
          placeholder="--" maxLength={2} autoComplete="off" value={month}
          pattern="0?[1-9]|1[0-2]" title="月份请输入 01–12"
          onFocus={e => e.target.select()}
          onChange={e => {
            const next = e.target.value.replace(/[^0-9]/g, "");
            onMonth(next);
            if (next.length === 2 && +next >= 1 && +next <= 12) yearInput.current?.focus();
          }}
          onBlur={e => {
            if (/^[1-9]$/.test(e.target.value)) onMonth("0" + e.target.value);
          }} />
        <span aria-hidden className="pointer-events-none text-fg-muted">/</span>
        <input ref={yearInput} aria-label="到期年份" className={style + " w-11"} inputMode="numeric"
          placeholder="----" maxLength={4} autoComplete="off" value={year}
          onFocus={e => e.target.select()}
          onChange={e => onYear(e.target.value.replace(/[^0-9]/g, ""))}
          onKeyDown={e => {
            if (e.key === "Backspace" && !year) {
              e.preventDefault();
              monthInput.current?.focus();
            }
          }} />
      </div>
    </fieldset>
  );
}

/** 保留空格、竖线、中文等人类可读字符，仅转义会破坏 URI 路径与查询串结构的保留字符 */
function encodeRuleSegment(value: string): string {
  return value
    .replace(/%/g, "%25")
    .replace(/\//g, "%2F")
    .replace(/\?/g, "%3F")
    .replace(/#/g, "%23")
    .replace(/&/g, "%26");
}

function targetLabel(uri: string) {
  if (!uri) return "";
  try {
    const url = new URL(uri);
    return url.protocol === "litewarden:" ? decodeURIComponent(url.pathname.slice(1)) : url.host;
  } catch {
    return "";
  }
}

interface CipherEditorProps {
  mode: "create" | "edit";
  initialCipher?: VaultCipher | null;
  initialName?: string;
  initialUsername?: string;
  signupAccounts?: [string, string] | null;
  initialPassword?: string;
  initialUris?: string[];
  /** 仅快捷新增传入。空字符串表示暂时没有可关联的外部窗口。 */
  quickTargetUri?: string;
  defaultCipherType?: number;
  defaultFolderId?: string | null;
  folders: VaultFolder[];
  onSaved: (cipherId: string, snapshot: import("@/lib/tauri").VaultSnapshot, message: string) => void;
  onCancel: () => void;
  onBack?: () => void;
  active?: boolean;
}

export function CipherEditor({
  mode,
  initialCipher,
  initialName,
  initialUsername,
  signupAccounts,
  initialPassword,
  initialUris,
  quickTargetUri,
  defaultCipherType = 1,
  defaultFolderId = null,
  folders,
  onSaved,
  onCancel,
  onBack,
  active = true,
}: CipherEditorProps) {
  const isEdit = mode === "edit" && !!initialCipher;
  const openedRevision = useRef(initialCipher?.revisionDate);

  const [cipherType, setCipherType] = useState<number>(
    isEdit ? (isDatabase(initialCipher) ? databaseType : initialCipher.cipherType) : defaultCipherType,
  );
  const [name, setName] = useState(isEdit ? initialCipher.name : initialName ?? "");
  const [folderId, setFolderId] = useState<string>(
    isEdit ? initialCipher.folderId ?? "" : defaultFolderId ?? "",
  );
  const [favorite, setFavorite] = useState(isEdit ? initialCipher.favorite : false);
  const [username, setUsername] = useState(
    isEdit ? initialCipher.username ?? "" : initialUsername ?? "",
  );
  const [password, setPassword] = useState(
    isEdit ? initialCipher.password ?? "" : initialPassword ?? "",
  );
  const [showPassword, setShowPassword] = useState(false);
  const [generatorTarget, setGeneratorTarget] = useState<"username" | "password" | null>(null);
  const [usernameGenBusy, setUsernameGenBusy] = useState(false);
  const [usernameGenError, setUsernameGenError] = useState<string | null>(null);
  const [totpSecret, setTotpSecret] = useState(isEdit ? initialCipher.totpSecret ?? "" : "");
  const [qrBusy, setQrBusy] = useState(false);
  const [qrStatus, setQrStatus] = useState<string | null>(null);
  const [qrError, setQrError] = useState<string | null>(null);
  const [totpPreview, setTotpPreview] = useState<TotpCode | null>(null);
  const [totpPreviewError, setTotpPreviewError] = useState<string | null>(null);
  const [totpCopied, setTotpCopied] = useState(false);
  const totpInputId = useId();
  const qrFileInputRef = useRef<HTMLInputElement | null>(null);
  const [notes, setNotes] = useState(isEdit ? initialCipher.notes ?? "" : "");

  // 卡片字段（type = 3）
  const [cardholderName, setCardholderName] = useState(
    isEdit ? initialCipher.card?.cardholderName ?? "" : "",
  );
  const [cardBrand, setCardBrand] = useState(isEdit ? initialCipher.card?.brand ?? "" : "");
  const [cardNumber, setCardNumber] = useState(isEdit ? initialCipher.card?.number ?? "" : "");
  const [cardExpMonth, setCardExpMonth] = useState(
    isEdit ? initialCipher.card?.expMonth?.trim().replace(/^([1-9])$/, "0$1") ?? "" : "",
  );
  const [cardExpYear, setCardExpYear] = useState(isEdit ? initialCipher.card?.expYear ?? "" : "");
  const [cardCode, setCardCode] = useState(isEdit ? initialCipher.card?.code ?? "" : "");
  const [showCardNumber, setShowCardNumber] = useState(false);
  const [showCardCode, setShowCardCode] = useState(false);

  const [initialDatabase] = useState(() => isEdit && isDatabase(initialCipher) ? readDatabase(initialCipher.fields) : null);
  const [database, setDatabase] = useState<Record<string, string>>(initialDatabase?.data ?? {});
  const [initialProfile] = useState(() => isEdit && initialCipher.cipherType === 4
    ? readProfile(initialCipher.identity, initialCipher.fields)
    : { data: {}, custom: isEdit ? initialCipher.fields : [] });
  const [profile, setProfile] = useState(initialProfile.data);

  const initialUriEntries: VaultUri[] = isEdit
    ? initialCipher.uriEntries && initialCipher.uriEntries.length > 0
      ? initialCipher.uriEntries
      : initialCipher.uris.map((u) => ({ uri: u, matchType: null }))
    : (initialUris ?? []).map((u) => ({ uri: u, matchType: null }));

  const initialWebUris: VaultUri[] = initialUriEntries
    .filter(
      (e) =>
        !e.uri.startsWith("litewarden://") && !e.uri.startsWith("wardtype://"),
    )
    .map((e) => ({ uri: e.uri, matchType: e.matchType ?? null }));

  const initialDesktopRuleUris = isEdit
    ? initialCipher.uris.filter(
        (u) => u.startsWith("litewarden://") || u.startsWith("wardtype://"),
      )
    : (initialUris ?? []).filter(
        (u) => u.startsWith("litewarden://") || u.startsWith("wardtype://"),
      );

  const [webUris, setWebUris] = useState<VaultUri[]>(
    initialWebUris.length > 0 ? initialWebUris : [{ uri: "", matchType: null }],
  );
  const [desktopRuleUris, setDesktopRuleUris] = useState<string[]>(initialDesktopRuleUris);
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [draggingProbe, setDraggingProbe] = useState(false);
  const [probeHint, setProbeHint] = useState<string | null>(null);
  const [pendingTitleRule, setPendingTitleRule] = useState<string | null>(null);

  const addField = () => {
    setFields(prev => [...prev, { name: "", value: "", fieldType: 0 }]);
    requestAnimationFrame(() => lastFieldName.current?.focus());
  };
  const lastFieldName = useRef<HTMLInputElement>(null);
  const updateField = (index: number, change: Partial<VaultField>) =>
    setFields(prev => prev.map((row, i) => i === index ? { ...row, ...change } : row));
  const [fields, setFields] = useState<VaultField[]>(
    (initialDatabase?.custom ?? initialProfile.custom).map(f => ({ ...f })),
  );

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const quickCreate = !isEdit && quickTargetUri !== undefined;
  const [association, setAssociation] = useState({ uri: initialUris?.[0] ?? "", automatic: true });
  const discardDialog = useRef<HTMLDialogElement>(null);
  const dirty = quickCreate && (
    !!initialPassword ||
    name !== (initialName ?? "") || favorite || folderId !== "" || cipherType !== defaultCipherType ||
    username !== (initialUsername ?? "") || password !== (initialPassword ?? "") ||
    !!totpSecret || !!notes || Object.values(database).some(Boolean) || fields.length > 0 ||
    [cardholderName, cardBrand, cardNumber, cardExpMonth, cardExpYear, cardCode].some(Boolean) ||
    Object.keys(profile).length > 0 ||
    webUris.length !== Math.max(1, initialWebUris.length) ||
    webUris.some((row, i) => row.uri !== (initialWebUris[i]?.uri ?? "") || row.matchType != null) ||
    desktopRuleUris.length !== initialDesktopRuleUris.length ||
    desktopRuleUris.some((uri, i) => uri !== initialDesktopRuleUris[i])
  );

  const requestCancel = useCallback(() => {
    if (saving) return;
    if (dirty || (quickCreate && onBack)) discardDialog.current?.showModal();
    else onCancel();
  }, [dirty, quickCreate, onBack, onCancel, saving]);

  const requestBack = useCallback(() => {
    if (saving) return;
    if (onBack) onBack();
    else requestCancel();
  }, [onBack, requestCancel, saving]);

  useEffect(() => {
    if (!quickCreate || !active) return;
    const escape = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.isComposing || event.defaultPrevented ||
          discardDialog.current?.open || generatorTarget || ruleModalOpen || draggingProbe) return;
      event.preventDefault();
      if (!event.repeat) requestBack();
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [quickCreate, active, generatorTarget, ruleModalOpen, draggingProbe, requestBack]);

  const linked = webUris.some((r) => r.uri === association.uri) || desktopRuleUris.includes(association.uri)
    ? association.uri : "";
  const relink = () => {
    if (!quickTargetUri || linked === quickTargetUri) return;
    // 仅替换原来自动带入的那一条。用户已经改写或额外添加的地址和规则保留。
    const desktop = quickTargetUri.startsWith("litewarden://");
    const replace = association.automatic ? linked : "";
    const previous = replace ? webUris.findIndex((r) => r.uri === linked) : -1;
    const web = webUris.filter((_, i) => i !== previous);
    const rules = desktopRuleUris.filter((uri) => uri !== replace);
    const existing = desktop ? rules.includes(quickTargetUri) : web.some((r) => r.uri === quickTargetUri);
    if (!existing && desktop) {
      rules.unshift(quickTargetUri);
    } else if (!existing) {
      const row = {
        uri: quickTargetUri,
        matchType: webUris[previous]?.matchType ?? (hasExplicitPort(quickTargetUri) ? 1 : null),
      };
      if (web.length === 1 && !web[0].uri && web[0].matchType == null) web[0] = row;
      else web.unshift(row);
    }
    setWebUris(web.length ? web : [{ uri: "", matchType: null }]);
    setDesktopRuleUris(rules);
    setAssociation({ uri: quickTargetUri, automatic: !existing });
  };

  // 原生 Win32 跨窗口拖拽识窗：按住不放拖到任意桌面软件或浏览器窗口松手即可识别
  const startDragProbe = async () => {
    if (draggingProbe) return;
    setDraggingProbe(true);
    setProbeHint("按住左键拖到目标软件或浏览器网页窗口上松手（Esc 取消）...");
    setPendingTitleRule(null);
    try {
      const info = await api.waitForDragProbe();
      if (!info) {
        setProbeHint("未探测到外部窗口，请按住拖到目标软件或浏览器窗口内再松手");
        return;
      }

      if (info.isBrowser) {
        const titleRule = info.title
          ? `litewarden://win/${encodeRuleSegment(info.title)}?field=title`
          : null;

        if (info.browserUrl) {
          const autoHostMatch = hasExplicitPort(info.browserUrl) ? 1 : null;
          setWebUris((prev) => {
            const cleaned = prev.filter((item) => item.uri.trim() !== "");
            if (cleaned.some((item) => item.uri === info.browserUrl)) return prev;
            return [...cleaned, { uri: info.browserUrl!, matchType: autoHostMatch }];
          });
          setPendingTitleRule(titleRule);
          setProbeHint(
            autoHostMatch === 1
              ? `已捕获带端口地址「${info.browserUrl}」，已自动设为「域（含端口）」避免同 IP 串号；点击「保存并同步」生效。`
              : `已捕获浏览器（${info.exeName}）并自动添加网页地址「${info.browserUrl}」（域名匹配优先）；点击「保存并同步」生效。`,
          );
        } else if (titleRule) {
          setDesktopRuleUris((prev) => (prev.includes(titleRule) ? prev : [...prev, titleRule]));
          setProbeHint(
            `已捕获浏览器（${info.exeName}），不泛匹配整浏览器，已自动按「窗口标题」添加规则：${info.title}`,
          );
        } else {
          setProbeHint(`已捕获浏览器（${info.exeName}），但未读取到网址或标题，请手动填写网址`);
        }
        return;
      }

      if (info.exeName) {
        const ruleUri = `litewarden://win/${encodeRuleSegment(info.exeName)}?field=exe`;
        setDesktopRuleUris((prev) => (prev.includes(ruleUri) ? prev : [...prev, ruleUri]));
        setProbeHint(
          `已捕获桌面软件：${info.exeName}${info.productName ? `（${info.productName}）` : ""}，点击「保存并同步」即可加密同步到云端`,
        );
      } else if (info.title) {
        const ruleUri = `litewarden://win/${encodeRuleSegment(info.title)}?field=title`;
        setDesktopRuleUris((prev) => (prev.includes(ruleUri) ? prev : [...prev, ruleUri]));
        setProbeHint(`已按窗口标题添加规则：${info.title}`);
      }
    } catch {
      setProbeHint("探测窗口失败");
    } finally {
      setDraggingProbe(false);
    }
  };

  const handleGenerateStrongPassword = async () => {
    try {
      const prefs = loadSavedPrefs();
      const pwd = await api.generatePassword(prefs.password);
      setPassword(pwd);
      setShowPassword(true);
    } catch {
      // 忽略异常
    }
  };

  const handleQuickDdgEmail = async () => {
    setUsernameGenError(null);
    setUsernameGenBusy(true);
    try {
      const cfg = await api.duckduckgoGetConfig();
      if (!cfg.configured) {
        setGeneratorTarget("username");
        return;
      }
      const alias = await api.duckduckgoGenerateAlias();
      setUsername(alias);
    } catch (err) {
      setUsernameGenError(err instanceof Error ? err.message : String(err));
    } finally {
      setUsernameGenBusy(false);
    }
  };

  const applyScannedTotpPayload = (payload: string) => {
    setTotpSecret(payload);
    setQrError(null);
    setQrStatus("已识别并填入 TOTP 二维码密钥");
  };

  const decodeQrFromBlob = async (blob: Blob) => {
    setQrBusy(true);
    setQrError(null);
    setQrStatus(null);
    try {
      const bitmap = await createImageBitmap(blob);
      const maxDim = 2000;
      const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
      const width = Math.max(1, Math.round(bitmap.width * scale));
      const height = Math.max(1, Math.round(bitmap.height * scale));
      const canvas = document.createElement("canvas");
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        bitmap.close();
        throw new Error("无法创建画布上下文");
      }
      ctx.drawImage(bitmap, 0, 0, width, height);
      bitmap.close();

      const imgData = ctx.getImageData(0, 0, width, height).data;
      const luma = new Uint8Array(width * height);
      for (let i = 0, p = 0; i < luma.length; i += 1, p += 4) {
        // 透明像素按白底合成后再转灰度，避免透明 PNG 二维码变全黑
        const a = imgData[p + 3] / 255;
        const r = imgData[p] * a + 255 * (1 - a);
        const g = imgData[p + 1] * a + 255 * (1 - a);
        const b = imgData[p + 2] * a + 255 * (1 - a);
        luma[i] = Math.round(0.299 * r + 0.587 * g + 0.114 * b);
      }

      let binary = "";
      const chunkSize = 8192;
      for (let i = 0; i < luma.length; i += chunkSize) {
        binary += String.fromCharCode(...luma.subarray(i, i + chunkSize));
      }
      const payload = await api.decodeTotpQrLuma(width, height, btoa(binary));
      applyScannedTotpPayload(payload);
    } catch (err) {
      setQrError(typeof err === "string" ? err : err instanceof Error ? err.message : "二维码识别失败");
    } finally {
      setQrBusy(false);
    }
  };

  const handleScanScreenQr = async () => {
    setQrBusy(true);
    setQrError(null);
    setQrStatus(null);
    try {
      const payload = await api.scanScreenTotpQr();
      applyScannedTotpPayload(payload);
    } catch (err) {
      setQrError(typeof err === "string" ? err : err instanceof Error ? err.message : "截屏识别失败");
    } finally {
      setQrBusy(false);
    }
  };

  const handlePasteClipboardQr = async () => {
    setQrBusy(true);
    setQrError(null);
    setQrStatus(null);
    try {
      const payload = await api.readClipboardTotpQr();
      applyScannedTotpPayload(payload);
    } catch (err) {
      setQrError(
        typeof err === "string" ? err : err instanceof Error ? err.message : "读取剪贴板图片失败",
      );
    } finally {
      setQrBusy(false);
    }
  };

  useEffect(() => {
    const trimmed = totpSecret.trim();
    if (!trimmed) {
      setTotpPreview(null);
      setTotpPreviewError(null);
      return;
    }
    let cancelled = false;
    const refresh = async () => {
      try {
        const res = await api.getTotp(trimmed);
        if (!cancelled) {
          setTotpPreview(res);
          setTotpPreviewError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setTotpPreview(null);
          setTotpPreviewError(
            typeof err === "string" ? err : err instanceof Error ? err.message : "无效的 TOTP 密钥",
          );
        }
      }
    };
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [totpSecret]);

  const handleCopyTotpPreview = async () => {
    if (!totpPreview) return;
    try {
      await api.copySecret(totpPreview.code, true);
      setTotpCopied(true);
      window.setTimeout(() => setTotpCopied(false), 1500);
    } catch {
      // 忽略异常
    }
  };

  const handleTotpInputPaste = async (e: ClipboardEvent<HTMLInputElement>) => {
    if (qrBusy) return;
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of Array.from(items)) {
      if (item.type.startsWith("image/")) {
        e.preventDefault();
        const file = item.getAsFile();
        if (file) {
          await decodeQrFromBlob(file);
        }
        return;
      }
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (qrBusy) return;
    setError(null);
    if (!name.trim()) {
      setError("请填写条目名称");
      return;
    }

    const mergedUriEntries: VaultUri[] =
      cipherType === 1
        ? [
            ...webUris
              .map((item) => ({
                uri: item.uri.trim(),
                matchType: item.matchType ?? null,
              }))
              .filter((item) => Boolean(item.uri)),
            ...desktopRuleUris
              .map((u) => u.trim())
              .filter(Boolean)
              .map((uri) => ({ uri, matchType: 5 })),
          ]
        : [];
    const mergedUris = mergedUriEntries.map((item) => item.uri);

    const cardPayload: VaultCard | null =
      cipherType === 3
        ? {
            cardholderName: cardholderName.trim() || null,
            brand: cardBrand.trim() || null,
            number: cardNumber.trim() || null,
            expMonth: cardExpMonth.replace(/^0([1-9])$/, "$1") || null,
            expYear: cardExpYear.trim() || null,
            code: cardCode.trim() || null,
          }
        : null;

    if (cipherType === databaseType && database.端口 && (!/^[0-9]{1,5}$/.test(database.端口) || +database.端口 < 1 || +database.端口 > 65535)) {
      setError("端口请输入 1 到 65535 之间的整数");
      return;
    }
    const identityPayload = cipherType === 4 ? writeProfile(profile) : null;
    const payload: CipherWriteInput = {
      cipherType: cipherType === databaseType ? 2 : cipherType,
      folderId: folderId || null,
      name: name.trim(),
      favorite,
      username: cipherType === 1 ? username.trim() || null : null,
      password: cipherType === 1 ? password || null : null,
      totpSecret: cipherType === 1 ? totpSecret.trim() || null : null,
      notes: notes.trim() ? notes : null,
      uris: mergedUris,
      uriEntries: cipherType === 1 ? mergedUriEntries : null,
      fields: [...(cipherType === databaseType ? databaseFields(database) : []), ...fields, ...(identityPayload?.fields ?? []), ...(cipherType === 1 && signupAccounts?.includes(username.trim()) ? [{
        name: username.trim() === signupAccounts[0] ? "注册用户名" : "注册邮箱",
        value: signupAccounts[username.trim() === signupAccounts[0] ? 1 : 0], fieldType: 0,
      }] : [])]
        .map((f) => ({ ...f, name: f.name.trim() }))
        .filter((f) => f.name || f.value),
      card: cardPayload,
      identity: identityPayload?.identity ?? null,
    };

    setSaving(true);
    try {
      if (isEdit) {
        const snap = await api.updateCipher(initialCipher.id, payload, openedRevision.current);
        onSaved(initialCipher.id, snap, "已加密保存并同步到云端");
      } else {
        const res = await api.createCipher(payload);
        onSaved(res.cipherId, res.snapshot, "已新建条目并加密同步到云端");
      }
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="@container/editor flex h-full flex-col overflow-hidden">
      {quickCreate && (
        <div className="flex shrink-0 items-center gap-2 border-b border-border bg-surface-muted/40 px-3 py-1.5 text-xs">
          {cipherType === 1 ? (
            <>
              <Lock className="size-3.5 shrink-0 text-primary" />
              <span className="min-w-0 flex-1 truncate font-medium" title={targetLabel(linked)}>
                {linked ? `已锁定 · ${targetLabel(linked)}` :
                  webUris.some((r) => r.uri) || desktopRuleUris.length ? "已手动设置关联" : "未关联网站或应用"}
              </span>
              {quickTargetUri && quickTargetUri !== linked && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={saving || draggingProbe}
                  onClick={relink}
                  title={`关联到 ${targetLabel(quickTargetUri)}，保留其他字段`}
                  className="h-7 min-w-0 max-w-[48%] gap-1 px-2 text-primary"
                >
                  <Link2 className="size-3.5 shrink-0" />
                  <span className="truncate">
                    {quickTargetUri.startsWith("litewarden://") ? "关联当前应用" : "关联当前网站"}
                    <span className="hidden @min-[520px]/editor:inline"> · {targetLabel(quickTargetUri)}</span>
                  </span>
                </Button>
              )}
            </>
          ) : <span className="flex-1 text-fg-muted">新建条目</span>}
          <Button size="sm" variant="ghost" disabled={saving} onClick={requestBack} className="h-7 shrink-0 gap-1 px-2">
            <ArrowLeft className="size-3.5" />返回
          </Button>
          <dialog
            ref={discardDialog}
            aria-labelledby="discard-title"
            className="m-auto w-[min(340px,90vw)] rounded-xl border border-border bg-surface p-5 text-fg shadow-xl backdrop:bg-black/40"
          >
            <h3 id="discard-title" className="text-sm font-semibold">放弃这份草稿？</h3>
            <p className="mt-2 leading-5 text-fg-muted">放弃后无法恢复。{onBack ? "临时离开请点返回，填写内容会保留，可继续编辑。" : "临时离开可以直接隐藏浮窗，下次打开继续填写。"}</p>
            <div className="mt-4 flex justify-end gap-2">
              <Button size="sm" variant="secondary" onClick={() => discardDialog.current?.close()}>继续编辑</Button>
              <Button size="sm" variant="danger" onClick={onCancel}>放弃草稿</Button>
            </div>
          </dialog>
        </div>
      )}
      {/* 顶部操作栏 */}
      <div className="flex min-h-15 shrink-0 flex-wrap items-center justify-between gap-2 border-b border-border bg-surface px-4 py-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <h2 className="truncate text-sm font-semibold text-fg">
            {isEdit ? `编辑条目 · ${initialCipher.name}` : "新建密码库条目"}
          </h2>
          {!isEdit && (
            <div className="flex flex-wrap rounded-lg bg-surface-muted p-0.5 text-[11px]">
              {(
                [
                  { type: 1, label: "登录", icon: KeyRound },
                  { type: 3, label: "卡片", icon: CreditCard },
                  { type: 4, label: "身份", icon: User },
                  { type: databaseType, label: "数据库", icon: Database },
                  { type: 2, label: "笔记", icon: FileText },
                ] as const
              ).map((opt) => {
                const Icon = opt.icon;
                const active = cipherType === opt.type;
                return (
                  <button
                    key={opt.type}
                    type="button"
                    onClick={() => setCipherType(opt.type)}
                    className={`flex items-center gap-1 rounded-md px-2 py-0.5 font-medium cursor-pointer ${
                      active ? "bg-surface text-primary shadow-xs" : "text-fg-muted hover:text-fg"
                    }`}
                  >
                    <Icon className="h-3 w-3" />
                    {opt.label}
                  </button>
                );
              })}
            </div>
          )}
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2">
          <Button type="button" variant="ghost" size="sm" onClick={requestCancel} disabled={saving}>
            {quickCreate && onBack ? "放弃草稿" : "取消"}
          </Button>
          <Button type="submit" size="sm" disabled={saving || qrBusy || !name.trim()}>
            {saving ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Save className="h-3.5 w-3.5" />
            )}
            {saving ? "加密同步中..." : "保存并同步"}
          </Button>
        </div>
      </div>

      {/* 表单主体 */}
      <div className="lw-scroll mx-auto w-full max-w-5xl flex-1 space-y-4 overflow-y-auto p-4 @min-[580px]/editor:p-6">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-danger/30 bg-danger-soft px-3.5 py-2 text-xs text-danger"
          >
            {error}
          </div>
        )}

        {isEdit && initialCipher.passkeys.length > 0 && (
          <div className="flex items-center gap-2 rounded-lg border border-success/30 bg-success-soft px-3.5 py-2 text-xs text-success">
            <Fingerprint className="h-4 w-4 shrink-0" />
            <span>
              此条目包含 {initialCipher.passkeys.length} 个通行密钥（Passkey），保存修改时将使用原条目密钥 100% 无损保留。
            </span>
          </div>
        )}

        {/* 基础信息 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <div className="grid grid-cols-1 gap-3 @min-[580px]/editor:grid-cols-3">
            <div className="space-y-1 @min-[580px]/editor:col-span-2">
              <label className="block font-medium text-fg-muted">条目名称 *</label>
              <div className="relative">
                <Input
                  className="pr-10"
                  required
                  autoFocus
                  placeholder={
                    cipherType === 3
                      ? "例如：招商银行信用卡、Visa 借记卡"
                      : cipherType === 4
                        ? "例如：个人身份资料、常用收件信息"
                        : cipherType === databaseType ? "例如：测试环境 MySQL"
                        : cipherType === 2
                          ? "例如：恢复码、服务器备忘、软件激活码"
                          : "例如：GitHub、QQ 邮箱、公司内网"
                  }
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  aria-label="收藏"
                  aria-pressed={favorite}
                  aria-description="收藏后在列表和快捷浮窗中优先显示"
                  onClick={() => setFavorite(value => !value)}
                  className="peer absolute right-0.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-amber aria-pressed:text-amber"
                >
                  <Star aria-hidden className={`size-4 ${favorite ? "fill-current" : ""}`} />
                </Button>
                <span role="tooltip"
                  className="pointer-events-none invisible absolute right-0 top-full z-10 mt-1 max-w-full rounded-lg border border-border bg-surface px-3 py-2 text-xs text-fg shadow-lg peer-hover:visible peer-focus-visible:visible">
                  {favorite ? "取消收藏" : "加入收藏夹"} · 收藏后在列表和快捷浮窗中优先显示
                </span>
              </div>
            </div>
            <div className="space-y-1">
              <label className="block font-medium text-fg-muted">所属分组</label>
              <select
                value={folderId}
                onChange={(e) => setFolderId(e.target.value)}
                className="flex h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
              >
                <option value="">无分组</option>
                {folders.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}
                  </option>
                ))}
              </select>
            </div>
          </div>
        </section>

        {/* 卡片信息区 */}
        {cipherType === 3 && (
          <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
            <div className="flex items-center gap-1.5 font-medium text-fg">
              <CreditCard className="h-3.5 w-3.5 text-primary" />
              卡片详情
            </div>

            <div className="grid grid-cols-1 gap-3 @min-[580px]/editor:grid-cols-2">
              <div className="space-y-1">
                <label className="block font-medium text-fg-muted">持卡人姓名</label>
                <Input
                  autoComplete="off"
                  placeholder="例如：张三 / ZHANG SAN"
                  value={cardholderName}
                  onChange={(e) => setCardholderName(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label className="block font-medium text-fg-muted">卡片品牌</label>
                <select
                  aria-label="卡片品牌"
                  value={cardBrand}
                  onChange={(e) => setCardBrand(e.target.value)}
                  className="flex h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
                >
                  <option value="">未选择</option>
                  {cardBrand &&
                    !CARD_BRANDS.includes(cardBrand) && (
                      <option value={cardBrand}>{cardBrand}</option>
                    )}
                  {CARD_BRANDS.map((brand) => (
                    <option key={brand} value={brand}>
                      {cardBrandLabel(brand)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <label className="block font-medium text-fg-muted">卡号</label>
              <div className="relative">
                <Input
                  type={showCardNumber ? "text" : "password"}
                  autoComplete="off"
                  placeholder="输入银行卡或信用卡卡号"
                  value={cardNumber}
                  onChange={(e) => setCardNumber(e.target.value)}
                  className="pr-9 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowCardNumber((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                  aria-label={showCardNumber ? "隐藏卡号" : "显示卡号"}
                >
                  {showCardNumber ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 @min-[380px]/editor:grid-cols-2">
              <CardExpiry month={cardExpMonth} year={cardExpYear} onMonth={setCardExpMonth} onYear={setCardExpYear} />
              <div className="space-y-1">
                <label className="block font-medium text-fg-muted">安全码（CVV）</label>
                <div className="relative">
                  <Input
                    type={showCardCode ? "text" : "password"}
                    autoComplete="off"
                    inputMode="numeric"
                    placeholder="3-4 位数字"
                    value={cardCode}
                    onChange={(e) => setCardCode(e.target.value)}
                    className="pr-9 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowCardCode((v) => !v)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                    aria-label={showCardCode ? "隐藏安全码" : "显示安全码"}
                  >
                    {showCardCode ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}

        {cipherType === databaseType && (
          <section aria-label="数据库连接" className="divide-y divide-border rounded-xl border border-border bg-surface">
            {databaseKeys.map(key => (
              <div key={key} className="relative px-3 py-2 first:rounded-t-xl last:rounded-b-xl focus-within:z-10 focus-within:ring-2 focus-within:ring-inset focus-within:ring-primary">
                <div className="text-[11px] font-medium leading-5 text-fg-muted">{key}</div>
                {key === "类型" ? (
                  <select aria-label="类型" className="h-6 w-full cursor-pointer bg-surface text-sm outline-none"
                    value={database[key] || "其他"} onChange={e => setDatabase({ ...database, [key]: e.target.value })}>
                    {database[key] && !engines.includes(database[key]) && <option>{database[key]}</option>}
                    {engines.map(engine => <option key={engine}>{engine}</option>)}
                  </select>
                ) : (
                  <SecretInput label={key} masked={isSecret(key)} value={database[key] ?? ""}
                    placeholder={key === "端口" ? "1–65535" : key === "服务器" ? "主机名或 IP 地址" : key === "密码" ? "密码" : "文本"}
                    inputMode={key === "端口" ? "numeric" : undefined}
                    onChange={e => setDatabase({ ...database, [key]: e.target.value })}
                    className="h-6 rounded-none border-0 bg-transparent py-0 pl-0 text-sm focus-visible:ring-0" />
                )}
              </div>
            ))}
          </section>
        )}

        {cipherType === 4 && <IdentityEditor data={profile} onChange={setProfile} />}

        {/* 登录凭据区 */}
        {cipherType === 1 && (
          <>
            <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="block font-medium text-fg-muted">用户名 / 邮箱 / 手机号</label>
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      disabled={usernameGenBusy}
                      onClick={() => void handleQuickDdgEmail()}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline cursor-pointer disabled:opacity-60"
                    >
                      {usernameGenBusy ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <Mail className="h-3 w-3" />
                      )}
                      生成 DDG 邮箱
                    </button>
                    <button
                      type="button"
                      onClick={() => setGeneratorTarget("username")}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-fg-muted hover:text-primary hover:underline cursor-pointer"
                    >
                      <SlidersHorizontal className="h-3 w-3" />
                      打开生成器
                    </button>
                  </div>
                </div>
                <Input
                  autoComplete="off"
                  placeholder="输入登录账号"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="font-mono"
                />
                {signupAccounts && <div className="flex flex-wrap items-center gap-2 text-xs">
                  {signupAccounts.map((value, i) => <button type="button" key={value}
                    onClick={() => setUsername(value)} aria-pressed={username === value}
                    className="rounded-md border px-2 py-1 aria-pressed:bg-primary-soft">
                    {i ? "用户名" : "邮箱"}登录
                  </button>)}
                  {signupAccounts.includes(username) && <span className="break-all text-fg-muted">同时保存 · {signupAccounts.find(v => v !== username)}</span>}
                </div>}
                {usernameGenError && (
                  <p className="text-[11px] text-red-500">{usernameGenError}</p>
                )}
              </div>

              <div className="space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="font-medium text-fg-muted">密码</label>
                  <div className="flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() => void handleGenerateStrongPassword()}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:underline cursor-pointer"
                    >
                      <Wand2 className="h-3 w-3" />
                      一键生成密码
                    </button>
                    <button
                      type="button"
                      onClick={() => setGeneratorTarget("password")}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-fg-muted hover:text-primary hover:underline cursor-pointer"
                    >
                      <SlidersHorizontal className="h-3 w-3" />
                      打开生成器
                    </button>
                  </div>
                </div>
                <div className="relative">
                  <Input
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    placeholder="输入或生成密码"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="pr-9 font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "隐藏密码" : "显示密码"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <div className="@container/otp space-y-1.5">
                <div className="flex items-center justify-between gap-1">
                  <label htmlFor={totpInputId} className="font-medium text-fg-muted">
                    动态码密钥 <span className="text-[11px] font-normal text-fg-subtle">可选</span>
                  </label>
                  <div role="group" aria-label="从二维码导入密钥" className="flex shrink-0 items-center gap-0.5">
                    <input
                      ref={qrFileInputRef}
                      type="file"
                      accept="image/*"
                      className="hidden"
                      onChange={async (e) => {
                        const file = e.target.files?.[0];
                        e.target.value = "";
                        if (file) {
                          await decodeQrFromBlob(file);
                        }
                      }}
                    />
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={qrBusy}
                      onClick={handleScanScreenQr}
                      className="h-7 gap-1 px-1.5 text-[11px] hover:text-primary"
                      aria-label="截屏识别二维码"
                      title="暂时隐藏 LiteWarden，截屏识别二维码"
                    >
                      {qrBusy ? (
                        <Loader2 className="size-3.5 animate-spin" />
                      ) : (
                        <ScanLine className="size-3.5" />
                      )}
                      <span className="hidden @[20rem]/otp:inline">{qrBusy ? "识别中" : "截屏"}</span>
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={qrBusy}
                      onClick={() => qrFileInputRef.current?.click()}
                      className="h-7 gap-1 px-1.5 text-[11px] hover:text-primary"
                      aria-label="选择二维码图片"
                      title="选择本地二维码图片"
                    >
                      <ImagePlus className="size-3.5" />
                      <span className="hidden @[20rem]/otp:inline">选图</span>
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={qrBusy}
                      onClick={handlePasteClipboardQr}
                      className="h-7 gap-1 px-1.5 text-[11px] hover:text-primary"
                      aria-label="粘贴二维码图片"
                      title="从剪贴板识别二维码，也可以在输入框按 Ctrl+V"
                    >
                      <ClipboardPaste className="size-3.5" />
                      <span className="hidden @[20rem]/otp:inline">粘贴</span>
                    </Button>
                  </div>
                </div>
                <Input
                  id={totpInputId}
                  autoComplete="off"
                  placeholder="输入密钥或粘贴二维码"
                  title="支持 TOTP、Steam Guard 密钥和 otpauth:// 链接，可按 Ctrl+V 粘贴二维码图片"
                  readOnly={qrBusy}
                  value={totpSecret}
                  onChange={(e) => setTotpSecret(e.target.value)}
                  onPaste={handleTotpInputPaste}
                  className="font-mono placeholder:font-sans"
                />
                {qrStatus && <p className="text-[11px] text-success">{qrStatus}</p>}
                {qrError && <p className="text-[11px] text-danger">{qrError}</p>}
                {totpPreview && (
                  <div className="flex items-center justify-between rounded-lg border border-primary/25 bg-primary/5 px-3 py-2">
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-base font-bold tracking-[0.18em] text-fg">
                        {totpPreview.code}
                      </span>
                      <span
                        className={`text-[11px] tabular-nums ${
                          totpPreview.remainingSecs <= 5 ? "text-danger" : "text-fg-muted"
                        }`}
                      >
                        {totpPreview.remainingSecs}s 后刷新
                      </span>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={handleCopyTotpPreview}
                      className="h-7 px-2 text-[11px]"
                    >
                      {totpCopied ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-success" />
                          已复制
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          复制验证码
                        </>
                      )}
                    </Button>
                  </div>
                )}
                {!totpPreview && totpPreviewError && totpSecret.trim() && (
                  <p className="text-[11px] text-danger">{totpPreviewError}</p>
                )}
              </div>
            </section>

            {/* 网站地址与匹配检测 */}
            <section className="rounded-xl border border-border bg-surface p-4 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-medium text-fg">
                  <Link2 className="size-4 text-primary" />
                  网站与应用
                  <Badge>{webUris.filter(row => row.uri.trim()).length}</Badge>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 gap-1 px-1.5 text-primary"
                  onClick={() =>
                    setWebUris((prev) => [...prev, { uri: "", matchType: null }])
                  }
                >
                  <Plus className="h-3.5 w-3.5" />
                  添加地址
                </Button>
              </div>
              <div className="space-y-2">
                {webUris.map((item, idx) => {
                  const mobile = isMobileAppUri(item.uri);
                  const AddressIcon = mobile ? Smartphone : Globe;
                  return (
                    <div key={idx} className="flex min-h-10 items-center gap-1 rounded-lg border border-border bg-surface pl-3 pr-1 transition-colors focus-within:border-primary/60">
                      <AddressIcon aria-hidden className="size-4 shrink-0 text-fg-subtle" />
                      <Input
                        aria-label={mobile ? "应用地址" : "网站地址"}
                        placeholder="输入网址或应用地址"
                        title={item.uri || "例如 https://example.com 或 androidapp://包名"}
                        value={item.uri}
                        onChange={(e) =>
                          setWebUris((prev) =>
                            prev.map((row, i) =>
                              i === idx ? { ...row, uri: e.target.value } : row,
                            ),
                          )
                        }
                        className="min-w-0 flex-1 truncate focus:text-clip border-0 bg-transparent px-1.5 font-mono text-xs placeholder:font-sans focus-visible:ring-0"
                      />
                      <AddressRule key={webUris.length} item={item} index={idx} onChange={matchType =>
                        setWebUris(prev => prev.map((row, i) => i === idx ? { ...row, matchType } : row))
                      } />
                      {webUris.length > 1 && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon"
                          className="shrink-0 text-fg-subtle hover:bg-danger-soft hover:text-danger"
                          aria-label={`移除地址 ${idx + 1}`}
                          onClick={() => {
                            setWebUris((prev) => prev.filter((_, i) => i !== idx));
                          }}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      )}
                    </div>
                  );
                })}
              </div>
            </section>

            {/* 桌面自动填充规则（litewarden:// 云端同步） */}
            <section className="rounded-xl border border-border bg-surface p-4 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-medium text-fg">
                  <Monitor className="h-3.5 w-3.5 text-primary" />
                  桌面自动填充规则（随密码库加密同步）
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onPointerDown={() => void startDragProbe()}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px] font-medium select-none transition-colors ${
                      draggingProbe
                        ? "border-primary bg-primary text-primary-fg cursor-crosshair"
                        : "border-primary/40 bg-primary-soft text-primary hover:bg-primary/15 cursor-grab"
                    }`}
                  >
                    <Crosshair className="h-3.5 w-3.5" />
                    {draggingProbe ? "拖到目标窗口松手..." : "拖拽准星识窗"}
                  </button>
                  <button
                    type="button"
                    onClick={() => setRuleModalOpen(true)}
                    className="inline-flex items-center gap-1 rounded-lg border border-border bg-surface px-2.5 py-1 text-[11px] font-medium text-fg-muted hover:bg-surface-muted hover:text-fg transition-colors cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    手动添加
                  </button>
                </div>
              </div>

              {probeHint && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-primary-soft/60 px-2.5 py-1.5 text-[11px] text-primary">
                  <span className="min-w-0 flex-1">{probeHint}</span>
                  {pendingTitleRule && (
                    <button
                      type="button"
                      onClick={() => {
                        setDesktopRuleUris((prev) =>
                          prev.includes(pendingTitleRule) ? prev : [...prev, pendingTitleRule],
                        );
                        setPendingTitleRule(null);
                        setProbeHint("已同时追加浏览器窗口标题规则（field=title），点击「保存并同步」生效");
                      }}
                      className="shrink-0 rounded border border-primary/40 bg-surface px-2 py-0.5 text-[10px] font-medium text-primary hover:bg-primary-soft cursor-pointer"
                    >
                      同时添加标题规则
                    </button>
                  )}
                </div>
              )}

              {desktopRuleUris.length > 0 && (
                <div className="space-y-1.5">
                  {desktopRuleUris.map((rule, idx) => (
                    <div
                      key={`${rule}-${idx}`}
                      className="flex items-center justify-between gap-2 rounded-lg border border-primary/20 bg-primary-soft/40 px-2.5 py-1.5"
                    >
                      <span className="truncate font-mono text-[11px] text-fg">{rule}</span>
                      <button
                        type="button"
                        onClick={() =>
                          setDesktopRuleUris((prev) => prev.filter((_, i) => i !== idx))
                        }
                        className="shrink-0 rounded p-0.5 text-fg-subtle hover:text-danger cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {desktopRuleUris.length === 0 && !probeHint && (
                <div className="text-[11px] text-fg-subtle">
                  暂无桌面规则，可拖拽准星抓窗口或点击「手动添加」配置进程名、标题与正则匹配。
                </div>
              )}

              <DesktopRuleModal
                open={ruleModalOpen}
                onSaveRuleUri={(ruleUri) => {
                  setDesktopRuleUris((prev) =>
                    prev.includes(ruleUri) ? prev : [...prev, ruleUri],
                  );
                }}
                onSaveWebUri={(webUrl, useHostPortMatch) => {
                  setWebUris((prev) => {
                    const cleaned = prev.filter((item) => item.uri.trim() !== "");
                    if (cleaned.some((item) => item.uri === webUrl)) return prev;
                    return [
                      ...cleaned,
                      { uri: webUrl, matchType: useHostPortMatch ? 1 : null },
                    ];
                  });
                }}
                onClose={() => setRuleModalOpen(false)}
              />
            </section>
          </>
        )}

        {/* 自定义字段 */}
        <section aria-label="自定义字段" className="divide-y divide-border rounded-xl border border-border bg-surface text-xs">
          {fields.map((field, idx) => {
            const hidden = field.fieldType === 1;
            return (
              <div key={idx} className="relative grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-2 px-3 py-2 first:rounded-t-xl focus-within:z-10 focus-within:ring-2 focus-within:ring-inset focus-within:ring-primary">
                <Input ref={idx === fields.length - 1 ? lastFieldName : undefined}
                  aria-label={`字段名 ${idx + 1}`} placeholder="字段名" autoComplete="off"
                  value={field.name} onChange={e => updateField(idx, { name: e.target.value })}
                  className="h-5 min-w-0 rounded-none border-0 bg-transparent p-0 text-[11px] font-medium text-fg-muted focus-visible:ring-0" />
                <SecretInput
                  key={fields.length}
                  label={field.name || `字段值 ${idx + 1}`}
                  masked={hidden}
                  wrapperClassName="col-start-1 row-start-2"
                  placeholder="字段值" value={field.value}
                  onChange={e => updateField(idx, { value: e.target.value })}
                  onKeyDown={e => {
                    if (e.key !== "Tab" || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey ||
                        e.nativeEvent.isComposing || idx !== fields.length - 1 || !field.value) return;
                    e.preventDefault();
                    if (!e.repeat) addField();
                  }}
                  className={`h-6 rounded-none border-0 bg-transparent py-0 pl-0 text-sm focus-visible:ring-0 ${hidden ? "pr-9" : "pr-0"}`}
                />
                <div className="col-start-2 row-span-2 row-start-1 flex items-center gap-1">
                  <Button variant="secondary" size="sm" aria-pressed={hidden}
                    aria-label={`字段 ${idx + 1} 的隐藏模式`}
                    title={hidden ? "切换为文本，保存后默认显示" : "切换为隐藏，保存后默认遮盖"}
                    className="h-6 w-14 gap-1 rounded-md px-1.5 text-[11px] text-fg-muted hover:text-fg aria-pressed:bg-primary-soft aria-pressed:text-primary aria-pressed:hover:bg-primary/15"
                    onClick={() => updateField(idx, { fieldType: hidden ? 0 : 1 })}>
                    {hidden ? <Lock className="size-3" /> : <Type className="size-3" />}
                    {hidden ? "隐藏" : "文本"}
                  </Button>
                  <Button variant="ghost" size="icon" aria-label={`删除字段 ${idx + 1}`} title="删除字段"
                    className="text-fg-subtle hover:bg-danger-soft hover:text-danger"
                    onClick={() => setFields(prev => prev.filter((_, i) => i !== idx))}>
                    <Trash2 className="size-3.5" />
                  </Button>
                </div>
              </div>
            );
          })}
          <Button variant="ghost" size="sm" className="h-10 w-full justify-start gap-1.5 rounded-none px-3 text-primary first:rounded-t-xl last:rounded-b-xl hover:text-primary" onClick={addField}>
            <Plus className="size-3.5" />
            添加其他字段
          </Button>
        </section>

        {/* 备注 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-2 text-xs">
          <label className="block font-medium text-fg-muted">备注</label>
          <textarea
            rows={4}
            placeholder="补充说明、安全问题或恢复码..."
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            className="w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-fg placeholder:text-fg-subtle focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
          />
        </section>
      </div>

      <InlineGeneratorModal
        open={generatorTarget !== null}
        targetField={generatorTarget ?? "password"}
        onClose={() => setGeneratorTarget(null)}
        onApplyUsername={(val) => {
          setUsername(val);
          setUsernameGenError(null);
        }}
        onApplyPassword={(val) => {
          setPassword(val);
          setShowPassword(true);
        }}
      />
    </form>
  );
}

function AddressRule({ item, index, onChange }: {
  item: VaultUri;
  index: number;
  onChange: (rule: number | null) => void;
}) {
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const tooltip = useRef<HTMLDivElement>(null);
  const timer = useRef<number | undefined>(undefined);
  const hideHint = useCallback(() => {
    window.clearTimeout(timer.current);
    tooltip.current?.hidePopover();
  }, []);
  useEffect(() => hideHint, [hideHint]);

  function showHint(button: HTMLButtonElement) {
    hideHint();
    timer.current = window.setTimeout(() => {
      const tip = tooltip.current;
      const menu = button.closest("[role=menu]");
      if (!tip || !menu?.matches(":popover-open")) return;
      const bounds = menu.getBoundingClientRect();
      const row = button.getBoundingClientRect();
      if (row.bottom <= bounds.top || row.top >= bounds.bottom) return;
      tip.textContent = button.getAttribute("aria-description");
      tip.showPopover();
      const right = innerWidth - bounds.right - 16;
      const left = bounds.left - 16;
      const beside = Math.max(right, left) >= 140;
      tip.style.maxWidth = Math.min(240, beside ? Math.max(right, left) : innerWidth - 16) + "px";
      const x = right >= tip.offsetWidth ? bounds.right + 8 : bounds.left - tip.offsetWidth - 8;
      const y = beside ? row.top + (row.height - tip.offsetHeight) / 2
        : row.bottom + tip.offsetHeight + 16 <= innerHeight ? row.bottom + 6 : row.top - tip.offsetHeight - 6;
      tip.style.left = Math.max(8, Math.min(x, innerWidth - tip.offsetWidth - 8)) + "px";
      tip.style.top = Math.max(8, Math.min(y, innerHeight - tip.offsetHeight - 8)) + "px";
    }, 300);
  }

  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return;
    const menu = document.getElementById(id);
    const dismiss = (e: Event) => {
      if (e.target !== menu) menu?.hidePopover();
    };
    window.addEventListener("resize", dismiss);
    window.addEventListener("scroll", dismiss, true);
    return () => {
      window.removeEventListener("resize", dismiss);
      window.removeEventListener("scroll", dismiss, true);
    };
  }, [id, open]);

  const mobile = isMobileAppUri(item.uri);
  const rule = item.matchType ?? null;
  const options = URI_MATCH_OPTIONS
    .filter(o => !mobile || o.matchType === null || o.matchType === 5 || o.matchType === rule)
    .map(o => {
      if (!mobile || o.matchType === 5) return o;
      if (o.matchType === null) return { ...o, label: "按包名匹配", hint: "应用包名必须完全一致" };
      return { ...o, label: "原规则 · " + o.label, hint: [0, 1, 3].includes(o.matchType)
        ? "应用按完整包名匹配" : "此规则不参与应用包名匹配" };
    });
  const current = options.find(o => o.matchType === rule);
  const label = current?.label ?? "原有规则";
  const color = rule === null ? "bg-surface-muted text-fg-muted hover:bg-surface-hover"
    : rule === 5 ? "bg-danger-soft text-danger hover:text-danger hover:bg-danger/15"
    : "bg-primary-soft text-primary hover:text-primary hover:bg-primary/15";

  return (
    <>
      <Button ref={trigger} variant="ghost" size="sm" popoverTarget={id}
        aria-label={`地址 ${index + 1} 的匹配规则：${label}`} aria-expanded={open} aria-haspopup="menu"
        title={current?.hint ?? "保留原有设置"}
        className={`h-6 shrink-0 gap-1 px-2 text-[11px] ${color}`}>
        {mobile && rule === null ? "按包名" : mobile && rule !== 5 ? "原有规则" : label}
        <ChevronDown className="size-3" />
      </Button>
      <div id={id} popover="auto" role="menu" aria-label="匹配规则"
        className="fixed inset-auto m-0 w-40 max-w-[calc(100vw-16px)] overflow-y-auto overscroll-contain rounded-xl border border-border bg-surface p-1 text-fg shadow-lg"
        onBeforeToggle={e => { if (e.target === e.currentTarget) hideHint(); }}
        onScroll={hideHint}
        onToggle={e => {
          if (e.target !== e.currentTarget) return;
          const menu = e.currentTarget;
          const shown = menu.matches(":popover-open");
          setOpen(shown);
          if (!shown || !trigger.current) return;
          const rect = trigger.current.getBoundingClientRect();
          const below = innerHeight - rect.bottom;
          const up = below < menu.scrollHeight + 12 && rect.top > below;
          menu.style.maxHeight = Math.max(0, (up ? rect.top : below) - 12) + "px";
          menu.style.top = (up ? rect.top - menu.offsetHeight - 4 : rect.bottom + 4) + "px";
          menu.style.left = Math.max(8, Math.min(rect.right, innerWidth - 8) - menu.offsetWidth) + "px";
          const target = menu.querySelector<HTMLButtonElement>('[aria-checked="true"]') ?? menu.querySelector("button");
          target?.focus({ preventScroll: true });
          target?.scrollIntoView({ block: "nearest" });
        }}
        onBlur={e => {
          if (e.relatedTarget !== trigger.current && !e.currentTarget.contains(e.relatedTarget)) e.currentTarget.hidePopover();
        }}
        onKeyDown={e => {
          const menu = e.currentTarget;
          if (e.key === "Escape") {
            e.preventDefault();
            e.stopPropagation();
            menu.hidePopover();
            trigger.current?.focus();
          } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            const buttons = Array.from(menu.querySelectorAll("button"));
            const next = buttons.indexOf(e.target as HTMLButtonElement) + (e.key === "ArrowDown" ? 1 : -1);
            const target = buttons[(next + buttons.length) % buttons.length];
            target.focus();
            showHint(target);
          }
        }}>
        {options.map(o => (
          <div key={o.value} className={o.matchType === 5 ? "mt-1 border-t border-border pt-1" : undefined}>
            <button type="button" role="menuitemradio" aria-checked={o.matchType === rule}
              aria-description={o.matchType === 1 && !mobile && hasExplicitPort(item.uri)
                ? "地址含端口，建议匹配此服务" : o.hint}
              className={`flex min-h-8 w-full cursor-pointer items-center gap-2 rounded-md px-2 py-1 text-left text-xs hover:bg-surface-muted focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary/50 aria-checked:bg-primary-soft aria-checked:text-primary ${o.matchType === 5 ? "text-danger hover:bg-danger-soft" : ""}`}
              onPointerEnter={e => { if (e.pointerType !== "touch") showHint(e.currentTarget); }}
              onPointerLeave={hideHint}
              onFocus={e => { if (open && e.currentTarget.matches(":focus-visible")) showHint(e.currentTarget); }}
              onBlur={hideHint}
              onClick={e => {
                e.currentTarget.closest<HTMLElement>("[popover]")?.hidePopover();
                trigger.current?.focus();
                onChange(o.matchType);
              }}>
              <Check className={`size-3.5 shrink-0 ${o.matchType === rule ? "" : "invisible"}`} />
              <span className="font-medium">{o.label}</span>
            </button>
          </div>
        ))}
        <div ref={tooltip} role="tooltip" popover="manual"
          className="pointer-events-none fixed inset-auto m-0 w-max rounded-lg border border-border bg-surface px-3 py-2 text-xs leading-5 text-fg shadow-lg" />
      </div>
    </>
  );
}
