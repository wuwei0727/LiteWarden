import { useCallback, useEffect, useRef, useState, type ClipboardEvent, type FormEvent } from "react";
import {
  ArrowLeft,
  Check,
  ClipboardPaste,
  Copy,
  CreditCard,
  Crosshair,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  Globe,
  ImagePlus,
  KeyRound,
  Link2,
  Loader2,
  Lock,
  Mail,
  Monitor,
  Plus,
  Save,
  ScanLine,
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
  URI_MATCH_OPTIONS,
  type CipherWriteInput,
  type TotpCode,
  type VaultCard,
  type VaultCipher,
  type VaultField,
  type VaultFolder,
  type VaultIdentity,
  type VaultUri,
} from "@/lib/tauri";

const CARD_BRANDS = [
  "UnionPay",
  "Visa",
  "Mastercard",
  "Amex",
  "JCB",
  "Discover",
  "Diners Club",
  "Maestro",
  "RuPay",
  "Other",
] as const;

const CARD_MONTHS = [
  { value: "1", label: "01 - 一月" },
  { value: "2", label: "02 - 二月" },
  { value: "3", label: "03 - 三月" },
  { value: "4", label: "04 - 四月" },
  { value: "5", label: "05 - 五月" },
  { value: "6", label: "06 - 六月" },
  { value: "7", label: "07 - 七月" },
  { value: "8", label: "08 - 八月" },
  { value: "9", label: "09 - 九月" },
  { value: "10", label: "10 - 十月" },
  { value: "11", label: "11 - 十一月" },
  { value: "12", label: "12 - 十二月" },
] as const;

function normalizeMonthValue(raw?: string | null): string {
  if (!raw) return "";
  const n = Number.parseInt(raw.trim(), 10);
  if (Number.isNaN(n) || n < 1 || n > 12) return raw.trim();
  return String(n);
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
}: CipherEditorProps) {
  const isEdit = mode === "edit" && !!initialCipher;
  const openedRevision = useRef(initialCipher?.revisionDate);

  const [cipherType, setCipherType] = useState<number>(
    isEdit ? initialCipher.cipherType : defaultCipherType,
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
  const qrFileInputRef = useRef<HTMLInputElement | null>(null);
  const [notes, setNotes] = useState(isEdit ? initialCipher.notes ?? "" : "");

  // 卡片字段（type = 3）
  const [cardholderName, setCardholderName] = useState(
    isEdit ? initialCipher.card?.cardholderName ?? "" : "",
  );
  const [cardBrand, setCardBrand] = useState(isEdit ? initialCipher.card?.brand ?? "" : "");
  const [cardNumber, setCardNumber] = useState(isEdit ? initialCipher.card?.number ?? "" : "");
  const [cardExpMonth, setCardExpMonth] = useState(
    isEdit ? normalizeMonthValue(initialCipher.card?.expMonth) : "",
  );
  const [cardExpYear, setCardExpYear] = useState(isEdit ? initialCipher.card?.expYear ?? "" : "");
  const [cardCode, setCardCode] = useState(isEdit ? initialCipher.card?.code ?? "" : "");
  const [showCardNumber, setShowCardNumber] = useState(false);
  const [showCardCode, setShowCardCode] = useState(false);

  // 身份字段（type = 4）
  const [idTitle, setIdTitle] = useState(isEdit ? initialCipher.identity?.title ?? "" : "");
  const [idFirstName, setIdFirstName] = useState(
    isEdit ? initialCipher.identity?.firstName ?? "" : "",
  );
  const [idMiddleName, setIdMiddleName] = useState(
    isEdit ? initialCipher.identity?.middleName ?? "" : "",
  );
  const [idLastName, setIdLastName] = useState(
    isEdit ? initialCipher.identity?.lastName ?? "" : "",
  );
  const [idCompany, setIdCompany] = useState(isEdit ? initialCipher.identity?.company ?? "" : "");
  const [idUsername, setIdUsername] = useState(
    isEdit ? initialCipher.identity?.username ?? "" : "",
  );
  const [idEmail, setIdEmail] = useState(isEdit ? initialCipher.identity?.email ?? "" : "");
  const [idPhone, setIdPhone] = useState(isEdit ? initialCipher.identity?.phone ?? "" : "");
  const [idSsn, setIdSsn] = useState(isEdit ? initialCipher.identity?.ssn ?? "" : "");
  const [idPassportNumber, setIdPassportNumber] = useState(
    isEdit ? initialCipher.identity?.passportNumber ?? "" : "",
  );
  const [idLicenseNumber, setIdLicenseNumber] = useState(
    isEdit ? initialCipher.identity?.licenseNumber ?? "" : "",
  );
  const [idCountry, setIdCountry] = useState(isEdit ? initialCipher.identity?.country ?? "" : "");
  const [idState, setIdState] = useState(isEdit ? initialCipher.identity?.state ?? "" : "");
  const [idCity, setIdCity] = useState(isEdit ? initialCipher.identity?.city ?? "" : "");
  const [idPostalCode, setIdPostalCode] = useState(
    isEdit ? initialCipher.identity?.postalCode ?? "" : "",
  );
  const [idAddress1, setIdAddress1] = useState(
    isEdit ? initialCipher.identity?.address1 ?? "" : "",
  );
  const [idAddress2, setIdAddress2] = useState(
    isEdit ? initialCipher.identity?.address2 ?? "" : "",
  );
  const [idAddress3, setIdAddress3] = useState(
    isEdit ? initialCipher.identity?.address3 ?? "" : "",
  );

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

  const [fields, setFields] = useState<VaultField[]>(
    isEdit ? initialCipher.fields.map((f) => ({ ...f })) : [],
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
    !!totpSecret || !!notes || fields.length > 0 ||
    [cardholderName, cardBrand, cardNumber, cardExpMonth, cardExpYear, cardCode,
      idTitle, idFirstName, idMiddleName, idLastName, idCompany, idUsername, idEmail,
      idPhone, idSsn, idPassportNumber, idLicenseNumber, idCountry, idState, idCity,
      idPostalCode, idAddress1, idAddress2, idAddress3].some(Boolean) ||
    webUris.length !== Math.max(1, initialWebUris.length) ||
    webUris.some((row, i) => row.uri !== (initialWebUris[i]?.uri ?? "") || row.matchType != null) ||
    desktopRuleUris.length !== initialDesktopRuleUris.length ||
    desktopRuleUris.some((uri, i) => uri !== initialDesktopRuleUris[i])
  );

  const requestCancel = useCallback(() => {
    if (saving) return;
    if (dirty) discardDialog.current?.showModal();
    else onCancel();
  }, [dirty, onCancel, saving]);

  useEffect(() => {
    if (!quickCreate) return;
    const escape = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.isComposing || event.defaultPrevented ||
          discardDialog.current?.open || generatorTarget || ruleModalOpen || draggingProbe) return;
      event.preventDefault();
      if (!event.repeat) requestCancel();
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [quickCreate, generatorTarget, ruleModalOpen, draggingProbe, requestCancel]);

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
            expMonth: cardExpMonth.trim() || null,
            expYear: cardExpYear.trim() || null,
            code: cardCode.trim() || null,
          }
        : null;

    const identityPayload: VaultIdentity | null =
      cipherType === 4
        ? {
            title: idTitle.trim() || null,
            firstName: idFirstName.trim() || null,
            middleName: idMiddleName.trim() || null,
            lastName: idLastName.trim() || null,
            address1: idAddress1.trim() || null,
            address2: idAddress2.trim() || null,
            address3: idAddress3.trim() || null,
            city: idCity.trim() || null,
            state: idState.trim() || null,
            postalCode: idPostalCode.trim() || null,
            country: idCountry.trim() || null,
            company: idCompany.trim() || null,
            email: idEmail.trim() || null,
            phone: idPhone.trim() || null,
            ssn: idSsn.trim() || null,
            username: idUsername.trim() || null,
            passportNumber: idPassportNumber.trim() || null,
            licenseNumber: idLicenseNumber.trim() || null,
          }
        : null;

    const payload: CipherWriteInput = {
      cipherType,
      folderId: folderId || null,
      name: name.trim(),
      favorite,
      username: cipherType === 1 ? username.trim() || null : null,
      password: cipherType === 1 ? password || null : null,
      totpSecret: cipherType === 1 ? totpSecret.trim() || null : null,
      notes: notes.trim() ? notes : null,
      uris: mergedUris,
      uriEntries: cipherType === 1 ? mergedUriEntries : null,
      fields: [...fields, ...(cipherType === 1 && signupAccounts?.includes(username.trim()) ? [{
        name: username.trim() === signupAccounts[0] ? "注册用户名" : "注册邮箱",
        value: signupAccounts[username.trim() === signupAccounts[0] ? 1 : 0], fieldType: 0,
      }] : [])]
        .map((f) => ({ ...f, name: f.name.trim() }))
        .filter((f) => f.name || f.value),
      card: cardPayload,
      identity: identityPayload,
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
          <Button size="sm" variant="ghost" disabled={saving} onClick={requestCancel} className="h-7 shrink-0 gap-1 px-2">
            <ArrowLeft className="size-3.5" />返回
          </Button>
          <dialog
            ref={discardDialog}
            aria-labelledby="discard-title"
            className="m-auto w-[min(340px,90vw)] rounded-xl border border-border bg-surface p-5 text-fg shadow-xl backdrop:bg-black/40"
          >
            <h3 id="discard-title" className="text-sm font-semibold">放弃这份草稿？</h3>
            <p className="mt-2 leading-5 text-fg-muted">放弃后无法恢复。临时离开可以直接隐藏浮窗，下次打开继续填写。</p>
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
            <div className="flex shrink-0 rounded-lg bg-surface-muted p-0.5 text-[11px]">
              {(
                [
                  { type: 1, label: "登录", icon: KeyRound },
                  { type: 3, label: "卡片", icon: CreditCard },
                  { type: 4, label: "身份", icon: User },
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
            取消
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
              <Input
                required
                autoFocus
                placeholder={
                  cipherType === 3
                    ? "例如：招商银行信用卡、Visa 借记卡"
                    : cipherType === 4
                      ? "例如：个人身份资料、常用收件信息"
                      : cipherType === 2
                        ? "例如：恢复码、服务器备忘、软件激活码"
                        : "例如：GitHub、QQ 邮箱、公司内网"
                }
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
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

          <label className="inline-flex items-center gap-2 cursor-pointer select-none text-fg">
            <input
              type="checkbox"
              checked={favorite}
              onChange={(e) => setFavorite(e.target.checked)}
              className="h-3.5 w-3.5 accent-primary"
            />
            <Star
              className={`h-3.5 w-3.5 ${favorite ? "fill-amber text-amber" : "text-fg-subtle"}`}
            />
            加入收藏夹（列表与快捷浮窗优先置顶）
          </label>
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
                <label className="block font-medium text-fg-muted">发卡组织 / 品牌</label>
                <select
                  value={cardBrand}
                  onChange={(e) => setCardBrand(e.target.value)}
                  className="flex h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
                >
                  <option value="">未选择</option>
                  {cardBrand &&
                    !(CARD_BRANDS as readonly string[]).includes(cardBrand) && (
                      <option value={cardBrand}>{cardBrand}</option>
                    )}
                  {CARD_BRANDS.map((brand) => (
                    <option key={brand} value={brand}>
                      {brand}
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

            <div className="grid grid-cols-1 gap-3 @min-[580px]/editor:grid-cols-3">
              <div className="space-y-1">
                <label className="block font-medium text-fg-muted">到期月份</label>
                <select
                  value={cardExpMonth}
                  onChange={(e) => setCardExpMonth(e.target.value)}
                  className="flex h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
                >
                  <option value="">未选择</option>
                  {CARD_MONTHS.map((m) => (
                    <option key={m.value} value={m.value}>
                      {m.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="block font-medium text-fg-muted">到期年份</label>
                <Input
                  autoComplete="off"
                  inputMode="numeric"
                  placeholder="例如：2029"
                  value={cardExpYear}
                  onChange={(e) => setCardExpYear(e.target.value)}
                  className="font-mono"
                />
              </div>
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

        {/* 身份信息区 */}
        {cipherType === 4 && (
          <>
            <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
              <div className="flex items-center gap-1.5 font-medium text-fg">
                <User className="h-3.5 w-3.5 text-primary" />
                个人信息与联系方式
              </div>

              <div className="grid grid-cols-2 gap-3 @min-[580px]/editor:grid-cols-4">
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">称谓</label>
                  <Input
                    autoComplete="off"
                    placeholder="先生 / 女士 / Mr"
                    value={idTitle}
                    onChange={(e) => setIdTitle(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">姓</label>
                  <Input
                    autoComplete="off"
                    placeholder="姓氏"
                    value={idLastName}
                    onChange={(e) => setIdLastName(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">名</label>
                  <Input
                    autoComplete="off"
                    placeholder="名字"
                    value={idFirstName}
                    onChange={(e) => setIdFirstName(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">中间名</label>
                  <Input
                    autoComplete="off"
                    placeholder="可选"
                    value={idMiddleName}
                    onChange={(e) => setIdMiddleName(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 @min-[580px]/editor:grid-cols-2">
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">邮箱</label>
                  <Input
                    type="email"
                    autoComplete="off"
                    placeholder="name@example.com"
                    value={idEmail}
                    onChange={(e) => setIdEmail(e.target.value)}
                    className="font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">电话</label>
                  <Input
                    autoComplete="off"
                    placeholder="手机号或座机号"
                    value={idPhone}
                    onChange={(e) => setIdPhone(e.target.value)}
                    className="font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">公司 / 单位</label>
                  <Input
                    autoComplete="off"
                    placeholder="可选"
                    value={idCompany}
                    onChange={(e) => setIdCompany(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">常用用户名</label>
                  <Input
                    autoComplete="off"
                    placeholder="可选"
                    value={idUsername}
                    onChange={(e) => setIdUsername(e.target.value)}
                    className="font-mono"
                  />
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
              <div className="font-medium text-fg">证件号码</div>
              <div className="grid grid-cols-1 gap-3 @min-[580px]/editor:grid-cols-3">
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">身份证 / 社保号</label>
                  <Input
                    autoComplete="off"
                    placeholder="可选"
                    value={idSsn}
                    onChange={(e) => setIdSsn(e.target.value)}
                    className="font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">护照号</label>
                  <Input
                    autoComplete="off"
                    placeholder="可选"
                    value={idPassportNumber}
                    onChange={(e) => setIdPassportNumber(e.target.value)}
                    className="font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">驾照号</label>
                  <Input
                    autoComplete="off"
                    placeholder="可选"
                    value={idLicenseNumber}
                    onChange={(e) => setIdLicenseNumber(e.target.value)}
                    className="font-mono"
                  />
                </div>
              </div>
            </section>

            <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
              <div className="font-medium text-fg">联系地址</div>
              <div className="grid grid-cols-2 gap-3 @min-[580px]/editor:grid-cols-4">
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">国家 / 地区</label>
                  <Input
                    autoComplete="off"
                    placeholder="例如：中国"
                    value={idCountry}
                    onChange={(e) => setIdCountry(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">省 / 州</label>
                  <Input
                    autoComplete="off"
                    placeholder="例如：广东省"
                    value={idState}
                    onChange={(e) => setIdState(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">城市</label>
                  <Input
                    autoComplete="off"
                    placeholder="例如：深圳市"
                    value={idCity}
                    onChange={(e) => setIdCity(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">邮政编码</label>
                  <Input
                    autoComplete="off"
                    placeholder="例如：518000"
                    value={idPostalCode}
                    onChange={(e) => setIdPostalCode(e.target.value)}
                    className="font-mono"
                  />
                </div>
              </div>
              <div className="space-y-2">
                <div className="space-y-1">
                  <label className="block font-medium text-fg-muted">详细地址 1</label>
                  <Input
                    autoComplete="off"
                    placeholder="街道、小区、门牌号"
                    value={idAddress1}
                    onChange={(e) => setIdAddress1(e.target.value)}
                  />
                </div>
                <div className="grid grid-cols-1 gap-2 @min-[580px]/editor:grid-cols-2">
                  <Input
                    autoComplete="off"
                    placeholder="详细地址 2（楼栋/单元，可选）"
                    value={idAddress2}
                    onChange={(e) => setIdAddress2(e.target.value)}
                  />
                  <Input
                    autoComplete="off"
                    placeholder="详细地址 3（补充信息，可选）"
                    value={idAddress3}
                    onChange={(e) => setIdAddress3(e.target.value)}
                  />
                </div>
              </div>
            </section>
          </>
        )}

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

              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <label className="block font-medium text-fg-muted">
                    动态验证码密钥（TOTP / Steam Guard，可选）
                  </label>
                  <div className="flex flex-wrap items-center gap-1.5">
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
                      className="h-6 px-2 text-[11px]"
                      title="截屏时临时隐藏 LiteWarden 窗口，识别网页上的 TOTP 二维码"
                    >
                      {qrBusy ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <ScanLine className="h-3 w-3" />
                      )}
                      {qrBusy ? "识别中…" : "截屏识别"}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={qrBusy}
                      onClick={() => qrFileInputRef.current?.click()}
                      className="h-6 px-2 text-[11px]"
                      title="选择本地二维码截图文件（PNG / JPG / WebP）"
                    >
                      <ImagePlus className="h-3 w-3" />
                      选图识别
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={qrBusy}
                      onClick={handlePasteClipboardQr}
                      className="h-6 px-2 text-[11px]"
                      title="识别剪贴板中的二维码截图（也可直接在下方输入框 Ctrl+V 贴图）"
                    >
                      <ClipboardPaste className="h-3 w-3" />
                      剪贴板图片
                    </Button>
                  </div>
                </div>
                <Input
                  autoComplete="off"
                  placeholder="Base32 密钥、otpauth:// 链接，或直接 Ctrl+V 粘贴二维码截图"
                  readOnly={qrBusy}
                  value={totpSecret}
                  onChange={(e) => setTotpSecret(e.target.value)}
                  onPaste={handleTotpInputPaste}
                  className="font-mono"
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
            <section className="rounded-xl border border-border bg-surface p-4 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-medium text-fg">
                  <Globe className="h-3.5 w-3.5 text-primary" />
                  网站地址（URI）
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() =>
                    setWebUris((prev) => [...prev, { uri: "", matchType: null }])
                  }
                >
                  <Plus className="h-3.5 w-3.5" />
                  添加网址
                </Button>
              </div>
              <div className="space-y-2">
                {webUris.map((item, idx) => {
                  const selectedOpt =
                    URI_MATCH_OPTIONS.find(
                      (o) =>
                        (o.matchType === null &&
                          (item.matchType === null || item.matchType === undefined)) ||
                        o.matchType === item.matchType,
                    ) ?? URI_MATCH_OPTIONS[0];
                  const suggestHostMatch =
                    (item.matchType === null || item.matchType === undefined) &&
                    hasExplicitPort(item.uri);
                  return (
                    <div key={idx} className="space-y-1">
                      <div className="flex items-center gap-2">
                        <Input
                          placeholder="https://example.com 或 http://192.168.1.10:5000"
                          value={item.uri}
                          onChange={(e) =>
                            setWebUris((prev) =>
                              prev.map((row, i) =>
                                i === idx ? { ...row, uri: e.target.value } : row,
                              ),
                            )
                          }
                          className="min-w-0 flex-1 font-mono text-xs"
                        />
                        <select
                          aria-label="网址匹配检测方式"
                          title={`匹配检测：${selectedOpt.label} — ${selectedOpt.hint}`}
                          value={
                            item.matchType === null || item.matchType === undefined
                              ? ""
                              : String(item.matchType)
                          }
                          onChange={(e) => {
                            const val = e.target.value;
                            const nextMatch = val === "" ? null : Number(val);
                            setWebUris((prev) =>
                              prev.map((row, i) =>
                                i === idx ? { ...row, matchType: nextMatch } : row,
                              ),
                            );
                          }}
                          className="h-9 w-28 shrink-0 rounded-lg border border-border bg-surface px-2 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 cursor-pointer"
                        >
                          {URI_MATCH_OPTIONS.map((opt) => (
                            <option key={opt.value || "default"} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                        {webUris.length > 1 && (
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            onClick={() =>
                              setWebUris((prev) => prev.filter((_, i) => i !== idx))
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5 text-fg-subtle" />
                          </Button>
                        )}
                      </div>
                      {suggestHostMatch && (
                        <div className="flex items-center justify-between gap-2 rounded-md bg-primary-soft/50 px-2.5 py-1 text-[11px] text-primary">
                          <span>检测到端口号，建议按「域（含端口）」匹配以避免同 IP 多服务串号</span>
                          <button
                            type="button"
                            onClick={() =>
                              setWebUris((prev) =>
                                prev.map((row, i) =>
                                  i === idx ? { ...row, matchType: 1 } : row,
                                ),
                              )
                            }
                            className="shrink-0 rounded border border-primary/40 bg-surface px-2 py-0.5 text-[10px] font-medium text-primary hover:bg-primary-soft cursor-pointer"
                          >
                            设为域（含端口）
                          </button>
                        </div>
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
        <section className="rounded-xl border border-border bg-surface p-4 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-medium text-fg">
              自定义字段
              {fields.length > 0 && <Badge>{fields.length}</Badge>}
            </div>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() =>
                setFields((prev) => [...prev, { name: "", value: "", fieldType: 0 }])
              }
            >
              <Plus className="h-3.5 w-3.5" />
              添加字段
            </Button>
          </div>
          {fields.length > 0 && (
            <div className="space-y-2">
              {fields.map((field, idx) => (
                <div key={idx} className="grid grid-cols-1 gap-2 @min-[580px]/editor:grid-cols-12">
                  <Input
                    placeholder="字段名（如 工号）"
                    value={field.name}
                    onChange={(e) =>
                      setFields((prev) =>
                        prev.map((item, i) =>
                          i === idx ? { ...item, name: e.target.value } : item,
                        ),
                      )
                    }
                    className="@min-[580px]/editor:col-span-4"
                  />
                  <SecretInput
                    key={fields.length}
                    label={field.name || "字段值"}
                    masked={field.fieldType === 1}
                    wrapperClassName="@min-[580px]/editor:col-span-5"
                    placeholder="字段值"
                    value={field.value}
                    onChange={(e) =>
                      setFields((prev) =>
                        prev.map((item, i) =>
                          i === idx ? { ...item, value: e.target.value } : item,
                        ),
                      )
                    }
                    className="font-mono"
                  />
                  <div className="flex items-center gap-1 @min-[580px]/editor:col-span-3">
                    <select
                      value={field.fieldType}
                      onChange={(e) =>
                        setFields((prev) =>
                          prev.map((item, i) =>
                            i === idx
                              ? { ...item, fieldType: Number(e.target.value) }
                              : item,
                          ),
                        )
                      }
                      className="flex h-9 min-w-0 flex-1 rounded-lg border border-border bg-surface px-2 text-xs text-fg"
                    >
                      <option value={0}>文本</option>
                      <option value={1}>隐藏</option>
                    </select>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      onClick={() =>
                        setFields((prev) => prev.filter((_, i) => i !== idx))
                      }
                    >
                      <Trash2 className="h-3.5 w-3.5 text-fg-subtle" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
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
