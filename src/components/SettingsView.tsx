import { NetworkPanel, NetworkRecords, useNetworkSettings } from "./NetworkPanel";
import { BackupPanel } from "./BackupPanel";
import { SignupPreferences } from "./SignupPreferences";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { subscribe } from "@/lib/events";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  ArrowLeftRight,
  RefreshCw,
  ArrowLeft,
  CircleUserRound,
  CircleHelp,
  Globe,
  Info,
  Check,
  Copy,
  Crosshair,
  Download,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  FolderOpen,
  HardDrive,
  KeyRound,
  Keyboard,
  UserPlus,
  Lock,
  LogOut,
  Monitor,
  Moon,
  Shield,
  Sun,
  Trash2,
  Upload,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, SecretInput } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  api,
  type AdminPrivilegeStatusDto,
  type AutoTypeSettingsDto,
  type DataStorageInfoDto,
  type DesktopBehaviorDto,
  type DiagnosticLogStatusDto,
  type HotkeyStatusDto,
  type ImportPreviewDto,
  type ImportProgressDto,
  type LatestReleaseInfoDto,
  type PinStatusDto,
  type SecuritySettingsDto,
  type TargetDataDirInspectDto,
  type TargetWindowInfo,
  type UpdateProgressDto,
  type VaultExportFormat,
  type VaultSnapshot,
  type Win11PasskeyStatusDto,
  type WinHelloStatusDto,
} from "@/lib/tauri";
import {
  applyThemePreference,
  getSystemResolvedScheme,
  readThemePreference,
  type ThemePreference,
} from "@/lib/theme";

interface SettingsViewProps {
  onBack: () => void;
  sidebarCollapsed: boolean;
  syncStatus: React.ReactNode;
  snapshot: VaultSnapshot;
  onLock: () => Promise<void>;
  onLogout: () => Promise<void>;
}

const settingsGroups = [
  { label: "基础设置", tabs: [
    { id: "general", label: "外观与启动", desc: "设置主题、系统托盘和启动权限", icon: Monitor },
    { id: "account", label: "账号与同步", desc: "查看当前密码库，调整后台同步频率", icon: CircleUserRound },
    { id: "security", label: "安全与解锁", desc: "管理解锁方式、自动锁定和剪贴板清理", icon: Shield },
  ] },
  { label: "登录与填充", tabs: [
    { id: "autofill", label: "浏览器填充", desc: "支持 Chrome、Edge、Chromium 系浏览器和 Firefox（实验性）。点击 HTTPS 登录框时提供建议，选择后填入但不自动提交。默认和主域名规则允许同一主机的不同端口，优先匹配同端口。同一主域名下的跨子域登录会直接列出匹配账号，仅支持标准 HTTPS 端口。请核对接收网站后点选填入。无法确认来源时请打开网站的独立登录页。", icon: Globe },
    { id: "desktop", label: "桌面填充", desc: "全局快捷键呼出浮窗，回车填入账号和密码，移动鼠标或按键可中止。完整填充后会记住选择，可在快捷浮窗中清除。桌面应用不会自动弹出建议。", icon: Keyboard },
    { id: "signup", label: "注册助手", desc: "常用信息仅在本机加密保存，每类最多 30 条。移除常用信息不会删除密码库条目。", icon: UserPlus },
    { id: "passkey", label: "通行密钥", desc: "管理 Windows 11 通行密钥提供程序", icon: Fingerprint },
  ] },
  { label: "数据管理", tabs: [
    { id: "storage", label: "存储与备份", desc: "密码库缓存、快捷填充规则、安全与热键配置保存在 vault.db 中。解锁时和运行期间每小时检查自动备份，锁定时顺延。", icon: HardDrive },
    { id: "transfer", label: "导入与导出", desc: "导出文件在本机生成。导入支持 Chrome、Edge 的 CSV 和 Bitwarden 明文 JSON，可先预览、去重并指定分组。", icon: ArrowLeftRight },
  ] },
  { label: "应用维护", tabs: [
    { id: "diagnostics", label: "诊断与反馈", desc: "按域名查看自动填充记录和未填原因。报告包含运行环境、系统异常和操作摘要，仅在本机生成。", icon: Activity },
    { id: "about", label: "关于与更新", desc: "查看版本、检查更新或卸载 LiteWarden", icon: Info },
  ] },
] as const;

const settingsNav = settingsGroups.flatMap(group => [...group.tabs]);
type SettingsTab = typeof settingsNav[number]["id"];

export function SettingsView({ snapshot, onLock, onLogout, onBack, sidebarCollapsed, syncStatus }: SettingsViewProps) {
  const [activeTab, setActiveTab] = useState<SettingsTab>("general");
  const [theme, setTheme] = useState<ThemePreference>(() => readThemePreference());
  const [systemScheme, setSystemScheme] = useState<"light" | "dark">(() =>
    getSystemResolvedScheme(),
  );
  const [hotkey, setHotkey] = useState<HotkeyStatusDto | null>(null);
  const [autoTypeSettings, setAutoTypeSettings] = useState<AutoTypeSettingsDto>({
    browserPopup: {
      enabled: true, username: true, password: true, showLocked: false, followPassword: true, autoTotp: true,
      delayMs: 80, maxRows: 5, excludedHosts: [], desktopVisual: true, excludedApps: [],
    },
    hideOnBlur: true,
    tabDelayMs: 90,
    charDelayMs: 11,
    defaultSequence: "{USERNAME}{TAB}{PASSWORD}",
  });
  const [seqDraft, setSeqDraft] = useState("{USERNAME}{TAB}{PASSWORD}");
  const [excludedApp, setExcludedApp] = useState("");
  const [excludedSite, setExcludedSite] = useState("");
  const [popupError, setPopupError] = useState("");
  const popup = autoTypeSettings.browserPopup;
  const changePopup = (patch: Partial<typeof popup>) => {
    setPopupError("");
    void updateAutoTypeOption({ browserPopup: { ...popup, ...patch } });
  };
  const excludeSite = () => {
    try {
      const raw = excludedSite.trim();
      const url = new URL(raw.includes("://") ? raw : "https://" + raw);
      if (!url.hostname || url.hostname.includes("*") || !["https:", "http:"].includes(url.protocol)) {
        throw new Error();
      }
      changePopup({ excludedHosts: [...new Set([...popup.excludedHosts, url.hostname])] });
      setExcludedSite("");
    } catch {
      setPopupError("请输入完整域名，例如 login.example.com");
    }
  };
  const [seqSavedTip, setSeqSavedTip] = useState(false);
  const [recordingHotkey, setRecordingHotkey] = useState(false);
  const [hotkeyMessage, setHotkeyMessage] = useState<string | null>(null);
  const [draggingProbe, setDraggingProbe] = useState(false);
  const [probedWindow, setProbedWindow] = useState<TargetWindowInfo | null>(null);
  const [copiedRule, setCopiedRule] = useState(false);
  const [isElevated, setIsElevated] = useState(false);
  const [adminStatus, setAdminStatus] = useState<AdminPrivilegeStatusDto>({
    isElevated: false,
    taskAuthorized: false,
    preferAdmin: false,
  });
  const [adminBusy, setAdminBusy] = useState(false);
  const [elevateError, setElevateError] = useState<string | null>(null);

  // 自动锁定与剪贴板策略
  const [securitySettings, setSecuritySettings] = useState<SecuritySettingsDto>({
    autoLockMode: "idle",
    autoLockMinutes: 15,
    clipboardClearSecs: 30,
  });
  const [lockMinsInput, setLockMinsInput] = useState("15");
  const [clipSecsInput, setClipSecsInput] = useState("30");
  const [securityTip, setSecurityTip] = useState<string | null>(null);

  // 快速 PIN 状态
  const [pinStatus, setPinStatus] = useState<PinStatusDto>({
    enabled: false,
    policy: { maxAttempts: 5, requireMasterOnRestart: false, minLength: 4 },
    failedAttempts: 0,
    remainingAttempts: 5,
  });
  const [pinEditorOpen, setPinEditorOpen] = useState(false);
  const [pinMasterPassword, setPinMasterPassword] = useState("");
  const [showPinMaster, setShowPinMaster] = useState(false);
  const [newPin, setNewPin] = useState("");
  const [confirmPin, setConfirmPin] = useState("");
  const [showNewPin, setShowNewPin] = useState(false);
  const [pinSaving, setPinSaving] = useState(false);
  const [pinNotice, setPinNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Windows Hello 生物识别解锁状态
  const [winHello, setWinHello] = useState<WinHelloStatusDto>({
    available: false,
    enabled: false,
    reason: "",
  });
  const [whEditorOpen, setWhEditorOpen] = useState(false);
  const [whMasterPassword, setWhMasterPassword] = useState("");
  const [showWhMaster, setShowWhMaster] = useState(false);
  const [whSaving, setWhSaving] = useState(false);
  const [whNotice, setWhNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // 桌面常驻与开机自启
  const [desktopBehavior, setDesktopBehavior] = useState<DesktopBehaviorDto>({
    closeToTray: true,
    autostartEnabled: false,
  });
  const [desktopTip, setDesktopTip] = useState<string | null>(null);
  const [passkeyStatus, setPasskeyStatus] = useState<Win11PasskeyStatusDto | null>(null);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyMsg, setPasskeyMsg] = useState<string | null>(null);
  const [passkeyErr, setPasskeyErr] = useState<string | null>(null);
  const [confirmUninstall, setConfirmUninstall] = useState(false);
  const [uninstallBusy, setUninstallBusy] = useState(false);
  const [uninstallErr, setUninstallErr] = useState<string | null>(null);
  const [exportFormat, setExportFormat] = useState<VaultExportFormat>("encryptedJson");
  const [exportMasterPwd, setExportMasterPwd] = useState("");
  const [exportBackupPwd, setExportBackupPwd] = useState("");
  const [exportIncludeDeleted, setExportIncludeDeleted] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [exportMsg, setExportMsg] = useState<string | null>(null);
  const [exportErr, setExportErr] = useState<string | null>(null);
  const [appVersion, setAppVersion] = useState<string>("0.1.1");
  const [syncIntervalMins, setSyncIntervalMins] = useState<number>(15);
  const [storageInfo, setStorageInfo] = useState<DataStorageInfoDto | null>(null);
  const [storageBusy, setStorageBusy] = useState(false);
  const [storageMsg, setStorageMsg] = useState<string | null>(null);
  const [storageErr, setStorageErr] = useState<string | null>(null);
  const [pendingConflictTarget, setPendingConflictTarget] =
    useState<TargetDataDirInspectDto | null>(null);
  const [diagStatus, setDiagStatus] = useState<DiagnosticLogStatusDto | null>(null);
  const [showHistory, setShowHistory] = useState<"autofill" | "network" | null>(null);
  const network = useNetworkSettings(activeTab === "about");
  const historyTrigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!showHistory) historyTrigger.current?.focus({ preventScroll: true });
  }, [showHistory]);
  const [diagBusy, setDiagBusy] = useState(false);
  const [diagMsg, setDiagMsg] = useState<string | null>(null);
  const [diagErr, setDiagErr] = useState<string | null>(null);
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<LatestReleaseInfoDto | null>(null);
  const [updateErr, setUpdateErr] = useState<string | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressDto | null>(null);
  const [importPreview, setImportPreview] = useState<ImportPreviewDto | null>(null);
  const [importFolderId, setImportFolderId] = useState<string>("");
  const [importSkipDup, setImportSkipDup] = useState(true);
  const [importBusy, setImportBusy] = useState(false);
  const [importProgress, setImportProgress] = useState<ImportProgressDto | null>(null);
  const [importMsg, setImportMsg] = useState<string | null>(null);
  const [importErr, setImportErr] = useState<string | null>(null);

  useEffect(() => {
    void getVersion().then(setAppVersion).catch(() => {});
    void api.getHotkeyStatus().then(setHotkey).catch(() => {});
    void api.isRunningElevated().then(setIsElevated).catch(() => {});
    void api
      .getAdminPrivilegeStatus()
      .then((s) => {
        setAdminStatus(s);
        setIsElevated(s.isElevated);
      })
      .catch(() => {});
    void api.getPinStatus().then(setPinStatus).catch(() => {});
    void api.getWinHelloStatus().then(setWinHello).catch(() => {});
    void api.getDesktopBehavior().then(setDesktopBehavior).catch(() => {});
    void api.getWin11PasskeyStatus().then(setPasskeyStatus).catch(() => {});
    void api.getDataStorageInfo().then(setStorageInfo).catch(() => {});
    void api.getDiagnosticLogStatus().then(setDiagStatus).catch(() => {});
    void api
      .getSyncSettings()
      .then((s) => setSyncIntervalMins(s.intervalMins))
      .catch(() => {});
    void api
      .getSecuritySettings()
      .then((s) => {
        setSecuritySettings(s);
        setLockMinsInput(String(s.autoLockMinutes));
        setClipSecsInput(String(s.clipboardClearSecs));
      })
      .catch(() => {});
    void api
      .getAutoTypeSettings()
      .then((s) => {
        setAutoTypeSettings(s);
        setSeqDraft(s.defaultSequence);
      })
      .catch(() => {});

    const unsubscribe = [
      subscribe<AutoTypeSettingsDto>("autotype-settings-changed", (event) => {
        setAutoTypeSettings(event.payload);
        setSeqDraft(event.payload.defaultSequence);
      }),
      subscribe<PinStatusDto>("pin-status-changed", (event) => {
        setPinStatus(event.payload);
      }),
      subscribe<SecuritySettingsDto>("security-settings-changed", (event) => {
        setSecuritySettings(event.payload);
        setLockMinsInput(String(event.payload.autoLockMinutes));
        setClipSecsInput(String(event.payload.clipboardClearSecs));
      }),
      subscribe<WinHelloStatusDto>("winhello-status-changed", (event) => {
        setWinHello(event.payload);
      }),
    ];
    return () => unsubscribe.forEach((off) => off());
  }, []);

  const updateSecurityOption = async (patch: Partial<SecuritySettingsDto>) => {
    try {
      const updated = await api.setSecuritySettings(patch);
      setSecuritySettings(updated);
      setLockMinsInput(String(updated.autoLockMinutes));
      setClipSecsInput(String(updated.clipboardClearSecs));
      setSecurityTip("策略已保存并生效");
      window.setTimeout(() => setSecurityTip(null), 1600);
    } catch {
      // 忽略异常
    }
  };

  const handleSavePin = async (e: FormEvent) => {
    e.preventDefault();
    setPinNotice(null);
    if (!pinMasterPassword) {
      setPinNotice({ kind: "err", text: "请先输入当前主密码进行身份核验" });
      return;
    }
    if (newPin.length < 4) {
      setPinNotice({ kind: "err", text: "PIN 长度至少需要 4 位" });
      return;
    }
    if (newPin !== confirmPin) {
      setPinNotice({ kind: "err", text: "两次输入的 PIN 不一致" });
      return;
    }
    setPinSaving(true);
    try {
      const updated = await api.setPin(pinMasterPassword, newPin, pinStatus.policy);
      setPinStatus(updated);
      setPinMasterPassword("");
      setNewPin("");
      setConfirmPin("");
      setPinEditorOpen(false);
      setPinNotice({ kind: "ok", text: "快捷 PIN 已启用" });
      window.setTimeout(() => setPinNotice(null), 2000);
    } catch (err) {
      setPinNotice({ kind: "err", text: typeof err === "string" ? err : String(err) });
    } finally {
      setPinSaving(false);
    }
  };

  const handleClearPin = async () => {
    setPinNotice(null);
    try {
      const updated = await api.clearPin();
      setPinStatus(updated);
      setPinEditorOpen(false);
      setPinNotice({ kind: "ok", text: "已清除快捷 PIN" });
      window.setTimeout(() => setPinNotice(null), 2000);
    } catch (err) {
      setPinNotice({ kind: "err", text: typeof err === "string" ? err : String(err) });
    }
  };

  const handleEnableWinHello = async (e: FormEvent) => {
    e.preventDefault();
    setWhNotice(null);
    if (!whMasterPassword) {
      setWhNotice({ kind: "err", text: "请先输入当前主密码进行身份核验" });
      return;
    }
    setWhSaving(true);
    try {
      const updated = await api.enableWinHello(whMasterPassword);
      setWinHello(updated);
      setWhMasterPassword("");
      setWhEditorOpen(false);
      setWhNotice({ kind: "ok", text: "Windows Hello 已启用" });
      window.setTimeout(() => setWhNotice(null), 2200);
    } catch (err) {
      setWhNotice({ kind: "err", text: typeof err === "string" ? err : String(err) });
    } finally {
      setWhSaving(false);
    }
  };

  const handleDisableWinHello = async () => {
    setWhNotice(null);
    try {
      const updated = await api.disableWinHello();
      setWinHello(updated);
      setWhEditorOpen(false);
      setWhNotice({ kind: "ok", text: "已停用 Windows Hello" });
      window.setTimeout(() => setWhNotice(null), 2000);
    } catch (err) {
      setWhNotice({ kind: "err", text: typeof err === "string" ? err : String(err) });
    }
  };

  const updateDesktopBehavior = async (patch: Partial<DesktopBehaviorDto>) => {
    try {
      const updated = await api.setDesktopBehavior(patch);
      setDesktopBehavior(updated);
      setDesktopTip("设置已生效");
      window.setTimeout(() => setDesktopTip(null), 1600);
    } catch (err) {
      setDesktopTip(typeof err === "string" ? err : String(err));
      window.setTimeout(() => setDesktopTip(null), 3000);
    }
  };

  const updateAutoTypeOption = async (patch: Partial<AutoTypeSettingsDto>) => {
    try {
      const next = await api.setAutoTypeSettings(patch);
      setAutoTypeSettings(next);
      if (patch.defaultSequence !== undefined) {
        setSeqDraft(next.defaultSequence);
        setSeqSavedTip(true);
        window.setTimeout(() => setSeqSavedTip(false), 1600);
      }
    } catch (err) {
      if (patch.browserPopup) setPopupError(String(err));
    }
  };

  const applyHotkey = async (shortcut: string) => {
    setHotkeyMessage(null);
    try {
      const next = await api.setGlobalHotkey(shortcut);
      setHotkey(next);
      setHotkeyMessage(
        next.registered
          ? `全局快捷键已切换为 ${next.shortcut} 并立即生效`
          : `${next.shortcut} 当前仍被其他软件占用，请换一个组合键`,
      );
    } catch (err) {
      setHotkeyMessage(typeof err === "string" ? err : String(err));
    }
  };

  useEffect(() => {
    if (!recordingHotkey) return;
    const onKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();

      if (e.key === "Escape") {
        setRecordingHotkey(false);
        return;
      }

      const modKeys = ["Control", "Alt", "Shift", "Meta"];
      if (modKeys.includes(e.key)) {
        return;
      }

      const parts: string[] = [];
      if (e.ctrlKey) parts.push("Ctrl");
      if (e.altKey) parts.push("Alt");
      if (e.shiftKey) parts.push("Shift");
      if (e.metaKey) parts.push("Win");

      let keyName = e.key;
      if (e.code === "Space" || e.key === " ") keyName = "Space";
      else if (e.code.startsWith("Key")) keyName = e.code.slice(3);
      else if (e.code.startsWith("Digit")) keyName = e.code.slice(5);
      else if (e.code === "Backquote") keyName = "`";
      else if (e.code === "Backslash") keyName = "\\";
      else if (e.code === "Semicolon") keyName = ";";
      else if (e.code === "Slash") keyName = "/";
      else if (/^F([1-9]|1[0-2])$/.test(e.code)) keyName = e.code;

      parts.push(keyName);
      setRecordingHotkey(false);
      void applyHotkey(parts.join(" + "));
    };

    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [recordingHotkey]);

  const startSettingsDragProbe = async () => {
    if (draggingProbe) return;
    setDraggingProbe(true);
    try {
      const info = await api.waitForDragProbe();
      if (info) {
        setProbedWindow(info);
      }
    } catch {
      // 忽略探测异常
    } finally {
      setDraggingProbe(false);
    }
  };

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onMediaChange = (e: MediaQueryListEvent) => {
      setSystemScheme(e.matches ? "dark" : "light");
    };
    const onStorage = (e: StorageEvent) => {
      if (e.key === "color-scheme") {
        const next = readThemePreference();
        setTheme(next);
        applyThemePreference(next);
      }
    };
    media.addEventListener("change", onMediaChange);
    window.addEventListener("storage", onStorage);
    return () => {
      media.removeEventListener("change", onMediaChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const selectTheme = (next: ThemePreference) => {
    setTheme(next);
    applyThemePreference(next);
  };

  const settingsBody = useRef<HTMLDivElement>(null);
  useEffect(() => {
    setRecordingHotkey(false);
    setPopupError("");
    if (settingsBody.current) settingsBody.current.scrollTop = 0;
  }, [activeTab]);

  useEffect(() => {
    function back(event: KeyboardEvent) {
      if (event.key !== "Escape" || event.isComposing || event.defaultPrevented || recordingHotkey || document.querySelector("dialog[open]")) return;
      if (showHistory) setShowHistory(null);
      else onBack();
    }
    window.addEventListener("keydown", back);
    return () => window.removeEventListener("keydown", back);
  }, [onBack, showHistory, recordingHotkey]);

  const currentNav = settingsNav.find((n) => n.id === activeTab) ?? settingsNav[0];

  return (
    <>
    {showHistory === "autofill" && <AutofillHistory onBack={() => setShowHistory(null)} onStatus={setDiagStatus} />}
    {showHistory === "network" && (
      <HistoryPage title="本机联网记录" backLabel="返回关于与更新" onBack={() => setShowHistory(null)}
        subtitle="最近 100 次请求尝试 · 已放行不代表请求成功"
        busy={network.busy} count={network.data?.events.length} onRefresh={() => void network.load()}
        action={<button type="button" disabled={network.busy || !network.data?.events.length}
          className="flex items-center gap-1 text-danger disabled:opacity-50" onClick={() => void network.load(null, true)}>
          <Trash2 size={14} />清空记录
        </button>}>
        <p className="border-t border-border px-4 py-2 text-xs leading-5 text-fg-muted">
          记录仅保存在内存中，关闭记录、退出账号或结束进程时清空。分享截图前请遮挡自建服务器域名。
        </p>
        <NetworkRecords network={network} />
      </HistoryPage>
    )}
    <div className={showHistory ? "hidden" : "flex h-full min-w-0 flex-col overflow-hidden @min-[760px]/tools:flex-row"}>
      <aside className={`hidden shrink-0 flex-col border-r border-border bg-surface-muted/60 @min-[760px]/tools:flex ${sidebarCollapsed ? "w-14" : "w-40 lg:w-46"}`}>
        <div className="border-b border-border p-2">
          <button type="button" onClick={onBack} title="返回密码库 (Esc)" aria-label="返回密码库"
            className={`flex w-full items-center gap-2 rounded-lg py-2 text-[13px] font-medium hover:bg-surface-muted ${sidebarCollapsed ? "justify-center" : "px-2"}`}>
            <ArrowLeft size={16} />{!sidebarCollapsed && "返回密码库"}
          </button>
        </div>
        <nav aria-label="设置分类" className="lw-scroll min-h-0 flex-1 space-y-4 overflow-y-auto px-2 py-3">
          {settingsGroups.map(group => (
            <div key={group.label} className="space-y-0.5">
              <h3 className={sidebarCollapsed ? "sr-only" : "px-2 pb-1 text-xs font-semibold text-fg-subtle"}>{group.label}</h3>
              {group.tabs.map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  aria-current={activeTab === id ? "page" : undefined}
                  title={label} aria-label={label}
                  className={`flex w-full items-center gap-2 rounded-lg py-2 text-[13px] font-medium transition-colors hover:bg-surface-muted aria-[current=page]:bg-primary-soft aria-[current=page]:font-semibold aria-[current=page]:text-primary ${sidebarCollapsed ? "justify-center" : "px-2"}`}
                >
                  <Icon size={16} />{!sidebarCollapsed && label}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="border-t border-border p-2">{syncStatus}</div>
      </aside>
      <div className="flex shrink-0 items-center justify-between gap-3 border-b border-border bg-surface px-4 py-2 text-sm @min-[760px]/tools:hidden">
        <button type="button" onClick={onBack} className="flex items-center gap-1 text-xs"><ArrowLeft size={16} />返回密码库</button>
        <select className="rounded-lg border border-border bg-surface-muted px-3 py-1.5" aria-label="设置分类"
          value={activeTab} onChange={e => setActiveTab(e.target.value as SettingsTab)}>
          {settingsGroups.map(group => (
            <optgroup key={group.label} label={group.label}>
              {group.tabs.map(tab => <option key={tab.id} value={tab.id}>{tab.label}</option>)}
            </optgroup>
          ))}
        </select>
      </div>
      <div ref={settingsBody} className="lw-settings @container/settings lw-scroll min-h-0 min-w-0 flex-1 overflow-y-auto p-3 @min-[620px]/tools:p-5 @min-[1080px]/tools:px-8">
        <div className="mx-auto max-w-4xl space-y-3.5">
          <header>
            <details key={currentNav.id} className="group">
              <summary className="flex w-fit cursor-pointer list-none items-center gap-2 rounded-md" title="展开或收起说明">
                <h2 className="text-base font-semibold text-fg">{currentNav.label}</h2>
                <CircleHelp size={15} aria-hidden="true" className="text-fg-subtle group-hover:text-primary group-open:text-primary" />
              </summary>
              <p className="mt-1.5 max-w-prose text-xs leading-5 text-fg-muted">{currentNav.desc}</p>
            </details>
          </header>

          {activeTab === "general" && (
            <div className="space-y-3">
              {/* 外观设置：三态主题控制 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3">
          <h3 className="text-sm font-semibold text-fg">主题</h3>
          <div className="grid gap-2 @min-[460px]/settings:grid-cols-3">
            {([
              { id: "system", label: "跟随系统", icon: Monitor },
              { id: "light", label: "浅色", icon: Sun },
              { id: "dark", label: "深色", icon: Moon },
            ] as const).map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                type="button"
                aria-pressed={theme === id}
                onClick={() => selectTheme(id)}
                className="group rounded-lg border border-border p-2 text-left text-xs font-medium hover:border-primary/60 aria-pressed:border-primary aria-pressed:bg-primary-soft"
              >
                <div aria-hidden="true" className="mb-2 hidden h-12 overflow-hidden rounded-md border border-border @min-[460px]/settings:flex">
                  {(id === "system" ? ["light", "dark"] : [id]).map(scheme => (
                    <div key={scheme} style={{ colorScheme: scheme }} className="flex flex-1 bg-bg">
                      <div className="w-1/4 space-y-1.5 border-r border-border bg-surface p-1.5">
                        <div className="h-1.5 rounded bg-primary" />
                        <div className="h-1 rounded bg-fg-subtle/40" />
                        <div className="h-1 rounded bg-fg-subtle/40" />
                      </div>
                      <div className="flex-1 space-y-1 p-1.5">
                        <div className="h-1.5 w-1/2 rounded bg-fg/70" />
                        <div className="h-2.5 rounded border border-border bg-surface" />
                        <div className="h-2.5 rounded border border-border bg-surface" />
                      </div>
                    </div>
                  ))}
                </div>
                <span className="flex items-center gap-1.5 px-1 py-0.5 group-aria-pressed:text-primary">
                  <Icon size={15} />{label}
                  {id === "system" && <span className="text-fg-muted">· {systemScheme === "dark" ? "深色" : "浅色"}</span>}
                  {theme === id && <Check size={15} className="ml-auto" />}
                </span>
              </button>
            ))}
          </div>
        </section>
        <section className="rounded-xl border border-border bg-surface px-4 pt-4 pb-1 text-xs">
          <h3 className="text-sm font-semibold text-fg">启动与托盘</h3>
          {/* 桌面常驻与启动 */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex w-full flex-col divide-y divide-border">
              <label className="flex flex-row-reverse items-center justify-between gap-3 py-3 cursor-pointer select-none text-[13px] text-fg">
                <input
                  type="checkbox" role="switch"
                  checked={desktopBehavior.closeToTray}
                  onChange={(e) =>
                    void updateDesktopBehavior({ closeToTray: e.target.checked })
                  }
                  className="size-4 shrink-0 accent-primary"
                />
                关闭主窗口时最小化到系统托盘
              </label>
              <label className="flex flex-row-reverse items-center justify-between gap-3 py-3 cursor-pointer select-none text-[13px] text-fg">
                <input
                  type="checkbox" role="switch"
                  checked={desktopBehavior.autostartEnabled}
                  onChange={(e) =>
                    void updateDesktopBehavior({ autostartEnabled: e.target.checked })
                  }
                  className="size-4 shrink-0 accent-primary"
                />
                开机静默启动到系统托盘
              </label>
            </div>
            {desktopTip && <Badge variant="success">{desktopTip}</Badge>}
          </div>

        </section>
        <section className="rounded-xl border border-border bg-surface p-4 text-xs">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-primary" />
                <div>
                  <div className="text-sm font-semibold text-fg">管理员运行</div>
                  <div className="text-xs leading-5 text-fg-muted">
                    授权后，手动启动和开机自启都使用管理员权限，可向高权限应用填充。
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2.5">
                <Badge variant={adminStatus.taskAuthorized && adminStatus.preferAdmin ? "success" : "default"}>
                  {adminStatus.taskAuthorized && adminStatus.preferAdmin ? "已授权" : "未授权"}
                </Badge>
                <label className="relative inline-flex items-center cursor-pointer select-none">
                  <input
                    type="checkbox" role="switch"
                    aria-label="默认以管理员身份运行"
                    checked={adminStatus.preferAdmin && adminStatus.taskAuthorized}
                    disabled={adminBusy}
                    onChange={async (e) => {
                      const next = e.target.checked;
                      setAdminBusy(true);
                      setElevateError(null);
                      try {
                        const updated = await api.setAdminPrivilegeMode(next, next);
                        setAdminStatus(updated);
                        setIsElevated(updated.isElevated);
                        setDesktopTip(
                          next
                            ? updated.isElevated
                              ? "已授权一次管理员启动：以后启动与自启均免 UAC 自动提权"
                              : "已授权：正在以管理员身份重启接管..."
                            : "已关闭默认管理员运行（下次启动恢复普通权限）",
                        );
                      } catch (err) {
                        setElevateError(typeof err === "string" ? err : String(err));
                      } finally {
                        setAdminBusy(false);
                      }
                    }}
                    className="h-4 w-4 accent-primary cursor-pointer"
                  />
                </label>
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-2 text-[11px] text-fg-muted">
              <span>
                当前进程状态：
                <strong className={isElevated ? "text-success" : "text-fg"}>
                  {isElevated ? "管理员权限运行中" : "标准用户权限"}
                </strong>
              </span>
              {!isElevated && (
                <Button
                  variant="outline"
                  size="sm"
                  disabled={adminBusy}
                  onClick={async () => {
                    setAdminBusy(true);
                    setElevateError(null);
                    try {
                      if (!(adminStatus.taskAuthorized && adminStatus.preferAdmin)) {
                        await api.setAdminPrivilegeMode(true, true);
                      } else {
                        await api.relaunchAsAdmin();
                      }
                    } catch (err) {
                      setElevateError(typeof err === "string" ? err : String(err));
                      setAdminBusy(false);
                    }
                  }}
                  className="h-6 px-2 text-[11px]"
                >
                  {adminStatus.taskAuthorized && adminStatus.preferAdmin ? "免 UAC 重启为管理员" : "授权一次并重启"}
                </Button>
              )}
            </div>
            {elevateError && <div className="text-[11px] text-danger">{elevateError}</div>}
          </div>

        </section>
          </div>
        )}

        {activeTab === "account" && (
          <div className="space-y-3">
        <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
          <h3 className="text-sm font-semibold text-fg">当前密码库</h3>
          <div className="divide-y divide-border text-[13px] [&>div]:py-2.5 [&>div]:items-center [&>div>span:first-child]:shrink-0">
            <div className="flex justify-between gap-2">
              <span className="text-fg-subtle">账号邮箱</span>
              <span className="min-w-0 truncate font-medium text-fg" title={snapshot.profile.email}>{snapshot.profile.email}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-subtle">服务端地址</span>
              <span className="truncate font-mono text-fg" title={snapshot.profile.serverUrl}>{snapshot.profile.serverUrl}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-subtle">已同步条目</span>
              <span className="text-fg">
                {snapshot.ciphers.length} 条（{snapshot.folders.length} 个分组）
              </span>
            </div>
            {snapshot.syncedAt && (
              <div className="flex justify-between gap-2">
                <span className="text-fg-subtle">最近同步</span>
                <span className="text-fg">
                  {new Date(snapshot.syncedAt).toLocaleString("zh-CN")}
                </span>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="sync-interval" className="text-fg-subtle">
                后台自动同步频率
              </label>
              <select
                id="sync-interval"
                value={syncIntervalMins}
                onChange={async (e) => {
                  const val = Number(e.target.value);
                  setSyncIntervalMins(val);
                  try {
                    const updated = await api.setSyncSettings(val);
                    setSyncIntervalMins(updated.intervalMins);
                  } catch {
                    // 忽略异常
                  }
                }}
                className="h-7 rounded-md border border-border bg-surface px-2 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
              >
                <option value={5}>每 5 分钟</option>
                <option value={15}>每 15 分钟（推荐）</option>
                <option value={30}>每 30 分钟</option>
                <option value={60}>每 60 分钟</option>
                <option value={0}>仅手动同步</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-3">
            <span className="mr-auto self-center text-xs text-fg-muted">退出账号不会删除已加密保存的本机草稿。</span>
            <Button variant="outline" size="sm" onClick={() => void onLock()}>
              <Lock className="h-3.5 w-3.5" />
              立即锁定
            </Button>
            <Button variant="danger" size="sm" onClick={() => void onLogout()}>
              <LogOut className="h-3.5 w-3.5" />
              退出并清除本地缓存
            </Button>
          </div>
        </section>
          </div>
        )}

        {activeTab === "security" && (
          <div className="space-y-3">
            {/* 安全与解锁（精简合一：快捷 PIN + 自动锁定策略 + 剪贴板自动清空） */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-fg">解锁方式</h3>
            {((pinNotice && pinNotice.kind === "ok") ||
              (whNotice && whNotice.kind === "ok")) && (
              <Badge variant="success">
                {pinNotice?.kind === "ok" ? pinNotice.text : whNotice?.text}
              </Badge>
            )}
          </div>

          {/* 快捷 PIN 行 */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[13px]">
              <KeyRound size={16} className="text-fg-muted" />
              快捷 PIN
              <Badge variant={pinStatus.enabled ? "success" : "default"}>{pinStatus.enabled ? "已启用" : "未启用"}</Badge>
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  setPinEditorOpen((v) => !v);
                  setPinNotice(null);
                }}
              >
                {pinEditorOpen ? "收起" : pinStatus.enabled ? "修改 PIN" : "设置 PIN"}
              </Button>
              {pinStatus.enabled && (
                <Button
                  type="button"
                  variant="danger"
                  size="sm"
                  onClick={() => void handleClearPin()}
                >
                  清除 PIN
                </Button>
              )}
            </div>
          </div>

          {/* 按需展开的 PIN 设置行（先核验主密码） */}
          {pinEditorOpen && (
            <form
              onSubmit={handleSavePin}
              className="space-y-2.5 rounded-lg border border-border bg-surface-muted/40 p-3"
            >
              <div className="relative">
                <Input
                  type={showPinMaster ? "text" : "password"}
                  autoComplete="current-password"
                  autoFocus
                  required
                  placeholder="输入当前主密码进行身份验证"
                  value={pinMasterPassword}
                  onChange={(e) => setPinMasterPassword(e.target.value)}
                  className="h-8 pr-8 text-xs"
                />
                <button
                  type="button"
                  onClick={() => setShowPinMaster((v) => !v)}
                  aria-label={showPinMaster ? "隐藏主密码" : "显示主密码"}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                >
                  {showPinMaster ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
              <div className="grid grid-cols-1 gap-2 @min-[560px]/settings:grid-cols-2">
                <div className="relative">
                  <Input
                    type={showNewPin ? "text" : "password"}
                    autoComplete="off"
                    required
                    placeholder="输入新 PIN（至少 4 位）"
                    value={newPin}
                    onChange={(e) => setNewPin(e.target.value)}
                    className="h-8 pr-8 text-xs"
                  />
                  <button
                    type="button"
                    onClick={() => setShowNewPin((v) => !v)}
                    aria-label={showNewPin ? "隐藏 PIN" : "显示 PIN"}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                  >
                    {showNewPin ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
                <SecretInput
                  label="确认 PIN"
                  autoComplete="off"
                  required
                  placeholder="再次确认新 PIN"
                  value={confirmPin}
                  onChange={(e) => setConfirmPin(e.target.value)}
                  className="h-8 text-xs"
                />
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-fg-subtle">
                  连续输错 5 次自动清除 PIN 并切回主密码
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setPinEditorOpen(false);
                      setPinMasterPassword("");
                      setNewPin("");
                      setConfirmPin("");
                      setPinNotice(null);
                    }}
                  >
                    取消
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={pinSaving || !pinMasterPassword || !newPin}
                  >
                    {pinSaving ? "核验并保存中..." : "验证并保存 PIN"}
                  </Button>
                </div>
              </div>
              {pinNotice && pinNotice.kind === "err" && (
                <div className="text-[11px] text-danger">{pinNotice.text}</div>
              )}
            </form>
          )}

          {/* Windows Hello 生物识别解锁行 */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 pt-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-[13px]">
                <Fingerprint size={16} className="text-fg-muted" />
                Windows Hello
                <Badge variant={winHello.enabled ? "success" : "default"}>
                  {winHello.enabled ? "已启用" : winHello.available ? "未启用" : "系统未配置"}
                </Badge>
              </div>
              {!winHello.available && winHello.reason && (
                <div className="mt-0.5 text-[11px] text-fg-subtle">{winHello.reason}</div>
              )}
            </div>
            <div className="flex items-center gap-2">
              {!winHello.enabled ? (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!winHello.available}
                  onClick={() => {
                    setWhEditorOpen((v) => !v);
                    setWhNotice(null);
                  }}
                >
                  {whEditorOpen ? "收起" : "启用"}
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="danger"
                  size="sm"
                  onClick={() => void handleDisableWinHello()}
                >
                  停用
                </Button>
              )}
            </div>
          </div>

          {whEditorOpen && !winHello.enabled && (
            <form
              onSubmit={handleEnableWinHello}
              className="space-y-2 rounded-lg border border-border bg-surface-muted/40 p-3"
            >
              <div className="relative">
                <Input
                  type={showWhMaster ? "text" : "password"}
                  autoComplete="current-password"
                  autoFocus
                  required
                  placeholder="输入当前主密码，随后唤起 Windows Hello 确认本人身份"
                  value={whMasterPassword}
                  onChange={(e) => setWhMasterPassword(e.target.value)}
                  className="h-8 pr-8 text-xs"
                />
                <button
                  type="button"
                  onClick={() => setShowWhMaster((v) => !v)}
                  aria-label={showWhMaster ? "隐藏主密码" : "显示主密码"}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                >
                  {showWhMaster ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-fg-subtle">
                  仅使用系统 DPAPI 封装会话密钥，绝不保存明文主密码
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setWhEditorOpen(false);
                      setWhMasterPassword("");
                      setWhNotice(null);
                    }}
                  >
                    取消
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={whSaving || !whMasterPassword}
                  >
                    {whSaving ? "等待系统验证..." : "验证并启用"}
                  </Button>
                </div>
              </div>
              {whNotice && whNotice.kind === "err" && (
                <div className="text-[11px] text-danger">{whNotice.text}</div>
              )}
            </form>
          )}

        </section>
        <section className="space-y-3 rounded-xl border border-border bg-surface p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-fg">自动锁定与剪贴板</h3>
            {securityTip && <Badge variant="success">{securityTip}</Badge>}
          </div>
          {/* 自动锁定策略 & 剪贴板密码自动清空 */}
          <div className="divide-y divide-border text-[13px]">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
              <label htmlFor="auto-lock-mode">自动锁定</label>
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <select
                  id="auto-lock-mode"
                  value={securitySettings.autoLockMode}
                  onChange={(e) =>
                    void updateSecurityOption({
                      autoLockMode: e.target.value as "idle" | "system_lock_only",
                    })
                  }
                  className="flex h-9 min-w-0 flex-1 rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
                >
                  <option value="idle">闲置后锁定</option>
                  <option value="system_lock_only">仅锁屏或睡眠时锁定</option>
                </select>
                {securitySettings.autoLockMode === "idle" && (
                  <div className="flex shrink-0 items-center gap-1">
                    <Input
                      id="auto-lock-mins"
                      aria-label="闲置时长（分钟）"
                      type="text"
                      inputMode="numeric"
                      value={lockMinsInput}
                      onChange={(e) => {
                        const digits = e.target.value.replace(/\D/g, "");
                        if (digits === "") {
                          setLockMinsInput("");
                          return;
                        }
                        const num = Math.min(60, parseInt(digits, 10));
                        setLockMinsInput(num === 0 ? "" : String(num));
                      }}
                      onBlur={() => {
                        const parsed = parseInt(lockMinsInput, 10);
                        const clamped = Number.isNaN(parsed)
                          ? 15
                          : Math.min(60, Math.max(1, parsed));
                        void updateSecurityOption({ autoLockMinutes: clamped });
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          (e.currentTarget as HTMLInputElement).blur();
                        }
                      }}
                      className="h-9 w-16 px-2 text-center font-mono text-xs"
                    />
                    <span className="text-[11px] text-fg-muted">分钟</span>
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-3">
              <label htmlFor="clipboard-clear-secs">清空剪贴板密码</label>
              <div className="flex items-center gap-2 text-xs text-fg-muted">
              <span>0 表示不清空</span>
              <Input
                id="clipboard-clear-secs"
                type="text"
                inputMode="numeric"
                value={clipSecsInput}
                onChange={(e) => {
                  const digits = e.target.value.replace(/\D/g, "");
                  if (digits === "") {
                    setClipSecsInput("");
                    return;
                  }
                  const num = Math.min(300, parseInt(digits, 10));
                  setClipSecsInput(String(num));
                }}
                onBlur={() => {
                  const parsed = parseInt(clipSecsInput, 10);
                  const clamped =
                    Number.isNaN(parsed) || parsed <= 0
                      ? 0
                      : Math.min(300, Math.max(5, parsed));
                  void updateSecurityOption({ clipboardClearSecs: clamped });
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    (e.currentTarget as HTMLInputElement).blur();
                  }
                }}
                className="h-9 w-16 px-2 text-center font-mono text-xs"
              />
              <span>秒</span>
              </div>
            </div>
          </div>
        </section>
          </div>
        )}

        <SignupPreferences active={activeTab === "signup"} enabled={popup.enabled} onOpenAutofill={() => setActiveTab("autofill")} />

        {activeTab === "autofill" && (
          <div className="space-y-3">
            <section className="space-y-3 rounded-xl border border-border bg-surface p-4 text-xs">
              <label className="flex cursor-pointer items-center justify-between gap-3 text-sm font-semibold">
                <span className="flex items-center gap-2"><Globe size={16} className="text-primary" />浏览器账号建议</span>
                <input type="checkbox" role="switch" checked={popup.enabled} onChange={e => changePopup({ enabled: e.target.checked })} />
              </label>
              {popup.enabled && (
                <>
                  <p className="text-xs text-fg-muted">默认只显示匹配当前网站的账号。其他账号可通过搜索选择。</p>
                  <div className="divide-y divide-border border-t border-border">
                    {([
                      ["username", "在账号框显示建议", ""],
                      ["password", "在密码框显示建议并填入密码", ""],
                      ["followPassword", "分步登录时自动填入密码", "同一来源 · 90 秒内"],
                      ["autoTotp", "登录后自动填入动态码", "同一网站 · 90 秒内"],
                      ["showLocked", "锁定时显示解锁入口", ""],
                    ] as const).map(([key, label, note]) => (
                      <label key={key} className="flex min-h-10 cursor-pointer items-center justify-between gap-3 py-2 text-[13px]">
                        <span className="flex flex-wrap items-baseline gap-x-2">{label}
                          {note && <span className="text-xs text-fg-subtle">{note}</span>}
                        </span>
                        <input type="checkbox" role="switch" checked={popup[key]} onChange={e => changePopup({ [key]: e.target.checked })} />
                      </label>
                    ))}
                  </div>
                </>
              )}
            </section>
            {popup.enabled && (
              <section className="space-y-3 rounded-xl border border-border bg-surface p-4 text-xs">
                <h3 className="text-sm font-semibold">建议浮窗</h3>
                <div className="grid gap-3 @min-[500px]/settings:grid-cols-2 @min-[500px]/settings:gap-6">
                    <label className="flex items-center justify-between gap-2 text-[13px]">弹出延迟
                      <select className="h-8 w-28 rounded-lg border bg-surface px-2 text-xs" value={popup.delayMs}
                        onChange={e => changePopup({ delayMs: Number(e.target.value) })}>
                        {[80, 150, 250, 400, 600, 800].map(ms => <option key={ms} value={ms}>{ms} 毫秒</option>)}
                      </select>
                    </label>
                    <label className="flex items-center justify-between gap-2 text-[13px]">显示数量
                      <select className="h-8 w-28 rounded-lg border bg-surface px-2 text-xs" value={popup.maxRows}
                        onChange={e => changePopup({ maxRows: Number(e.target.value) })}>
                        {[1, 2, 3, 4, 5, 6, 7, 8].map(n => <option key={n} value={n}>{n} 个账号</option>)}
                      </select>
                    </label>
                </div>
                <div className="space-y-2 border-t border-border pt-3">
                  <div className="flex items-center gap-2">
                    <Input className="h-8 min-w-0 flex-1 text-xs" placeholder="排除网站，例如 login.example.com"
                      aria-label="排除网站" value={excludedSite} onChange={(e) => setExcludedSite(e.target.value)}
                      onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); excludeSite(); } }} />
                    <Button type="button" size="sm" variant="outline" disabled={!excludedSite.trim()} onClick={excludeSite}>排除</Button>
                  </div>
                  {popup.excludedHosts.map((host) => (
                    <div key={host} className="flex items-center justify-between gap-2">
                      <span className="truncate">{host}</span>
                      <button type="button" className="shrink-0 text-primary" onClick={() =>
                        changePopup({ excludedHosts: popup.excludedHosts.filter((h) => h !== host) })}>取消排除</button>
                    </div>
                  ))}
                </div>
              </section>
            )}
            {popupError && <p role="alert" className="text-xs text-danger">{popupError}</p>}
          </div>
        )}

        {activeTab === "desktop" && (
          <div className="space-y-3">
          {popupError && <p role="alert" className="text-xs text-danger">{popupError}</p>}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <label className="flex items-center justify-between text-sm font-semibold">
            填充时识别自绘登录框
            <input type="checkbox" role="switch" checked={popup.desktopVisual}
              onChange={e => changePopup({ desktopVisual: e.target.checked })} />
          </label>
          <p className="text-fg-muted">仅在手动填充且无法读取输入框时进行本机识别。排除的应用不使用视觉识别。</p>
          <div className="flex gap-2 border-t border-border pt-3">
            <input className="min-w-0 flex-1 rounded-lg border bg-transparent px-3 py-2" placeholder="应用进程名，如 example.exe"
              value={excludedApp} onChange={e => setExcludedApp(e.target.value)} />
            <Button type="button" disabled={!excludedApp.trim()} onClick={() => {
              const name = excludedApp.trim().split(/[\\/]/).pop()?.toLowerCase();
              if (!name) return;
              changePopup({ excludedApps: [...new Set([...popup.excludedApps, name.endsWith(".exe") ? name : name + ".exe"])] });
              setExcludedApp("");
            }}>排除应用</Button>
          </div>
          {popup.excludedApps.map(app => <div key={app} className="flex justify-between gap-2">
            <span className="truncate" title={app}>{app}</span>
            <button type="button" className="shrink-0 text-primary" onClick={() => changePopup({ excludedApps: popup.excludedApps.filter(v => v !== app) })}>取消排除</button>
          </div>)}
        </section>
            {/* 全局快捷键与拖拽识窗 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
              <Keyboard className="h-4 w-4 text-primary" />
              全局快捷键
            </div>
            {hotkey && (
              <Badge variant={hotkey.registered ? "success" : "danger"}>
                {hotkey.shortcut} · {hotkey.registered ? "已就绪" : "热键被占用"}
              </Badge>
            )}
          </div>
          <div className="space-y-2 border-t border-border pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-fg">呼出快捷浮窗</span>
              <Button
                variant={recordingHotkey ? "default" : "outline"}
                size="sm"
                onClick={() => setRecordingHotkey((v) => !v)}
              >
                {recordingHotkey ? "请直接按下组合键... (Esc 取消)" : "录制快捷键"}
              </Button>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-fg-subtle">快捷预设：</span>
              {["Ctrl + Alt + L", "Ctrl + Shift + Space", "Alt + Q", "Ctrl + Alt + Space"].map(
                (preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => void applyHotkey(preset)}
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] transition-colors cursor-pointer ${
                      hotkey?.shortcut === preset
                        ? "border-primary bg-primary-soft text-primary"
                        : "border-border bg-surface text-fg-muted hover:text-fg"
                    }`}
                  >
                    {preset}
                  </button>
                ),
              )}
            </div>
            {hotkeyMessage && (
              <div className="text-[11px] text-primary">{hotkeyMessage}</div>
            )}
          </div>

          <div className="border-t border-border pt-3">
            <label className="flex items-center justify-between gap-3 cursor-pointer select-none">
              <div>
                <div className="font-medium text-fg">快捷浮窗失焦后自动关闭</div>
                <div className="text-[11px] text-fg-muted">
                  关闭此选项后，浮窗将保持置顶。
                </div>
              </div>
              <input
                type="checkbox" role="switch"
                checked={autoTypeSettings.hideOnBlur}
                onChange={(e) => void updateAutoTypeOption({ hideOnBlur: e.target.checked })}
                className="h-4 w-4 shrink-0 accent-primary"
              />
            </label>
          </div>

        </section>
        <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
          <div className="space-y-3">
            <div className="text-sm font-semibold text-fg">输入节奏与默认序列</div>
            <div className="grid grid-cols-1 gap-3 @min-[560px]/settings:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="tab-delay-ms" className="block text-[11px] text-fg-muted">
                  Tab 切换输入框后等待（毫秒）
                </label>
                <Input
                  id="tab-delay-ms"
                  type="number"
                  min={10}
                  max={1500}
                  step={10}
                  value={autoTypeSettings.tabDelayMs}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    if (!Number.isNaN(v)) {
                      setAutoTypeSettings((s) => ({ ...s, tabDelayMs: v }));
                    }
                  }}
                  onBlur={() =>
                    void updateAutoTypeOption({ tabDelayMs: autoTypeSettings.tabDelayMs })
                  }
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="char-delay-ms" className="block text-[11px] text-fg-muted">
                  单字符输入间隔（毫秒，防丢字）
                </label>
                <Input
                  id="char-delay-ms"
                  type="number"
                  min={0}
                  max={200}
                  step={1}
                  value={autoTypeSettings.charDelayMs}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    if (!Number.isNaN(v)) {
                      setAutoTypeSettings((s) => ({ ...s, charDelayMs: v }));
                    }
                  }}
                  onBlur={() =>
                    void updateAutoTypeOption({ charDelayMs: autoTypeSettings.charDelayMs })
                  }
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label htmlFor="default-seq" className="text-[11px] text-fg-muted">
                  默认自动填充序列
                </label>
                {seqSavedTip && <span className="text-[11px] text-success">已保存</span>}
              </div>
              <div className="flex gap-2">
                <Input
                  id="default-seq"
                  type="text"
                  spellCheck={false}
                  value={seqDraft}
                  onChange={(e) => setSeqDraft(e.target.value)}
                  className="font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void updateAutoTypeOption({ defaultSequence: seqDraft })}
                >
                  保存
                </Button>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                {[
                  "{USERNAME}{TAB}{PASSWORD}",
                  "{USERNAME}{TAB}{PASSWORD}{ENTER}",
                  "{USERNAME}{TAB}{TAB}{PASSWORD}",
                ].map((tpl) => (
                  <button
                    key={tpl}
                    type="button"
                    onClick={() => void updateAutoTypeOption({ defaultSequence: tpl })}
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] transition-colors cursor-pointer ${
                      autoTypeSettings.defaultSequence === tpl
                        ? "border-primary bg-primary-soft text-primary"
                        : "border-border bg-surface text-fg-muted hover:text-fg"
                    }`}
                  >
                    {tpl}
                  </button>
                ))}
              </div>
              <details className="text-xs leading-5 text-fg-subtle">
                <summary className="cursor-pointer">可用占位符</summary>
                {"{USERNAME}"} {"{PASSWORD}"} {"{TOTP}"} {"{TAB}"} {"{SHIFT+TAB}"} {"{ENTER}"} {"{DELAY 200}"} {"{FIELD:名称}"}
              </details>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => void api.openQuickAccessPreview()}
            >
              预览快捷浮窗
            </Button>
            <Button
              variant={draggingProbe ? "default" : "secondary"}
              size="sm"
              onPointerDown={() => void startSettingsDragProbe()}
              className="cursor-crosshair"
            >
              <Crosshair className="h-3.5 w-3.5" />
              {draggingProbe ? "拖到目标窗口上松开鼠标..." : "按住拖动到任意窗口识窗"}
            </Button>
            {isElevated ? (
              <Badge variant="success">
                <Shield className="h-3 w-3" />
                管理员权限运行中
              </Badge>
            ) : (
              <Button
                variant="outline"
                size="sm"
                onClick={async () => {
                  setElevateError(null);
                  try {
                    await api.relaunchAsAdmin();
                  } catch (err) {
                    setElevateError(typeof err === "string" ? err : String(err));
                  }
                }}
              >
                <Shield className="h-3.5 w-3.5" />
                以管理员身份重启（支持管理员权限软件填充）
              </Button>
            )}
          </div>
          {elevateError && <div className="text-[11px] text-danger">{elevateError}</div>}

          {probedWindow && (
            <div className="space-y-1.5 rounded-lg border border-primary/25 bg-primary-soft/50 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-fg">识别结果</span>
                <div className="flex items-center gap-1">
                  {probedWindow.isBrowser && <Badge>浏览器</Badge>}
                  {probedWindow.isElevated && <Badge variant="amber">管理员提权 (UIPI)</Badge>}
                </div>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-fg-subtle">进程名</span>
                <span className="font-mono text-fg">{probedWindow.exeName || "未知"}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-fg-subtle">窗口标题</span>
                <span className="truncate text-fg">{probedWindow.title || "无标题"}</span>
              </div>
              {probedWindow.productName && (
                <div className="flex justify-between gap-2">
                  <span className="text-fg-subtle">产品元数据</span>
                  <span className="truncate text-fg">{probedWindow.productName}</span>
                </div>
              )}
              {probedWindow.browserUrl && (
                <div className="flex justify-between gap-2">
                  <span className="text-fg-subtle">识别到的网址</span>
                  <span className="truncate font-mono text-success">{probedWindow.browserUrl}</span>
                </div>
              )}
              {(probedWindow.exeName || probedWindow.title) && (() => {
                const encodeSeg = (s: string) =>
                  s
                    .replace(/%/g, "%25")
                    .replace(/\//g, "%2F")
                    .replace(/\?/g, "%3F")
                    .replace(/#/g, "%23")
                    .replace(/&/g, "%26");
                const suggestedUri = probedWindow.isBrowser
                  ? probedWindow.browserUrl ||
                    `litewarden://win/${encodeSeg(probedWindow.title || probedWindow.exeName)}?field=title`
                  : `litewarden://win/${encodeSeg(probedWindow.exeName)}?field=exe`;
                return (
                  <div className="mt-1.5 flex items-center justify-between gap-2 rounded bg-surface px-2.5 py-1.5">
                    <code className="truncate font-mono text-[11px] text-primary">
                      {suggestedUri}
                    </code>
                    <Button
                      variant="ghost"
                      size="icon"
                      onClick={async () => {
                        await api.copySecret(suggestedUri, false, 0);
                        setCopiedRule(true);
                        window.setTimeout(() => setCopiedRule(false), 1500);
                      }}
                    >
                      {copiedRule ? (
                        <Check className="h-3.5 w-3.5 text-success" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                    </Button>
                  </div>
                );
              })()}
            </div>
          )}
        </section>
          </div>
        )}

        {activeTab === "passkey" && (
          <div className="space-y-3">
            {/* 通行密钥（Passkey / FIDO2）与 Win11 系统插件状态 */}
            {!passkeyStatus && (
              <section className="rounded-xl border border-border bg-surface p-4 text-xs text-fg-muted">
                正在读取 Windows 通行密钥（Passkey）插件状态，或当前系统环境暂不支持。
              </section>
            )}
        {passkeyStatus && (
          <section className="rounded-xl border border-border bg-surface p-4 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
                <Fingerprint className="h-4 w-4 text-primary" />
                Windows 通行密钥提供程序
              </div>
              <Badge
                variant={
                  passkeyStatus.pluginRegistered && passkeyStatus.pluginEnabled
                    ? "success"
                    : passkeyStatus.pluginApiSupported
                      ? "primary"
                      : "default"
                }
              >
                {passkeyStatus.statusLabel}
              </Badge>
            </div>
            <div className="flex items-center justify-between border-t border-border pt-3 text-[13px]">
              <span>已同步通行密钥</span><strong className="tabular-nums">{passkeyStatus.vaultPasskeyCount} 个</strong>
            </div>
            <details className="text-xs text-fg-muted">
              <summary className="cursor-pointer">系统兼容性与安装信息</summary>
              <div className="mt-2 grid gap-2 rounded-lg bg-surface-muted/50 p-3 @min-[480px]/settings:grid-cols-2">
              <div>
                <div className="text-[11px] text-fg-subtle">系统 webauthn.dll</div>
                <div className="mt-0.5 font-mono font-medium text-fg">
                  API v{passkeyStatus.webauthnApiVersion}
                  {passkeyStatus.pluginApiSupported ? "（支持插件）" : "（旧版）"}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-fg-subtle">系统包身份</div>
                <div className="mt-0.5 font-medium text-fg">
                  {passkeyStatus.hasPackageIdentity
                    ? passkeyStatus.isPackagedMsix
                      ? "已具备（MSIX 安装版）"
                      : "已具备（本机稀疏包）"
                    : "未安装"}
                </div>
              </div>
            </div>
            <p className="mt-2 break-words leading-5">{passkeyStatus.detail}</p>
            </details>

            {passkeyStatus.pluginApiSupported && !passkeyStatus.hasPackageIdentity && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Button
                  size="sm"
                  disabled={passkeyBusy}
                  onClick={async () => {
                    setPasskeyBusy(true);
                    setPasskeyMsg(null);
                    setPasskeyErr(null);
                    try {
                      const msg = await api.provisionWin11PasskeyIdentity();
                      const latest = await api.getWin11PasskeyStatus();
                      setPasskeyStatus(latest);
                      setPasskeyMsg(msg);
                    } catch (err) {
                      setPasskeyErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setPasskeyBusy(false);
                    }
                  }}
                >
                  {passkeyBusy ? "正在生成本机签名..." : "一键本机自签名并启用身份"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={passkeyBusy}
                  onClick={() => void api.openWindowsDeveloperSettings()}
                >
                  打开系统开发者设置
                </Button>
              </div>
            )}

            {passkeyStatus.pluginApiSupported && passkeyStatus.hasPackageIdentity && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                {!passkeyStatus.pluginRegistered ? (
                  <Button
                    size="sm"
                    disabled={passkeyBusy}
                    onClick={async () => {
                      setPasskeyBusy(true);
                      setPasskeyMsg(null);
                      setPasskeyErr(null);
                      try {
                        const res = await api.registerWin11PasskeyPlugin();
                        setPasskeyStatus(res.status);
                        setPasskeyMsg(res.message);
                      } catch (err) {
                        setPasskeyErr(typeof err === "string" ? err : String(err));
                      } finally {
                        setPasskeyBusy(false);
                      }
                    }}
                  >
                    注册为系统 Passkey 提供程序
                  </Button>
                ) : (
                  <>
                    {!passkeyStatus.pluginEnabled && (
                      <Button
                        size="sm"
                        disabled={passkeyBusy}
                        onClick={() => void api.openWindowsPasskeySettings()}
                      >
                        前往系统开启开关
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={passkeyBusy}
                      onClick={async () => {
                        setPasskeyBusy(true);
                        setPasskeyMsg(null);
                        setPasskeyErr(null);
                        try {
                          const count = await api.syncWin11PasskeyCredentials();
                          const latest = await api.getWin11PasskeyStatus();
                          setPasskeyStatus(latest);
                          setPasskeyMsg(`已同步 ${count} 个通行密钥到 Windows 系统列表`);
                        } catch (err) {
                          setPasskeyErr(typeof err === "string" ? err : String(err));
                        } finally {
                          setPasskeyBusy(false);
                        }
                      }}
                    >
                      同步通行密钥到系统
                    </Button>
                    {passkeyStatus.pluginEnabled && (
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={passkeyBusy}
                        onClick={() => void api.openWindowsPasskeySettings()}
                      >
                        系统通行密钥设置
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={passkeyBusy}
                      onClick={async () => {
                        setPasskeyBusy(true);
                        setPasskeyMsg(null);
                        setPasskeyErr(null);
                        try {
                          const res = await api.unregisterWin11PasskeyPlugin();
                          setPasskeyStatus(res.status);
                          setPasskeyMsg(res.message);
                        } catch (err) {
                          setPasskeyErr(typeof err === "string" ? err : String(err));
                        } finally {
                          setPasskeyBusy(false);
                        }
                      }}
                    >
                      取消系统注册
                    </Button>
                  </>
                )}
                {!passkeyStatus.isPackagedMsix && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={passkeyBusy}
                    onClick={async () => {
                      setPasskeyBusy(true);
                      setPasskeyMsg(null);
                      setPasskeyErr(null);
                      try {
                        const msg = await api.removeWin11PasskeyIdentity();
                        const latest = await api.getWin11PasskeyStatus();
                        setPasskeyStatus(latest);
                        setPasskeyMsg(msg);
                      } catch (err) {
                        setPasskeyErr(typeof err === "string" ? err : String(err));
                      } finally {
                        setPasskeyBusy(false);
                      }
                    }}
                    className="text-fg-muted hover:text-danger"
                  >
                    移除本机身份与证书
                  </Button>
                )}
              </div>
            )}

            {passkeyStatus.pluginRegistered && (
              <label className="flex items-start justify-between gap-3 rounded-lg border border-border bg-bg/60 px-3 py-2.5 cursor-pointer select-none">
                <div className="space-y-0.5">
                  <div className="font-medium text-fg">
                    密码库已解锁时跳过 Windows Hello 二次确认
                  </div>
                  <div className="text-[11px] text-fg-muted">
                    开启后，创建和使用通行密钥都无需再次验证身份。
                  </div>
                </div>
                <input
                  type="checkbox" role="switch"
                  checked={passkeyStatus.skipUvWhenUnlocked}
                  disabled={passkeyBusy}
                  onChange={async (e) => {
                    const next = e.target.checked;
                    setPasskeyBusy(true);
                    setPasskeyMsg(null);
                    setPasskeyErr(null);
                    try {
                      const saved = await api.setWin11PasskeySkipUv(next);
                      setPasskeyStatus((prev) =>
                        prev ? { ...prev, skipUvWhenUnlocked: saved } : prev,
                      );
                      setPasskeyMsg(
                        saved
                          ? "已开启：密码库已解锁时跳过 Windows Hello 二次确认"
                          : "已关闭：使用通行密钥前仍需通过 Windows Hello 确认",
                      );
                    } catch (err) {
                      setPasskeyErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setPasskeyBusy(false);
                    }
                  }}
                  className="mt-0.5 h-4 w-4 accent-primary cursor-pointer"
                />
              </label>
            )}

            {passkeyMsg && <div className="text-[11px] text-success">{passkeyMsg}</div>}
            {passkeyErr && <div className="text-[11px] text-danger">{passkeyErr}</div>}
          </section>
        )}
          </div>
        )}

        {activeTab === "storage" && (
          <div className="space-y-3">
            {/* 数据存储位置与迁移 */}
        <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
                <HardDrive className="h-4 w-4 text-primary" />
                数据存储位置
                {storageInfo && (
                  <Badge variant={storageInfo.isCustomDir ? "primary" : "default"}>
                    {storageInfo.isCustomDir ? "自定义路径" : "默认路径"}
                  </Badge>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-fg-muted">
                迁移成功后自动删除原目录中的 vault.db。当前账号的自动备份和计划会一并复制，原备份保留。
              </p>
            </div>
            {storageInfo && (
              <span className="text-[11px] text-fg-subtle">
                {(storageInfo.dbSizeBytes / 1024).toFixed(1)} KB
              </span>
            )}
          </div>

          {storageInfo && (
            <div className="rounded-lg border border-border bg-bg/60 px-3 py-2 font-mono text-[11px] text-fg break-all select-all">
              {storageInfo.currentDir}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={storageBusy}
              onClick={async () => {
                setStorageErr(null);
                try {
                  await api.openDataDirectory();
                } catch (err) {
                  setStorageErr(typeof err === "string" ? err : String(err));
                }
              }}
            >
              <FolderOpen className="h-3.5 w-3.5" />
              打开目录
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={storageBusy}
              onClick={async () => {
                setStorageErr(null);
                setStorageMsg(null);
                setPendingConflictTarget(null);
                try {
                  const picked = await api.pickDataDirectory(storageInfo?.currentDir);
                  if (!picked) return;
                  const inspect = await api.inspectTargetDataDir(picked);
                  if (inspect.isSameAsCurrent) {
                    setStorageMsg("当前已在使用该目录");
                    return;
                  }
                  if (!inspect.writable || inspect.error) {
                    setStorageErr(inspect.error || "目标目录不可写");
                    return;
                  }
                  if (inspect.hasExistingVaultDb) {
                    setPendingConflictTarget(inspect);
                    return;
                  }
                  setStorageBusy(true);
                  const next = await api.changeDataDirectory(inspect.normalizedDir, "migrate");
                  setStorageInfo(next);
                  setStorageMsg(`已迁移数据至 ${next.currentDir}`);
                  if (next.migrationWarning) setStorageErr(next.migrationWarning);
                } catch (err) {
                  setStorageErr(typeof err === "string" ? err : String(err));
                } finally {
                  setStorageBusy(false);
                }
              }}
            >
              更改存储路径并迁移
            </Button>
            {storageInfo?.isCustomDir && (
              <Button
                type="button"
                size="sm"
                variant="ghost"
                disabled={storageBusy}
                onClick={async () => {
                  if (!storageInfo) return;
                  setStorageErr(null);
                  setStorageMsg(null);
                  setPendingConflictTarget(null);
                  try {
                    const inspect = await api.inspectTargetDataDir(storageInfo.defaultDir);
                    if (inspect.hasExistingVaultDb) {
                      setPendingConflictTarget(inspect);
                      return;
                    }
                    setStorageBusy(true);
                    const next = await api.changeDataDirectory(storageInfo.defaultDir, "migrate");
                    setStorageInfo(next);
                    setStorageMsg("已恢复为默认存储目录");
                  } catch (err) {
                    setStorageErr(typeof err === "string" ? err : String(err));
                  } finally {
                    setStorageBusy(false);
                  }
                }}
              >
                恢复默认路径
              </Button>
            )}
          </div>

          {pendingConflictTarget && (
            <div className="rounded-lg border border-amber/40 bg-amber-soft p-3 space-y-2 text-[11px]">
              <div className="font-medium text-fg">
                目标目录中已存在旧的 <code className="font-mono">vault.db</code>（
                {(pendingConflictTarget.existingSizeBytes / 1024).toFixed(1)} KB）：
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  disabled={storageBusy}
                  onClick={async () => {
                    setStorageBusy(true);
                    setStorageErr(null);
                    try {
                      const next = await api.changeDataDirectory(
                        pendingConflictTarget.normalizedDir,
                        "migrate",
                      );
                      setStorageInfo(next);
                      setPendingConflictTarget(null);
                      setStorageMsg("已备份目标目录原有的数据库，并迁移当前数据");
                      if (next.migrationWarning) setStorageErr(next.migrationWarning);
                    } catch (err) {
                      setStorageErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setStorageBusy(false);
                    }
                  }}
                >
                  备份目标旧库并迁移当前数据
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={storageBusy}
                  onClick={async () => {
                    setStorageBusy(true);
                    setStorageErr(null);
                    try {
                      const next = await api.changeDataDirectory(
                        pendingConflictTarget.normalizedDir,
                        "use_existing",
                      );
                      setStorageInfo(next);
                      setPendingConflictTarget(null);
                      setStorageMsg("已切换使用目标目录已有数据库，请重新解锁");
                    } catch (err) {
                      setStorageErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setStorageBusy(false);
                    }
                  }}
                >
                  直接使用目标目录已有数据
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={storageBusy}
                  onClick={() => setPendingConflictTarget(null)}
                >
                  取消
                </Button>
              </div>
            </div>
          )}

          {storageMsg && <div className="text-[11px] text-success">{storageMsg}</div>}
          {storageErr && <div className="text-[11px] text-danger">{storageErr}</div>}
        </section>

        <BackupPanel key={JSON.stringify([snapshot.profile.serverUrl, snapshot.profile.id, storageInfo?.currentDir])} refresh={exportMsg} />

          </div>
        )}

        {activeTab === "transfer" && (
          <div className="space-y-3">
        <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
          <div>
            <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
              <Download className="h-4 w-4 text-primary" />
              导出密码库
            </div>
            <p className="mt-0.5 text-[11px] text-fg-muted">
              文件在本机生成，推荐使用加密 JSON。
            </p>
          </div>

          <form
            onSubmit={async (e: FormEvent) => {
              e.preventDefault();
              if (!exportMasterPwd || exportBusy) return;
              setExportBusy(true);
              setExportMsg(null);
              setExportErr(null);
              try {
                const res = await api.exportVaultBackup({
                  masterPassword: exportMasterPwd,
                  format: exportFormat,
                  backupPassword:
                    exportFormat === "encryptedJson" && exportBackupPwd.trim()
                      ? exportBackupPwd.trim()
                      : undefined,
                  includeDeleted: exportIncludeDeleted,
                });
                setExportMasterPwd("");
                setExportBackupPwd("");
                if (res.cancelled) {
                  setExportMsg("已取消导出");
                } else {
                  setExportMsg(
                    `备份成功：共导出 ${res.itemCount} 条条目、${res.folderCount} 个分组，已保存至 ${res.path}`,
                  );
                }
              } catch (err) {
                setExportErr(typeof err === "string" ? err : String(err));
              } finally {
                setExportBusy(false);
              }
            }}
            className="space-y-3"
          >
            <div className="grid grid-cols-1 gap-2 @min-[560px]/settings:grid-cols-3">
              {(
                [
                  ["encryptedJson", "加密 JSON（推荐）", "需要密码才能读取"],
                  ["plainJson", "明文 JSON", "保留卡片、身份和匹配规则"],
                  ["plainCsv", "明文 CSV", "通用表格，仅含登录与笔记"],
                ] as const
              ).map(([fmt, title, desc]) => {
                const active = exportFormat === fmt;
                return (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => {
                      setExportFormat(fmt);
                      setExportMsg(null);
                      setExportErr(null);
                    }}
                    className={`rounded-lg border p-2.5 text-left transition-colors cursor-pointer ${
                      active
                        ? "border-primary bg-primary-soft/60"
                        : "border-border bg-bg/50 hover:bg-surface-muted/40"
                    }`}
                  >
                    <div className={`font-medium ${active ? "text-primary" : "text-fg"}`}>
                      {title}
                    </div>
                    <div className="mt-1 text-xs text-fg-muted">{desc}</div>
                  </button>
                );
              })}
            </div>

            {exportFormat !== "encryptedJson" && (
              <div className="rounded-lg border border-amber/40 bg-amber-soft px-3 py-2 text-[11px] text-amber">
                明文文件可直接查看所有密码，迁移完成后请立即删除。
              </div>
            )}

            <div className="grid grid-cols-1 gap-2.5 @min-[560px]/settings:grid-cols-2">
              <div className="space-y-1">
                <label className="text-[11px] text-fg-muted">验证当前主密码 *</label>
                <SecretInput
                  label="导出主密码"
                  value={exportMasterPwd}
                  onChange={(e) => setExportMasterPwd(e.target.value)}
                  placeholder="输入主密码以确认导出"
                  className="h-8 text-xs"
                  required
                />
              </div>
              {exportFormat === "encryptedJson" && (
                <div className="space-y-1">
                  <label className="text-[11px] text-fg-muted">
                    独立备份保护密码（可选）
                  </label>
                  <SecretInput
                    label="独立备份保护密码"
                    value={exportBackupPwd}
                    onChange={(e) => setExportBackupPwd(e.target.value)}
                    placeholder="留空则默认使用当前主密码加密"
                    className="h-8 text-xs"
                  />
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-1.5 text-[11px] text-fg-muted cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={exportIncludeDeleted}
                  onChange={(e) => setExportIncludeDeleted(e.target.checked)}
                  className="h-3.5 w-3.5 accent-primary"
                />
                <span>包含回收站中的已删除条目</span>
              </label>
              <Button type="submit" size="sm" disabled={exportBusy || !exportMasterPwd}>
                <Download className="h-3.5 w-3.5" />
                {exportBusy ? "正在生成并导出..." : "选择位置并导出"}
              </Button>
            </div>
          </form>

          {exportMsg && <div className="text-[11px] text-success break-all">{exportMsg}</div>}
          {exportErr && <div className="text-[11px] text-danger">{exportErr}</div>}
        </section>

        {/* 导入密码向导 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
                <Upload className="h-4 w-4 text-primary" />
                导入密码
              </div>
              <p className="mt-0.5 text-[11px] text-fg-muted">
                支持浏览器 CSV 和 Bitwarden 明文 JSON。
              </p>
            </div>
            <Button
              size="sm"
              variant="outline"
              disabled={importBusy}
              onClick={async () => {
                setImportErr(null);
                setImportMsg(null);
                try {
                  const preview = await api.pickAndPreviewImportFile();
                  if (!preview.cancelled) {
                    setImportPreview(preview);
                  }
                } catch (err) {
                  setImportErr(typeof err === "string" ? err : String(err));
                }
              }}
            >
              <Upload className="h-3.5 w-3.5" />
              {importPreview ? "重新选择文件" : "选择文件并预览"}
            </Button>
          </div>

          {importPreview && importPreview.filePath && (
            <div className="rounded-lg border border-border/80 bg-bg-subtle/40 p-3 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex items-center gap-2">
                  <Badge variant="primary">
                    {importPreview.detectedFormat === "browserCsv"
                      ? "浏览器 CSV"
                      : importPreview.detectedFormat === "bitwardenCsv"
                        ? "Bitwarden CSV"
                        : "Bitwarden JSON"}
                  </Badge>
                  <span className="text-fg">
                    共识别 <span className="font-semibold">{importPreview.totalCount}</span> 条
                    {importPreview.duplicateCount > 0 && (
                      <span className="text-amber ml-1">
                        （含 {importPreview.duplicateCount} 条疑似重复）
                      </span>
                    )}
                  </span>
                </div>
                <button
                  type="button"
                  disabled={importBusy}
                  onClick={() => setImportPreview(null)}
                  className="text-fg-subtle hover:text-fg cursor-pointer"
                >
                  清除预览
                </button>
              </div>

              <div className="max-h-40 overflow-y-auto rounded-md border border-border/70 bg-bg divide-y divide-border/50">
                {importPreview.items.map((item, idx) => (
                  <div
                    key={`${item.name}-${idx}`}
                    className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[11px]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium text-fg">{item.name}</div>
                      <div className="truncate text-fg-subtle">
                        {item.username || "无账号"}
                        {item.primaryUri ? ` · ${item.primaryUri}` : ""}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {item.hasTotp && <Badge variant="default">2FA</Badge>}
                      {item.isDuplicate && <Badge variant="amber">重复</Badge>}
                    </div>
                  </div>
                ))}
                {importPreview.totalCount > importPreview.items.length && (
                  <div className="px-2.5 py-1.5 text-center text-[10px] text-fg-subtle">
                    仅预览前 {importPreview.items.length} 条，共 {importPreview.totalCount} 条
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 gap-2 @min-[560px]/settings:grid-cols-2 items-center">
                <label className="flex items-center gap-1.5 text-[11px] text-fg-muted cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={importSkipDup}
                    disabled={importBusy}
                    onChange={(e) => setImportSkipDup(e.target.checked)}
                    className="h-3.5 w-3.5 accent-primary"
                  />
                  <span>跳过库中已存在的重复账号</span>
                </label>
                <div className="flex items-center gap-2">
                  <span className="shrink-0 text-[11px] text-fg-muted">目标分组</span>
                  <select
                    value={importFolderId}
                    disabled={importBusy}
                    onChange={(e) => setImportFolderId(e.target.value)}
                    className="h-7 flex-1 rounded-md border border-border bg-bg px-2 text-[11px] text-fg focus:outline-none"
                  >
                    <option value="">不指定分组（未分组）</option>
                    {snapshot.folders.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {importBusy && importProgress && (
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[11px] text-fg-muted">
                    <span>正在加密并同步到密码库...</span>
                    <span className="font-mono">
                      {importProgress.done} / {importProgress.total}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-border/60">
                    <div
                      className="h-full bg-primary transition-all duration-150"
                      style={{
                        width: `${Math.max(4, Math.round((importProgress.done / Math.max(1, importProgress.total)) * 100))}%`,
                      }}
                    />
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 pt-0.5">
                <span className="text-[10px] text-fg-subtle">
                  提示：导入明文 CSV 后请记得及时彻底删除原文件。
                </span>
                {(() => {
                  const effectiveCount = importSkipDup
                    ? Math.max(0, importPreview.totalCount - importPreview.duplicateCount)
                    : importPreview.totalCount;
                  return (
                    <Button
                      size="sm"
                      disabled={importBusy || effectiveCount === 0}
                      onClick={async () => {
                        if (!importPreview.filePath) return;
                        setImportBusy(true);
                        setImportErr(null);
                        setImportMsg(null);
                        setImportProgress({ done: 0, total: effectiveCount });
                        const unlisten = await listen<ImportProgressDto>(
                          "vault-import-progress",
                          (ev) => setImportProgress(ev.payload),
                        );
                        try {
                          const res = await api.executeVaultImport({
                            filePath: importPreview.filePath,
                            folderId: importFolderId || null,
                            skipDuplicates: importSkipDup,
                          });
                          setImportPreview(null);
                          setImportMsg(
                            `导入完成：成功 ${res.importedCount} 条` +
                              (res.skippedCount > 0 ? `，跳过重复 ${res.skippedCount} 条` : "") +
                              (res.failedCount > 0 ? `，失败 ${res.failedCount} 条` : ""),
                          );
                          if (res.firstError) {
                            setImportErr(`部分条目失败：${res.firstError}`);
                          }
                        } catch (err) {
                          setImportErr(typeof err === "string" ? err : String(err));
                        } finally {
                          unlisten();
                          setImportBusy(false);
                          setImportProgress(null);
                        }
                      }}
                    >
                      {importBusy ? "正在导入..." : `确认导入（${effectiveCount} 条）`}
                    </Button>
                  );
                })()}
              </div>
            </div>
          )}

          {importMsg && <div className="text-[11px] text-success break-all">{importMsg}</div>}
          {importErr && <div className="text-[11px] text-danger break-all">{importErr}</div>}
        </section>
          </div>
        )}

        {activeTab === "diagnostics" && (
          <div className="space-y-3">
            <AutofillDiagnostics status={diagStatus}>
              <button type="button" onClick={e => { historyTrigger.current = e.currentTarget; setShowHistory("autofill"); }}
                className="shrink-0 rounded-lg bg-primary/10 px-3 py-1.5 text-primary hover:bg-primary/20">
                查看自动填充记录
              </button>
            </AutofillDiagnostics>
            {/* 诊断日志与问题反馈 */}
            <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
                    <FileText className="h-4 w-4 text-primary" />
                    诊断日志与问题反馈
                  </div>
                  <p className="mt-0.5 text-[11px] text-fg-muted">
                    报告包含近 30 天的系统异常和操作摘要，不含原始日志、网址或账号，不会自动上传。
                  </p>
                </div>
                {diagStatus && (
                  <span className="shrink-0 text-[11px] text-fg-subtle font-mono">
                    {((diagStatus.mainLogBytes + diagStatus.passkeyLogBytes) / 1024).toFixed(1)} KB
                  </span>
                )}
              </div>

              <label className="flex cursor-pointer items-center justify-between gap-3 border-y border-border py-3">
                <div>
                  <div className="font-medium text-fg">详细调试日志</div>
                  <div className="text-[11px] text-fg-muted">
                    会记录网站及嵌入页的域名和端口，排查后请关闭。
                  </div>
                </div>
                <input
                  type="checkbox" role="switch"
                  checked={diagStatus?.verboseLogging ?? false}
                  disabled={diagBusy || !diagStatus}
                  onChange={async (e) => {
                    const next = e.target.checked;
                    setDiagBusy(true);
                    setDiagErr(null);
                    setDiagMsg(null);
                    try {
                      await api.setVerboseLogging(next);
                      const refreshed = await api.getDiagnosticLogStatus();
                      setDiagStatus(refreshed);
                      setDiagMsg(next ? "已开启详细调试日志" : "已关闭详细调试日志");
                    } catch (err) {
                      setDiagErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setDiagBusy(false);
                    }
                  }}
                  className="h-4 w-4 accent-primary shrink-0"
                />
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  disabled={diagBusy}
                  onClick={async () => {
                    setDiagBusy(true);
                    setDiagErr(null);
                    setDiagMsg(null);
                    try {
                      const res = await api.exportDiagnosticReport();
                      if (!res.cancelled && res.path) {
                        setDiagMsg(`已导出诊断报告至 ${res.path}`);
                      }
                      const refreshed = await api.getDiagnosticLogStatus();
                      setDiagStatus(refreshed);
                    } catch (err) {
                      setDiagErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setDiagBusy(false);
                    }
                  }}
                >
                  <Download className="h-3.5 w-3.5" />
                  导出诊断报告
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={diagBusy}
                  onClick={async () => {
                    setDiagErr(null);
                    try {
                      await api.openLogDirectory();
                    } catch (err) {
                      setDiagErr(typeof err === "string" ? err : String(err));
                    }
                  }}
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  打开日志目录
                </Button>
              </div>

              {diagMsg && <div className="text-[11px] text-success break-all">{diagMsg}</div>}
              {diagErr && <div className="text-[11px] text-danger break-all">{diagErr}</div>}
            </section>

          </div>
        )}

        {activeTab === "about" && (
          <div className="space-y-3">
            <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-fg">LiteWarden</h3>
                  <p className="mt-1 text-fg-muted">当前版本 v{appVersion}</p>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={updateBusy || installingUpdate}
                  onClick={async () => {
                    setUpdateBusy(true);
                    setUpdateErr(null);
                    try {
                      const res = await api.checkAppUpdate();
                      setUpdateInfo(res);
                    } catch (err) {
                      setUpdateErr(typeof err === "string" ? err : String(err));
                    } finally {
                      setUpdateBusy(false);
                    }
                  }}
                >
                  {updateBusy ? "正在检查..." : "检查更新"}
                </Button>
              </div>
              {updateInfo && (
                <div className="rounded-lg border border-border/70 bg-bg-subtle/40 px-3 py-2 text-[11px] space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-fg">
                      {updateInfo.hasUpdate ? (
                        <span>
                          发现新版本 <span className="font-mono font-semibold text-primary">v{updateInfo.latestVersion}</span>
                          {updateInfo.assetSize ? (
                            <span className="ml-1.5 text-fg-subtle">
                              ({(updateInfo.assetSize / (1024 * 1024)).toFixed(1)} MB)
                            </span>
                          ) : null}
                        </span>
                      ) : updateInfo.notesExcerpt === "NO_RELEASE_YET" ? (
                        <span className="text-fg-muted">
                          暂无可用更新（当前为 v{updateInfo.currentVersion}，尚未发布线上正式版）
                        </span>
                      ) : (
                        <span className="text-success">
                          当前已是最新版本（v{updateInfo.latestVersion}）
                        </span>
                      )}
                    </div>
                    {updateInfo.hasUpdate && (
                      <p className="break-all text-xs">
                        {updateInfo.assetSha256 ? "安装前将校验 SHA-256 · " + updateInfo.assetSha256 : "缺少有效的 SHA-256，已停用自动安装。"}
                      </p>
                    )}
                    {updateInfo.hasUpdate && (
                      <div className="flex items-center gap-1.5">
                        {updateInfo.assetUrl && updateInfo.assetName && updateInfo.assetSha256 && (
                          <Button
                            size="sm"
                            disabled={installingUpdate}
                            onClick={async () => {
                              if (!updateInfo.assetUrl || !updateInfo.assetName) return;
                              setInstallingUpdate(true);
                              setUpdateErr(null);
                              setUpdateProgress({
                                stage: "downloading",
                                percent: 0,
                                downloadedBytes: 0,
                                totalBytes: updateInfo.assetSize ?? null,
                              });
                              const unlisten = await listen<UpdateProgressDto>(
                                "app-update-progress",
                                (ev) => {
                                  setUpdateProgress(ev.payload);
                                },
                              );
                              try {
                                await api.downloadAndInstallUpdate({
                                  url: updateInfo.assetUrl,
                                  assetName: updateInfo.assetName,
                                  expectedSha256: updateInfo.assetSha256,
                                });
                              } catch (err) {
                                setUpdateErr(typeof err === "string" ? err : String(err));
                                setInstallingUpdate(false);
                                setUpdateProgress(null);
                              } finally {
                                unlisten();
                              }
                            }}
                          >
                            {installingUpdate ? "正在更新..." : "立即更新并重启"}
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={installingUpdate}
                          onClick={() => {
                            void api.openExternalUrl(updateInfo.releaseUrl).catch(() => {});
                          }}
                        >
                          手动下载
                        </Button>
                      </div>
                    )}
                  </div>
                  {installingUpdate && updateProgress && (
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[11px] text-fg-muted">
                        <span>
                          {updateProgress.stage === "installing"
                            ? "校验通过，正在静默安装并重启..."
                            : `正在下载更新包... ${updateProgress.percent}%`}
                        </span>
                        {updateProgress.stage === "downloading" && updateProgress.totalBytes ? (
                          <span className="font-mono">
                            {(updateProgress.downloadedBytes / (1024 * 1024)).toFixed(1)} /{" "}
                            {(updateProgress.totalBytes / (1024 * 1024)).toFixed(1)} MB
                          </span>
                        ) : null}
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-border/60">
                        <div
                          className="h-full bg-primary transition-all duration-150"
                          style={{ width: `${Math.max(4, updateProgress.percent)}%` }}
                        />
                      </div>
                    </div>
                  )}
                </div>
              )}
              {updateErr && <div className="text-[11px] text-danger break-all">{updateErr}</div>}
            </section>

            <section aria-labelledby="privacy-title" className="rounded-xl border border-border bg-surface text-xs leading-5 text-fg-muted">
              <div className="space-y-2 p-4">
                <h3 id="privacy-title" className="flex items-center gap-2 text-sm font-semibold text-fg">
                  <Shield className="h-4 w-4 text-primary" />安全与隐私
                </h3>
                <p>主密码在本机处理，登录时不发送主密码明文。条目中的密码在本机加密后直接同步到你选择的服务器，不经 LiteWarden 开发者中转。</p>
                <div className="flex flex-wrap items-center gap-x-3 rounded-lg bg-surface-muted px-3 py-2">
                  当前密码库服务器
                  <span className="break-all font-mono text-fg">{snapshot.profile.serverUrl}</span>
                </div>
              </div>
              <NetworkPanel network={network} onOpen={trigger => {
                historyTrigger.current = trigger;
                setShowHistory("network");
                void network.load();
              }} />
              <details className="border-t border-border px-4">
                <summary className="cursor-pointer py-3 font-medium text-fg">查看数据使用说明</summary>
                <dl className="divide-y divide-border">
                  {[
                    ["登录与同步", "登录会发送设备标识。邮箱登录发送邮箱和密码验证值，API Key 登录发送 Client ID 和 Client Secret。后台同步频率可在「账号与同步」调整。"],
                    ["泄露检查", "不会自动运行。手动检查时，仅将密码 SHA-1 哈希的前 5 位发给 Have I Been Pwned，完整比对在本机完成。"],
                    ["邮箱别名", "使用 DuckDuckGo 邮箱别名时，会按操作向该服务发送别名账号、验证码或令牌。"],
                    ["版本更新", "点击检查更新或下载时会连接 GitHub，无需发送密码库内容。"],
                    ["本机保护", "本地缓存保留加密条目，锁定时清除解锁密钥。安全复制会排除 Windows 剪贴板历史和云同步，清理时间可在「安全与解锁」设置。"],
                    ["自动填充", "桌面填充前会复核目标窗口。填入后，目标网页或应用可以读取密码，填充前请核对网址和窗口。"],
                    ["诊断与反馈", "导出诊断报告会在本机生成文件，不会自动提交给开发者。分享前请检查文件和截图。"],
                  ].map(([title, description]) => (
                    <div key={title} className="flex flex-wrap gap-x-3 gap-y-1 py-2.5">
                      <dt className="w-24 font-medium text-fg">{title}</dt>
                      <dd className="min-w-[min(100%,14rem)] flex-1">{description}</dd>
                    </div>
                  ))}
                </dl>
              </details>
            </section>
        {/* 卸载程序与清理证书 */}
        <section className="rounded-xl border border-danger/30 bg-surface p-4 text-xs space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-fg">
                <Trash2 className="h-4 w-4 text-danger" />
                卸载 LiteWarden 与自签名证书
              </div>
              <p className="mt-0.5 text-[11px] text-fg-muted">
                按签名指纹清理本机信任，保留个人签名证书和私钥。需要管理员授权。
              </p>
            </div>
            {!confirmUninstall && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setUninstallErr(null);
                  setConfirmUninstall(true);
                }}
                className="shrink-0 border-danger/40 text-danger hover:bg-danger/10"
              >
                卸载并清理证书
              </Button>
            )}
          </div>

          {confirmUninstall && (
            <div className="rounded-lg border border-danger/40 bg-danger/5 p-3 space-y-2.5">
              <div className="text-[11px] text-fg">
                确认要卸载 LiteWarden 并移除本地信任的自签名证书吗？点击确认后当前窗口将自动关闭，并弹出独立卸载向导完成清理。
              </div>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  disabled={uninstallBusy}
                  onClick={async () => {
                    setUninstallBusy(true);
                    setUninstallErr(null);
                    try {
                      await api.uninstallAppAndCerts();
                    } catch (err) {
                      setUninstallErr(typeof err === "string" ? err : String(err));
                      setUninstallBusy(false);
                    }
                  }}
                  className="bg-danger text-white hover:bg-danger/90"
                >
                  {uninstallBusy ? "正在启动卸载向导..." : "确认卸载并清理"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={uninstallBusy}
                  onClick={() => setConfirmUninstall(false)}
                >
                  取消
                </Button>
              </div>
            </div>
          )}

          {uninstallErr && <div className="text-[11px] text-danger">{uninstallErr}</div>}
        </section>
          </div>
        )}
        </div>
      </div>
    </div>
  </>
  );
}

function AutofillDiagnostics({ status, children }: {
  status: DiagnosticLogStatusDto | null;
  children: React.ReactNode;
}) {
  return <section className="space-y-3 rounded-xl border border-border bg-surface p-4 text-xs">
    <div className="flex items-center justify-between gap-3">
      <h3 className="text-sm font-semibold text-fg">运行状态</h3>
      {children}
    </div>
    {status && <dl className="grid grid-cols-2 gap-3 rounded-lg bg-surface-muted/50 p-3 @min-[680px]/settings:grid-cols-4 [&_dd]:mt-1 [&_dd]:font-medium">
      <div><dt className="text-fg-muted">密码库</dt><dd>{status.unlocked ? "已解锁" : "已锁定"}</dd></div>
      <div><dt className="text-fg-muted">自动同步</dt><dd>{status.syncMinutes ? `每 ${status.syncMinutes} 分钟` : "已关闭"}</dd></div>
      <div><dt className="text-fg-muted">同步状态</dt><dd>{status.syncBusy ? "同步中" : status.retrySecs != null ? `约 ${status.retrySecs} 秒后重试` : "空闲"}</dd></div>
      <div><dt className="text-fg-muted">最近同步成功</dt><dd>{status.lastSyncMs ? new Date(status.lastSyncMs).toLocaleString() : "暂无记录"}</dd></div>
    </dl>}
  </section>;
}

type AutofillEntry = {
  time: string;
  site: string;
  status: string;
  detail: string;
  tip: string;
  issue: boolean;
};

function AutofillHistory({ onBack, onStatus }: {
  onBack: () => void;
  onStatus: (status: DiagnosticLogStatusDto) => void;
}) {
  const [rows, setRows] = useState<AutofillEntry[]>();
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    setBusy(true);
    setError(false);
    void api.getDiagnosticLogStatus().then(status => {
      if (active) onStatus(status);
    }).catch(() => {});
    void import("@tauri-apps/api/core")
      .then(({ invoke }) => invoke<AutofillEntry[]>("autofill_diagnostics"))
      .then(data => { if (active) setRows(data); })
      .catch(reason => {
        if (!active) return;
        if (reason === "暂无日志") setRows([]);
        else setError(true);
      })
      .finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [revision, onStatus]);

  const [query, setQuery] = useState("");
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [limit, setLimit] = useState(50);
  const term = query.trim().toLowerCase();
  const matched = (rows ?? []).filter(row => row.site.toLowerCase().includes(term));
  const reasons = new Map<string, number>();
  for (const row of matched) {
    if (row.issue) reasons.set(row.status, (reasons.get(row.status) ?? 0) + 1);
  }
  const visible = issuesOnly ? matched.filter(row => row.issue) : matched;

  return (
    <HistoryPage title="自动填充记录" backLabel="返回诊断与反馈" onBack={onBack}
      subtitle="本机当前及上一份日志 · 开启详细调试日志后可记录域名" busy={busy} count={visible.length}
      onRefresh={() => setRevision(n => n + 1)}>
      <div className="space-y-2 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <input type="search" aria-label="按域名筛选" placeholder="输入域名，如 example.com"
            className="min-w-0 flex-1 rounded-lg border border-border bg-bg px-3 py-2 text-sm"
            value={query} onChange={e => { setQuery(e.target.value); setLimit(50); }} />
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={issuesOnly}
              onChange={e => { setIssuesOnly(e.target.checked); setLimit(50); }} />
            仅看未弹出、中断或需手选
          </label>
        </div>
        {reasons.size > 0 && <details className="text-xs leading-6 text-fg-muted">
          <summary className="cursor-pointer">原因汇总（{reasons.size} 类，含重复检测）</summary>
          {[...reasons].sort((a, b) => b[1] - a[1]).map(([reason, count]) =>
            <div key={reason}>{reason} · {count} 次</div>)}
        </details>}
      </div>
      {error && <p role="alert" className="px-4 py-3 text-danger">读取失败，请点击刷新重试。</p>}
      {!busy && !error && !visible.length && (
        <p className="px-4 py-8 text-center text-fg-muted">{rows?.length ? "没有符合筛选条件的记录" : "暂无记录，尝试自动填充后再刷新。"}</p>
      )}
      {visible.slice(0, limit).map(({ time, site, status, detail, tip }, i) => (
        <div key={time + i} className="space-y-1 border-t border-border px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="break-all font-medium">{site}</span>
            <time className="text-xs tabular-nums text-fg-muted">{time}</time>
          </div>
          <p className="text-sm">{status}</p>
          {detail && <p className="text-xs text-fg-muted">{detail}</p>}
          {tip && <p className="text-xs leading-5 text-fg-muted">{tip}</p>}
        </div>
      ))}
      {visible.length > limit && <button type="button" className="w-full border-t border-border py-3 text-sm text-primary"
        onClick={() => setLimit(n => n + 50)}>加载更多</button>}
    </HistoryPage>
  );
}

function HistoryPage({ title, backLabel, subtitle, onBack, onRefresh, busy, count, action, children }: {
  title: string;
  backLabel: string;
  subtitle: string;
  onBack: () => void;
  onRefresh: () => void;
  busy: boolean;
  count?: number;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section aria-labelledby="settings-history-title"
      className="lw-scroll h-full overflow-y-auto bg-bg p-4 text-fg md:p-6"
      onKeyDown={event => {
        if (event.key === "Escape" && !event.nativeEvent.isComposing) {
          event.stopPropagation();
          onBack();
        }
      }}>
      <div className="mx-auto max-w-5xl space-y-5">
        <header className="flex items-center gap-3">
          <button type="button" autoFocus aria-label={backLabel} onClick={onBack}
            className="rounded-lg border border-border px-3 py-2 hover:bg-primary-soft">
            <ArrowLeft size={18} />
          </button>
          <div className="min-w-0 flex-1">
            <h2 id="settings-history-title" className="text-lg font-semibold">{title}</h2>
            <p className="mt-1 text-xs text-fg-muted">{subtitle}</p>
          </div>
          <button type="button" disabled={busy} onClick={onRefresh}
            className="flex shrink-0 items-center gap-1.5 rounded-lg border border-border px-3 py-2 text-xs font-medium hover:bg-primary-soft disabled:opacity-60">
            <RefreshCw className={busy ? "size-4 animate-spin" : "size-4"} />
            刷新
          </button>
        </header>
        <div className="@container/history overflow-hidden rounded-xl border border-border bg-surface text-sm" aria-busy={busy}>
          <div className="flex flex-wrap items-center justify-between gap-2 bg-surface-muted px-4 py-3 text-xs text-fg-muted">
            <span role="status">{busy ? "正在读取记录…" : count != null ? count + " 条记录" : "读取失败"}</span>
            {action}
          </div>
          {children}
        </div>
      </div>
    </section>
  );
}
