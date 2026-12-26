import { BackupPanel } from "./BackupPanel";
import { SignupPreferences } from "./SignupPreferences";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { subscribe } from "@/lib/events";
import { listen } from "@tauri-apps/api/event";
import {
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
import { Input } from "@/components/ui/input";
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
  snapshot: VaultSnapshot;
  onLock: () => Promise<void>;
  onLogout: () => Promise<void>;
}

export function SettingsView({ snapshot, onLock, onLogout }: SettingsViewProps) {
  const [activeTab, setActiveTab] = useState<
    "general" | "security" | "autofill" | "signup" | "passkey" | "storage" | "about"
  >("general");
  const [theme, setTheme] = useState<ThemePreference>(() => readThemePreference());
  const [systemScheme, setSystemScheme] = useState<"light" | "dark">(() =>
    getSystemResolvedScheme(),
  );
  const [hotkey, setHotkey] = useState<HotkeyStatusDto | null>(null);
  const [autoTypeSettings, setAutoTypeSettings] = useState<AutoTypeSettingsDto>({
    browserPopup: {
      enabled: true, username: true, password: true, showLocked: false, followPassword: true, autoTotp: true,
      delayMs: 80, maxRows: 5, excludedHosts: [], desktopEnabled: true, desktopShowLocked: true, desktopVisual: true, excludedApps: [],
    },
    hideOnBlur: true,
    clearBeforeType: true,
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

  const settingsNav = [
    { id: "general" as const, label: "常规与账号", desc: "主题外观与当前密码库连接", icon: Monitor },
    { id: "security" as const, label: "安全与解锁", desc: "PIN、Windows Hello 与锁定策略", icon: Shield },
    { id: "autofill" as const, label: "自动填充", desc: "全局热键、输入节奏与窗口规则", icon: Keyboard },
    { id: "signup" as const, label: "注册助手", desc: "管理注册时常用的信息，选择浏览器浮窗中显示的建议", icon: UserPlus },
    { id: "passkey" as const, label: "通行密钥", desc: "Win11 系统 Passkey 提供程序", icon: Fingerprint },
    { id: "storage" as const, label: "存储与备份", desc: "数据迁移、自动备份与恢复", icon: HardDrive },
    { id: "about" as const, label: "关于与卸载", desc: "安全架构、版本与一键卸载", icon: Trash2 },
  ] as const;

  const settingsBody = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (settingsBody.current) settingsBody.current.scrollTop = 0;
  }, [activeTab]);

  const currentNav = settingsNav.find((n) => n.id === activeTab) ?? settingsNav[0];

  return (
    <div className="flex h-full flex-col overflow-hidden @min-[840px]/tools:flex-row">
      {/* 左侧二级分类导航（窄屏转为顶部紧凑横向栏） */}
      <aside className="shrink-0 border-b border-border/70 bg-surface/40 p-3 @min-[840px]/tools:w-48 @min-[840px]/tools:border-b-0 @min-[840px]/tools:border-r @min-[840px]/tools:p-4">
        <div className="mb-2 hidden px-2 text-xs font-semibold text-fg-muted @min-[840px]/tools:block">设置</div>
        <nav className="lw-scroll flex gap-1 overflow-x-auto @min-[840px]/tools:flex-col @min-[840px]/tools:overflow-visible">
          {settingsNav.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                aria-current={active ? "page" : undefined}
                className={`flex shrink-0 items-center gap-2 rounded-lg px-2.5 py-2 text-xs font-medium transition-colors cursor-pointer ${
                  active
                    ? "bg-primary-soft text-primary"
                    : "text-fg-muted hover:bg-surface-muted hover:text-fg"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </aside>

      {/* 右侧聚焦内容区 */}
      <div ref={settingsBody} className="@container/settings lw-scroll min-h-0 min-w-0 flex-1 overflow-y-auto p-4 @min-[620px]/tools:p-6">
        <div className="mx-auto max-w-3xl space-y-5">
          <div className="border-b border-border/60 pb-3">
            <h2 className="text-base font-semibold text-fg">{currentNav.label}</h2>
            <p className="mt-1 text-[13px] leading-5 text-fg-muted">{currentNav.desc}</p>
          </div>

          {activeTab === "general" && (
            <div className="space-y-4">
              {/* 外观设置：三态主题控制 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3">
          <div className="text-xs font-medium text-fg">外观配色</div>
          <div className="grid grid-cols-1 gap-2 @min-[560px]/settings:grid-cols-3">
            {(
              [
                {
                  id: "system" as const,
                  label: `跟随系统（当前${systemScheme === "dark" ? "深色" : "浅色"}）`,
                  icon: Monitor,
                },
                { id: "light" as const, label: "浅色模式", icon: Sun },
                { id: "dark" as const, label: "深色模式", icon: Moon },
              ] as const
            ).map((opt) => {
              const Icon = opt.icon;
              const active = theme === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => selectTheme(opt.id)}
                  className={`flex items-center gap-2 rounded-lg border px-3 py-2.5 text-left text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? "border-primary bg-primary-soft text-primary"
                      : "border-border bg-surface-muted/40 text-fg-muted hover:text-fg"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span className="leading-snug">{opt.label}</span>
                </button>
              );
            })}
          </div>
        </section>

        {/* 账号信息 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-medium text-fg">当前密码库连接</span>
            <Badge variant="success">阶段 2C · 完整读写 + FIDO2 核心</Badge>
          </div>
          <div className="space-y-1.5 rounded-lg bg-surface-muted/50 p-3">
            <div className="flex justify-between gap-2">
              <span className="text-fg-subtle">账号邮箱</span>
              <span className="font-medium text-fg">{snapshot.profile.email}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-fg-subtle">服务端地址</span>
              <span className="truncate font-mono text-fg">{snapshot.profile.serverUrl}</span>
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
            <div className="flex items-center justify-between gap-2 pt-1 border-t border-border/60">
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

          <div className="flex flex-wrap gap-2 pt-1">
            <Button variant="outline" size="sm" onClick={() => void onLock()}>
              <Lock className="h-3.5 w-3.5" />
              立即锁定（清除内存密钥）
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
          <div className="space-y-4">
            {/* 安全与解锁（精简合一：快捷 PIN + 自动锁定策略 + 剪贴板自动清空） */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3.5 text-xs">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-fg">安全与解锁</h3>
            {(securityTip ||
              (pinNotice && pinNotice.kind === "ok") ||
              (whNotice && whNotice.kind === "ok")) && (
              <Badge variant="success">
                {securityTip || pinNotice?.text || whNotice?.text}
              </Badge>
            )}
          </div>

          {/* 快捷 PIN 行 */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-fg-muted">
              快捷 PIN：
              <span className={pinStatus.enabled ? "font-medium text-fg" : "text-fg-subtle"}>
                {pinStatus.enabled ? "已启用" : "未启用"}
              </span>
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
                <KeyRound className="h-3.5 w-3.5" />
                设置 / 修改快捷 PIN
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
                <Input
                  type={showNewPin ? "text" : "password"}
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
            <div className="min-w-0 text-fg-muted">
              Windows Hello：
              <span
                className={
                  winHello.enabled
                    ? "font-medium text-success"
                    : winHello.available
                      ? "text-fg-subtle"
                      : "text-fg-subtle"
                }
              >
                {winHello.enabled
                  ? "已启用"
                  : winHello.available
                    ? "未启用"
                    : "系统未配置"}
              </span>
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
                  <Fingerprint className="h-3.5 w-3.5" />
                  启用 Windows Hello
                </Button>
              ) : (
                <Button
                  type="button"
                  variant="danger"
                  size="sm"
                  onClick={() => void handleDisableWinHello()}
                >
                  停用 Windows Hello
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

          {/* 桌面常驻与启动 */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/70 pt-3">
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
              <label className="flex items-center gap-2 cursor-pointer select-none text-fg">
                <input
                  type="checkbox"
                  checked={desktopBehavior.closeToTray}
                  onChange={(e) =>
                    void updateDesktopBehavior({ closeToTray: e.target.checked })
                  }
                  className="h-3.5 w-3.5 accent-primary"
                />
                关闭主窗口时最小化到系统托盘
              </label>
              <label className="flex items-center gap-2 cursor-pointer select-none text-fg">
                <input
                  type="checkbox"
                  checked={desktopBehavior.autostartEnabled}
                  onChange={(e) =>
                    void updateDesktopBehavior({ autostartEnabled: e.target.checked })
                  }
                  className="h-3.5 w-3.5 accent-primary"
                />
                开机静默启动到系统托盘
              </label>
            </div>
            {desktopTip && <Badge variant="success">{desktopTip}</Badge>}
          </div>

          {/* 管理员权限运行（授权一次，免重复 UAC 确认） */}
          <div className="rounded-lg border border-border bg-bg/60 p-3 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-primary" />
                <div>
                  <div className="font-medium text-fg">管理员运行</div>
                  <div className="text-[11px] text-fg-muted">
                    授权一次后，开机自启与启动应用将自动以管理员身份运行（免每次确认 UAC，支持向管理员软件填充）。
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2.5">
                <Badge variant={adminStatus.taskAuthorized && adminStatus.preferAdmin ? "success" : "default"}>
                  {adminStatus.taskAuthorized && adminStatus.preferAdmin ? "已授权" : "未授权"}
                </Badge>
                <label className="relative inline-flex items-center cursor-pointer select-none">
                  <input
                    type="checkbox"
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

          {/* 自动锁定策略 & 剪贴板密码自动清空 */}
          <div className="grid grid-cols-1 gap-3 pt-0.5 @min-[560px]/settings:grid-cols-2">
            <div className="space-y-1.5">
              <label htmlFor="auto-lock-mode" className="block font-medium text-fg-muted">
                自动锁定策略
              </label>
              <div className="flex items-center gap-2">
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
                  <option value="idle">闲置自动锁定（分钟）</option>
                  <option value="system_lock_only">仅在系统锁屏或睡眠时锁定</option>
                </select>
                {securitySettings.autoLockMode === "idle" && (
                  <div className="flex shrink-0 items-center gap-1">
                    <Input
                      id="auto-lock-mins"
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
                    <span className="text-[11px] text-fg-muted">分</span>
                  </div>
                )}
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="clipboard-clear-secs" className="block font-medium text-fg-muted">
                剪贴板密码自动清空（秒，0 为不清空）
              </label>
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
                className="h-9 font-mono text-xs"
              />
            </div>
          </div>
        </section>
          </div>
        )}

        <SignupPreferences active={activeTab === "signup"} enabled={popup.enabled} onOpenAutofill={() => setActiveTab("autofill")} />

        {activeTab === "autofill" && (
          <div className="space-y-4">
            <section className="space-y-3 rounded-xl border border-border bg-surface p-4 text-xs">
              <label className="flex cursor-pointer items-center justify-between gap-3 font-medium">
                <span className="flex items-center gap-1.5">
                  <KeyRound className="size-4 text-primary" />浏览器账号建议
                  <Badge>Chrome · Edge · Firefox（实验性）· 兼容 Chromium</Badge>
                </span>
                <input type="checkbox" className="size-4 accent-primary" checked={popup.enabled}
                  onChange={(e) => changePopup({ enabled: e.target.checked })} />
              </label>
              <p className="leading-relaxed text-fg-muted">
                在 Windows 上点击登录框，显示匹配的 HTTPS 账号。默认和主域名规则允许同一主机的不同端口，同端口优先。智能推荐依据网页标题，可能来自其他域名，请核对填入网站。点选账号直接填入，不自动提交。
                无法确认页面来源时，请使用快捷键手动选择。
              </p>
              {popup.enabled && (
                <div className="space-y-3 rounded-lg border border-border bg-surface-muted/40 p-3">
                  <div className="flex flex-wrap gap-x-5 gap-y-2">
                    {([["username", "账号框建议"], ["password", "密码框建议及密码填入"],
                      ["followPassword", "分步登录时自动填入所选账号的密码（同一来源，90 秒内）"],
                      ["autoTotp", "登录后自动填入同站验证器动态码（90 秒内）"],
                      ["showLocked", "锁定时显示解锁入口"]] as const).map(([key, label]) => (
                      <label key={key} className="flex cursor-pointer items-center gap-2">
                        <input type="checkbox" className="size-3.5 accent-primary" checked={popup[key]}
                          onChange={(e) => changePopup({ [key]: e.target.checked })} />
                        {label}
                      </label>
                    ))}
                  </div>
                  <div className="flex flex-wrap items-center gap-4">
                    <label className="flex items-center gap-2">弹出延迟
                      <select className="rounded border bg-surface p-1" value={popup.delayMs}
                        onChange={(e) => changePopup({ delayMs: Number(e.target.value) })}>
                        {[80, 150, 250, 400, 600, 800].map((ms) => <option key={ms} value={ms}>{ms} 毫秒</option>)}
                      </select>
                    </label>
                    <label className="flex items-center gap-2">展开可见
                      <select className="rounded border bg-surface p-1" value={popup.maxRows}
                        onChange={(e) => changePopup({ maxRows: Number(e.target.value) })}>
                        {[1, 2, 3, 4, 5, 6, 7, 8].map((n) => <option key={n} value={n}>{n} 个账号</option>)}
                      </select>
                    </label>
                  </div>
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
              )}
              {popupError && <p role="alert" className="text-danger">{popupError}</p>}
            </section>
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <label className="flex items-center justify-between font-medium">
            桌面应用登录建议
            <input type="checkbox" checked={popup.desktopEnabled}
              onChange={e => changePopup({ desktopEnabled: e.target.checked })} />
          </label>
          {popup.desktopEnabled && <label className="flex items-center justify-between">
            锁定时在桌面登录框显示解锁入口
            <input type="checkbox" checked={popup.desktopShowLocked}
              onChange={e => changePopup({ desktopShowLocked: e.target.checked })} />
          </label>}
          {popup.desktopEnabled && <label className="flex items-center justify-between gap-3">
            <span>本地识别自绘登录框
              <span className="block text-fg-muted">解锁后，对已匹配或学过的应用自动识别前台窗口。手动选择标准填充也会尝试识别。图像不保存、不上传。</span>
            </span>
            <input type="checkbox" checked={popup.desktopVisual}
              onChange={e => changePopup({ desktopVisual: e.target.checked })} />
          </label>}
          <p className="text-fg-muted">切入登录窗口时自动推荐账号。完整填充后记住上次选择，可在快捷窗忘记推荐。排除应用会停用自动建议和视觉识别。</p>
          <div className="flex gap-2">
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
            <span>{app}</span>
            <button className="text-primary-hover" onClick={() => changePopup({ excludedApps: popup.excludedApps.filter(v => v !== app) })}>取消排除</button>
          </div>)}
        </section>
            {/* Windows 全局自动填充（Auto-Type）与拖拽识窗 */}
        <section className="rounded-xl border border-border bg-surface p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-medium text-fg">
              <Keyboard className="h-4 w-4 text-primary" />
              Windows 全局自动填充（Auto-Type）
            </div>
            {hotkey && (
              <Badge variant={hotkey.registered ? "success" : "danger"}>
                {hotkey.shortcut} · {hotkey.registered ? "已就绪" : "热键被占用"}
              </Badge>
            )}
          </div>
          <p className="text-fg-muted">
            在任意桌面软件、终端或登录输入框中按{" "}
            <kbd className="rounded border border-border bg-surface-muted px-1.5 py-0.5 font-mono text-[11px] text-fg">
              {hotkey?.shortcut || "Ctrl + Alt + Space"}
            </kbd>{" "}
            呼出快捷浮窗，回车即通过安全 Unicode 模拟键入账号密码（键入时若动鼠标或键盘将立即中止）。
          </p>

          <div className="space-y-2 rounded-lg border border-border bg-surface-muted/40 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-fg">修改全局呼出快捷键</span>
              <Button
                variant={recordingHotkey ? "default" : "outline"}
                size="sm"
                onClick={() => setRecordingHotkey((v) => !v)}
              >
                {recordingHotkey ? "请直接按下组合键... (Esc 取消)" : "点击录制快捷键"}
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

          <div className="space-y-2 rounded-lg border border-border bg-surface-muted/40 p-3">
            <label className="flex items-center justify-between gap-3 cursor-pointer select-none">
              <div>
                <div className="font-medium text-fg">快捷浮窗失焦后自动关闭</div>
                <div className="text-[11px] text-fg-muted">
                  关闭后浮窗将保持置顶显示（与浮窗右上角图钉实时同步），直到按 Esc、点关闭或执行填充
                </div>
              </div>
              <input
                type="checkbox"
                checked={autoTypeSettings.hideOnBlur}
                onChange={(e) => void updateAutoTypeOption({ hideOnBlur: e.target.checked })}
                className="h-4 w-4 shrink-0 accent-primary"
              />
            </label>
          </div>

          {/* 输入节奏与默认序列 */}
          <div className="space-y-3 rounded-lg border border-border bg-surface-muted/40 p-3">
            <div className="font-medium text-fg">输入节奏与默认序列</div>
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
              <div className="text-[10px] text-fg-subtle">
                支持占位符：{"{USERNAME}"} {"{PASSWORD}"} {"{TOTP}"} {"{TAB}"} {"{SHIFT+TAB}"} {"{ENTER}"} {"{DELAY 200}"} {"{FIELD:名称}"}
              </div>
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
          <div className="space-y-4">
            {/* 通行密钥（Passkey / FIDO2）与 Win11 系统插件状态 */}
            {!passkeyStatus && (
              <section className="rounded-xl border border-border bg-surface p-4 text-xs text-fg-muted">
                正在读取 Windows 通行密钥（Passkey）插件状态，或当前系统环境暂不支持。
              </section>
            )}
        {passkeyStatus && (
          <section className="rounded-xl border border-border bg-surface p-4 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-medium text-fg">
                <Fingerprint className="h-4 w-4 text-success" />
                通行密钥（Passkey / FIDO2）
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
            <div className="grid grid-cols-1 gap-1.5 rounded-lg bg-surface-muted/50 p-3 @min-[560px]/settings:grid-cols-3">
              <div>
                <div className="text-[11px] text-fg-subtle">已同步通行密钥</div>
                <div className="mt-0.5 font-mono font-medium text-fg">
                  {passkeyStatus.vaultPasskeyCount} 个
                </div>
              </div>
              <div>
                <div className="text-[11px] text-fg-subtle">系统 webauthn.dll</div>
                <div className="mt-0.5 font-mono font-medium text-fg">
                  API v{passkeyStatus.webauthnApiVersion}
                  {passkeyStatus.pluginApiSupported ? "（支持插件）" : "（旧版）"}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-fg-subtle">系统包身份（稀疏包）</div>
                <div className="mt-0.5 font-medium text-fg">
                  {passkeyStatus.hasPackageIdentity
                    ? passkeyStatus.isPackagedMsix
                      ? "已具备（MSIX 安装版）"
                      : "已具备（本机稀疏包）"
                    : "未安装"}
                </div>
              </div>
            </div>
            <p className="text-[11px] leading-relaxed text-fg-muted">{passkeyStatus.detail}</p>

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
                    开启后，LiteWarden 处于已解锁状态时创建或使用通行密钥将不再额外弹出 Windows PIN 确认（锁定时仍会自动弹窗解锁）。
                  </div>
                </div>
                <input
                  type="checkbox"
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
          <div className="space-y-4">
            {/* 数据存储位置与迁移 */}
        <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="flex items-center gap-1.5 font-medium text-fg">
                <HardDrive className="h-4 w-4 text-primary" />
                数据存储位置
                {storageInfo && (
                  <Badge variant={storageInfo.isCustomDir ? "primary" : "default"}>
                    {storageInfo.isCustomDir ? "自定义路径" : "默认路径"}
                  </Badge>
                )}
              </div>
              <p className="mt-0.5 text-[11px] text-fg-muted">
                密码库和设置保存在 <code className="font-mono">vault.db</code>，自动备份按账号存放在同目录的 <code className="font-mono">backups</code> 文件夹。迁移时会复制当前账号的备份和计划，原文件保留。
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
                      setStorageMsg("已备份旧文件并将当前数据迁移到该目录");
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

        {/* 密码库本地导出备份 */}
        <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
          <div>
            <div className="flex items-center gap-1.5 font-medium text-fg">
              <Download className="h-4 w-4 text-primary" />
              密码库本地导出备份
            </div>
            <p className="mt-0.5 text-[11px] text-fg-muted">
              导出标准 Bitwarden 兼容格式文件（支持加密 JSON、明文 JSON 与 CSV），全流程在本地内存完成，不经过云端或前端缓存。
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
                  ["encryptedJson", "加密 JSON（推荐）", "密码保护，丢失文件也不泄露"],
                  ["plainJson", "明文 JSON", "完整保留卡片/身份/匹配规则"],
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
                    <div className="mt-0.5 text-[10px] text-fg-muted">{desc}</div>
                  </button>
                );
              })}
            </div>

            {exportFormat !== "encryptedJson" && (
              <div className="rounded-lg border border-amber/40 bg-amber-soft px-3 py-2 text-[11px] text-amber">
                注意：明文备份不包含任何加密保护，任何人打开文件即可看到全部密码，仅建议用于立即迁移并在导入后及时彻底删除。
              </div>
            )}

            <div className="grid grid-cols-1 gap-2.5 @min-[560px]/settings:grid-cols-2">
              <div className="space-y-1">
                <label className="text-[11px] text-fg-muted">验证当前主密码 *</label>
                <Input
                  type="password"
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
                  <Input
                    type="password"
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
              <div className="flex items-center gap-1.5 font-medium text-fg">
                <Upload className="h-4 w-4 text-primary" />
                导入密码（Chrome / Edge CSV / Bitwarden JSON）
              </div>
              <p className="mt-0.5 text-[11px] text-fg-muted">
                从浏览器导出的 CSV 或 Bitwarden 明文 JSON 批量导入条目，支持预览、去重与指定分组。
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

        {activeTab === "about" && (
          <div className="space-y-4">
            {/* 安全提示与版本 */}
            <section className="rounded-xl border border-border bg-surface p-4 text-xs text-fg-muted space-y-1.5">
              <div className="flex items-center gap-1.5 font-medium text-fg">
                <Shield className="h-4 w-4 text-primary" />
                安全架构说明
              </div>
              <p>• 本地 SQLite 仅保存服务端加密密文，锁定后自动通过 Zeroize 擦除内存对称密钥。</p>
              <p>• Windows 安全复制自动排除系统剪贴板历史（Win+V）与云同步，30 秒后核对哈希自动清空。</p>
              <p>• 自动填充遵循「抓取 → 确认 → 恢复焦点 → 复核目标 → 键入」闭环，防误填串窗。</p>
              <div className="pt-2 text-[11px] text-fg-subtle flex flex-wrap items-center justify-between gap-2 border-t border-border/60">
                <div className="flex items-center gap-2">
                  <span>当前版本</span>
                  <span className="font-mono text-fg-muted">LiteWarden v{appVersion}</span>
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
                      <div className="flex items-center gap-1.5">
                        {updateInfo.assetUrl && updateInfo.assetName && (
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

            <AutofillDiagnostics status={diagStatus} onStatus={setDiagStatus} />
            {/* 诊断日志与问题反馈 */}
            <section className="rounded-xl border border-border bg-surface p-4 text-xs space-y-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-1.5 font-medium text-fg">
                    <FileText className="h-4 w-4 text-primary" />
                    诊断日志与问题反馈
                  </div>
                  <p className="mt-0.5 text-[11px] text-fg-muted">
                    报告只含运行环境、日志分类统计和填充事件摘要，不导出原始日志、网址或账号。
                  </p>
                </div>
                {diagStatus && (
                  <span className="shrink-0 text-[11px] text-fg-subtle font-mono">
                    {((diagStatus.mainLogBytes + diagStatus.passkeyLogBytes) / 1024).toFixed(1)} KB
                  </span>
                )}
              </div>

              <label className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-bg-subtle/40 px-3 py-2 cursor-pointer">
                <div>
                  <div className="font-medium text-fg">详细调试日志（排错模式）</div>
                  <div className="text-[11px] text-fg-muted">
                    开启后，浏览器账号建议日志会记录可识别的网站和嵌入页域名及端口，不含路径和表单内容。排查后建议关闭。
                  </div>
                </div>
                <input
                  type="checkbox"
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

        {/* 卸载程序与清理证书 */}
        <section className="rounded-xl border border-danger/30 bg-surface p-4 text-xs space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-1.5 font-medium text-fg">
                <Trash2 className="h-4 w-4 text-danger" />
                卸载 LiteWarden 与自签名证书
              </div>
              <p className="mt-0.5 text-[11px] text-fg-muted">
                一键卸载 MSIX 程序包并清理系统个人证书与受信任根证书（需确认一次 UAC 授权）。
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
  );
}

function AutofillDiagnostics({ status, onStatus }: {
  status: DiagnosticLogStatusDto | null;
  onStatus: (s: DiagnosticLogStatusDto) => void;
}) {
  const [rows, setRows] = useState<[string, string, string][]>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  async function refresh() {
    setBusy(true);
    setError(false);
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      onStatus(await api.getDiagnosticLogStatus());
      setRows(await invoke<[string, string, string][]>("autofill_diagnostics"));
    } catch { setError(true); }
    finally { setBusy(false); }
  }
  return <section className="space-y-3 rounded-xl border border-border bg-surface p-4 text-xs">
    <div className="flex items-center justify-between gap-3">
      <h3 className="font-medium text-fg">运行与自动填充诊断</h3>
      <button type="button" disabled={busy} onClick={refresh} className="rounded-lg bg-primary/10 px-3 py-1.5 text-primary hover:bg-primary/20">
        {busy ? "读取中…" : rows ? "刷新" : "查看最近记录"}
      </button>
    </div>
    {status && <dl className="grid grid-cols-2 gap-2 rounded-lg bg-bg-subtle/50 p-3">
      <div><dt className="text-fg-muted">密码库</dt><dd>{status.unlocked ? "已解锁" : "已锁定"}</dd></div>
      <div><dt className="text-fg-muted">自动同步</dt><dd>{status.syncMinutes ? `每 ${status.syncMinutes} 分钟` : "已关闭"}</dd></div>
      <div><dt className="text-fg-muted">同步状态</dt><dd>{status.syncBusy ? "同步中" : status.retrySecs != null ? `约 ${status.retrySecs} 秒后重试` : "空闲"}</dd></div>
      <div><dt className="text-fg-muted">本次运行最近同步成功</dt><dd>{status.lastSyncMs ? new Date(status.lastSyncMs).toLocaleString() : "暂无记录"}</dd></div>
    </dl>}
    <p className="text-fg-muted">点击刷新可重新读取状态和最近 20 条填充提示。相邻重复提示已合并。</p>
    {error ? <p role="alert">无法读取诊断记录，请稍后重试。</p> : rows && <div className="max-h-64 divide-y divide-border overflow-y-auto">
      {!rows.length && <p>暂无相关记录，请触发一次自动填充后刷新。</p>}
      {rows.map(([time, status, tip], i) => <div key={i} className="space-y-1 py-2">
        <div className="flex flex-wrap justify-between gap-1"><strong>{status}</strong><time className="tabular-nums text-fg-muted">{time}</time></div>
        <p className="text-fg-muted">{tip}</p>
      </div>)}
    </div>}
  </section>;
}
