import { invoke } from "@tauri-apps/api/core";

export interface DesktopRule {
  platform: string;
  value: string;
  field: "any" | "exe" | "title";
  isRegex: boolean;
  sequence?: string | null;
}

export interface PasskeySummary {
  credentialId: string;
  rpId: string;
  rpName?: string | null;
  userName?: string | null;
  userDisplayName?: string | null;
  creationDate?: string | null;
}

export interface VaultField {
  name: string;
  value: string;
  fieldType: number;
}

export interface VaultUri {
  uri: string;
  /** Bitwarden UriMatchType: null/undefined=默认, 0=主域名, 1=域(含端口), 2=匹配开头, 3=完全匹配, 4=正则, 5=从不 */
  matchType?: number | null;
}

export const URI_MATCH_OPTIONS: ReadonlyArray<{
  value: string;
  matchType: number | null;
  label: string;
  hint: string;
}> = [
  { value: "", matchType: null, label: "默认", hint: "按主域名匹配，同端口优先" },
  { value: "0", matchType: 0, label: "主域名", hint: "同主域名的子域名互认" },
  { value: "1", matchType: 1, label: "域（含端口）", hint: "主机名与端口必须完全一致，适合 NAS / 内网多端口 / localhost" },
  { value: "2", matchType: 2, label: "匹配开头", hint: "网址前缀一致即匹配，适合同域不同路径后台" },
  { value: "3", matchType: 3, label: "完全匹配", hint: "完整网址完全一致才匹配" },
  { value: "4", matchType: 4, label: "正则表达式", hint: "使用正则表达式匹配网址" },
  { value: "5", matchType: 5, label: "从不", hint: "仅作记录，不参与自动填充匹配" },
];

export function isMobileAppUri(raw: string): boolean {
  return /^(androidapp|iosapp):\/\//i.test(raw.trim());
}

export function getUriMatchLabel(matchType?: number | null): string | null {
  if (matchType === null || matchType === undefined) return null;
  switch (matchType) {
    case 0:
      return "主域名";
    case 1:
      return "域（含端口）";
    case 2:
      return "匹配开头";
    case 3:
      return "完全匹配";
    case 4:
      return "正则";
    case 5:
      return "从不";
    default:
      return null;
  }
}

/** 检测网址是否显式包含非默认端口号（如 192.168.1.10:5000、localhost:3000） */
export function hasExplicitPort(rawUri: string): boolean {
  const trimmed = rawUri.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith("litewarden://") ||
    lower.startsWith("wardtype://") ||
    lower.startsWith("androidapp://") ||
    lower.startsWith("iosapp://")
  ) {
    return false;
  }
  try {
    const u = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    return Boolean(u.port);
  } catch {
    return false;
  }
}

export interface VaultCard {
  cardholderName?: string | null;
  brand?: string | null;
  number?: string | null;
  expMonth?: string | null;
  expYear?: string | null;
  code?: string | null;
}

export interface VaultIdentity {
  title?: string | null;
  firstName?: string | null;
  middleName?: string | null;
  lastName?: string | null;
  address1?: string | null;
  address2?: string | null;
  address3?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  company?: string | null;
  email?: string | null;
  phone?: string | null;
  ssn?: string | null;
  username?: string | null;
  passportNumber?: string | null;
  licenseNumber?: string | null;
}

export interface CipherWriteInput {
  cipherType: number;
  folderId: string | null;
  name: string;
  favorite: boolean;
  username: string | null;
  password: string | null;
  totpSecret: string | null;
  notes: string | null;
  uris: string[];
  uriEntries?: VaultUri[] | null;
  fields: VaultField[];
  card?: VaultCard | null;
  identity?: VaultIdentity | null;
}

export interface CipherMutationResultDto {
  snapshot: VaultSnapshot;
  cipherId: string;
}

export interface VaultCipher {
  id: string;
  cipherType: number;
  folderId?: string | null;
  organizationId?: string | null;
  organizationName?: string | null;
  name: string;
  favorite: boolean;
  deleted: boolean;
  creationDate?: string | null;
  revisionDate?: string | null;
  passwordRevisionDate?: string | null;
  username?: string | null;
  password?: string | null;
  hasTotp: boolean;
  totpSecret?: string | null;
  notes?: string | null;
  uris: string[];
  uriEntries?: VaultUri[];
  desktopRules: DesktopRule[];
  passkeys: PasskeySummary[];
  fields: VaultField[];
  card?: VaultCard | null;
  identity?: VaultIdentity | null;
}

export interface VaultFolder {
  id: string;
  name: string;
}

export interface AccountSummary {
  id: string;
  email: string;
  name?: string | null;
  serverUrl: string;
  organizationCount: number;
}

export interface VaultSnapshot {
  profile: AccountSummary;
  folders: VaultFolder[];
  ciphers: VaultCipher[];
  syncedAt?: string | null;
}

export interface PinPolicy {
  maxAttempts: number;
  requireMasterOnRestart: boolean;
  minLength: number;
}

export interface PinStatusDto {
  enabled: boolean;
  policy: PinPolicy;
  failedAttempts: number;
  remainingAttempts: number;
}

export interface WinHelloStatusDto {
  available: boolean;
  enabled: boolean;
  reason: string;
}

export interface DesktopBehaviorDto {
  closeToTray: boolean;
  autostartEnabled: boolean;
}

export interface SyncSettingsDto {
  intervalMins: number;
}

export interface Win11PasskeyStatusDto {
  webauthnApiVersion: number;
  pluginApiSupported: boolean;
  hasPackageIdentity: boolean;
  isPackagedMsix: boolean;
  systemRegistrationReady: boolean;
  pluginRegistered: boolean;
  pluginEnabled: boolean;
  vaultPasskeyCount: number;
  skipUvWhenUnlocked: boolean;
  statusLabel: string;
  detail: string;
}

export interface PasskeySelfTestResult {
  credentialId: string;
  rpId: string;
  algorithm: string;
  curve: string;
  signatureLen: number;
  verified: boolean;
  message: string;
}

export interface AppStatusDto {
  status: "logged_out" | "locked" | "unlocked";
  email?: string | null;
  serverUrl?: string | null;
  syncedAt?: string | null;
  pinEnabled: boolean;
  pinRemainingAttempts: number;
  winhelloAvailable: boolean;
  winhelloEnabled: boolean;
  snapshot?: VaultSnapshot | null;
}

export interface TwoFactorChallenge {
  providers: number[];
  emailHint?: string | null;
  message?: string | null;
}

export type LoginResultDto =
  | { kind: "unlocked"; snapshot: VaultSnapshot }
  | { kind: "twoFactorRequired"; challenge: TwoFactorChallenge };

export interface LoginRequestDto {
  serverUrl: string;
  email: string;
  masterPassword: string;
  acceptInvalidCerts?: boolean;
  twoFactorProvider?: number | null;
  twoFactorToken?: string | null;
}

export interface LoginApiKeyRequestDto {
  serverUrl: string;
  clientId: string;
  clientSecret: string;
  masterPassword: string;
  acceptInvalidCerts?: boolean;
}

export interface TotpCode {
  code: string;
  nextCode: string;
  period: number;
  remainingSecs: number;
}

export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
  excludeStrictSymbols?: boolean;
}

export interface PassphraseOptions {
  wordCount: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export interface PinOptions {
  length: number;
  avoidRepeating: boolean;
}

export type VaultExportFormat = "encryptedJson" | "plainJson" | "plainCsv";

export interface ExportBackupResultDto {
  cancelled: boolean;
  path: string | null;
  itemCount: number;
  folderCount: number;
}

export interface DataStorageInfoDto {
  currentDir: string;
  defaultDir: string;
  dbPath: string;
  isCustomDir: boolean;
  dbSizeBytes: number;
  migrationWarning?: string | null;
}

export interface DiagnosticLogStatusDto {
  verboseLogging: boolean;
  logDir: string;
  mainLogBytes: number;
  passkeyLogBytes: number;
  syncBusy: boolean;
  lastSyncMs: number;
  retrySecs: number | null;
  syncMinutes: number;
  unlocked: boolean;
}

export interface ExportDiagnosticResultDto {
  cancelled: boolean;
  path: string | null;
}

export interface LatestReleaseInfoDto {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseUrl: string;
  publishedAt: string | null;
  notesExcerpt: string | null;
  assetName: string | null;
  assetUrl: string | null;
  assetSize: number | null;
  assetSha256: string | null;
}

export interface UpdateProgressDto {
  stage: "downloading" | "installing" | string;
  percent: number;
  downloadedBytes: number;
  totalBytes: number | null;
}

export type ImportFormat = "browserCsv" | "bitwardenCsv" | "bitwardenJson";

export interface ImportPreviewItemDto {
  name: string;
  username: string | null;
  primaryUri: string | null;
  cipherType: number;
  hasPassword: boolean;
  hasTotp: boolean;
  isDuplicate: boolean;
}

export interface ImportPreviewDto {
  cancelled: boolean;
  filePath: string | null;
  detectedFormat: ImportFormat | null;
  totalCount: number;
  duplicateCount: number;
  items: ImportPreviewItemDto[];
}

export interface ImportProgressDto {
  done: number;
  total: number;
}

export interface ImportExecutionResultDto {
  importedCount: number;
  skippedCount: number;
  failedCount: number;
  firstError: string | null;
}

export interface TargetDataDirInspectDto {
  normalizedDir: string;
  writable: boolean;
  isSameAsCurrent: boolean;
  hasExistingVaultDb: boolean;
  existingSizeBytes: number;
  error: string | null;
}

export interface DdgConfigDto {
  configured: boolean;
  username: string;
}

export interface AdminPrivilegeStatusDto {
  isElevated: boolean;
  taskAuthorized: boolean;
  preferAdmin: boolean;
}

export interface TargetWindowInfo {
  hwnd: number;
  pid: number;
  exeName: string;
  exePath?: string | null;
  title: string;
  isElevated: boolean;
  isBrowser: boolean;
  productName?: string | null;
  fileDescription?: string | null;
  browserUrl?: string | null;
  appIconDataUrl?: string | null;
}

export type MatchReason =
  | "remembered"
  | "domainMatch"
  | "exactExe"
  | "exactTitle"
  | "regexRule"
  | "recentUsed"
  | "smartGuess";

export interface RankedCandidate {
  cipherId: string;
  reason?: MatchReason | null;
  matchedSequence?: string | null;
  score: number;
}

export interface HotkeyStatusDto {
  registered: boolean;
  shortcut: string;
}

export interface BrowserPopupSettings {
  enabled: boolean;
  username: boolean;
  password: boolean;
  showLocked: boolean;
  followPassword: boolean;
  autoTotp: boolean;
  delayMs: number;
  maxRows: number;
  excludedHosts: string[];
  desktopVisual: boolean;
  excludedApps: string[];
}

export interface AutoTypeSettingsDto {
  browserPopup: BrowserPopupSettings;
  hideOnBlur: boolean;
  tabDelayMs: number;
  charDelayMs: number;
  defaultSequence: string;
}

export interface SecuritySettingsDto {
  autoLockMode: "idle" | "system_lock_only";
  autoLockMinutes: number;
  clipboardClearSecs: number;
}

export interface RegistrationReview {
  signupAccounts?: [string, string] | null;
  name: string;
  uri: string;
  username: string;
  password: string;
  email: string;
  serverUrl: string;
  folders: VaultFolder[];
  partial: boolean;
}

export interface QuickAccessContextDto {
  codeSites?: Record<string, string>;
  targetGeneration: number;
  targetPending: boolean;
  registrations?: [string, string][];
  status: "logged_out" | "locked" | "unlocked";
  email?: string | null;
  serverUrl?: string | null;
  target?: TargetWindowInfo | null;
  ranked: RankedCandidate[];
  ciphers: VaultCipher[];
  hotkeyRegistered: boolean;
  hotkeyLabel: string;
  hideOnBlur: boolean;
  pinEnabled: boolean;
  pinRemainingAttempts: number;
  winhelloAvailable: boolean;
  winhelloEnabled: boolean;
}

export interface QuickFillResultDto {
  completed: boolean;
  abortedByUser: boolean;
  message: string;
}

export const api = {
  getAppStatus: () => invoke<AppStatusDto>("get_app_status"),
  loginVault: (req: LoginRequestDto) => invoke<LoginResultDto>("login_vault", { req }),
  loginVaultApiKey: (req: LoginApiKeyRequestDto) =>
    invoke<VaultSnapshot>("login_vault_api_key", { req }),
  unlockVault: (masterPassword: string) =>
    invoke<VaultSnapshot>("unlock_vault", { masterPassword }),
  unlockVaultWithPin: (pin: string) =>
    invoke<VaultSnapshot>("unlock_vault_with_pin", { pin }),
  getWinHelloStatus: () => invoke<WinHelloStatusDto>("get_winhello_status"),
  enableWinHello: (masterPassword: string) =>
    invoke<WinHelloStatusDto>("enable_winhello", { masterPassword }),
  disableWinHello: () => invoke<WinHelloStatusDto>("disable_winhello"),
  unlockVaultWithWinHello: () => invoke<VaultSnapshot>("unlock_vault_with_winhello"),
  getDesktopBehavior: () => invoke<DesktopBehaviorDto>("get_desktop_behavior"),
  setDesktopBehavior: (opts: { closeToTray?: boolean; autostartEnabled?: boolean }) =>
    invoke<DesktopBehaviorDto>("set_desktop_behavior", opts),
  getSyncSettings: () => invoke<SyncSettingsDto>("get_sync_settings"),
  setSyncSettings: (intervalMins: number) =>
    invoke<SyncSettingsDto>("set_sync_settings", { intervalMins }),
  getPinStatus: () => invoke<PinStatusDto>("get_pin_status"),
  setPin: (masterPassword: string, pin: string, policy: PinPolicy) =>
    invoke<PinStatusDto>("set_pin", { masterPassword, pin, policy }),
  updatePinPolicy: (policy: PinPolicy) => invoke<PinStatusDto>("update_pin_policy", { policy }),
  clearPin: () => invoke<PinStatusDto>("clear_pin"),
  syncVault: () => invoke<VaultSnapshot>("sync_vault"),
  createCipher: (input: CipherWriteInput) =>
    invoke<CipherMutationResultDto>("create_cipher", { input }),
  updateCipher: (cipherId: string, input: CipherWriteInput, revision: string | null | undefined) =>
    invoke<VaultSnapshot>("update_cipher", { cipherId, input, revision: revision ?? null }),
  toggleCipherFavorite: (cipherId: string, favorite: boolean) =>
    invoke<VaultSnapshot>("toggle_cipher_favorite", { cipherId, favorite }),
  softDeleteCipher: (cipherId: string) =>
    invoke<VaultSnapshot>("soft_delete_cipher", { cipherId }),
  restoreCipher: (cipherId: string) =>
    invoke<VaultSnapshot>("restore_cipher", { cipherId }),
  permanentDeleteCipher: (cipherId: string) =>
    invoke<VaultSnapshot>("permanent_delete_cipher", { cipherId }),
  createFolder: (name: string) => invoke<VaultSnapshot>("create_folder", { name }),
  renameFolder: (folderId: string, name: string) =>
    invoke<VaultSnapshot>("rename_folder", { folderId, name }),
  deleteFolder: (folderId: string) => invoke<VaultSnapshot>("delete_folder", { folderId }),
  getWin11PasskeyStatus: () => invoke<Win11PasskeyStatusDto>("get_win11_passkey_status"),
  registerWin11PasskeyPlugin: () =>
    invoke<{ message: string; status: Win11PasskeyStatusDto }>("register_win11_passkey_plugin"),
  unregisterWin11PasskeyPlugin: () =>
    invoke<{ message: string; status: Win11PasskeyStatusDto }>("unregister_win11_passkey_plugin"),
  syncWin11PasskeyCredentials: () => invoke<number>("sync_win11_passkey_credentials"),
  provisionWin11PasskeyIdentity: () => invoke<string>("provision_win11_passkey_identity"),
  removeWin11PasskeyIdentity: () => invoke<string>("remove_win11_passkey_identity"),
  uninstallAppAndCerts: () => invoke<void>("uninstall_app_and_certs"),
  openWindowsDeveloperSettings: () => invoke<void>("open_windows_developer_settings"),
  openWindowsPasskeySettings: () => invoke<void>("open_windows_passkey_settings"),
  setWin11PasskeySkipUv: (skip: boolean) =>
    invoke<boolean>("set_win11_passkey_skip_uv", { skip }),
  selfTestCipherPasskey: (cipherId: string, credentialId: string) =>
    invoke<PasskeySelfTestResult>("self_test_cipher_passkey", { cipherId, credentialId }),
  deleteCipherPasskey: (cipherId: string, credentialId: string) =>
    invoke<VaultSnapshot>("delete_cipher_passkey", { cipherId, credentialId }),
  lockVault: () => invoke<void>("lock_vault"),
  logoutVault: () => invoke<void>("logout_vault"),
  getTotp: (secret: string) => invoke<TotpCode>("get_totp", { secret }),
  scanScreenTotpQr: () => invoke<string>("scan_screen_totp_qr"),
  decodeTotpQrLuma: (width: number, height: number, lumaBase64: string) =>
    invoke<string>("decode_totp_qr_luma", { width, height, lumaBase64 }),
  readClipboardTotpQr: () => invoke<string>("read_clipboard_totp_qr"),
  generatePassword: (options: PasswordOptions) =>
    invoke<string>("generate_password_cmd", { options }),
  generatePassphrase: (options: PassphraseOptions) =>
    invoke<string>("generate_passphrase_cmd", { options }),
  generatePin: (options: PinOptions) =>
    invoke<string>("generate_pin_cmd", { options }),
  exportVaultBackup: (opts: {
    masterPassword: string;
    format: VaultExportFormat;
    backupPassword?: string;
    includeDeleted?: boolean;
  }) => invoke<ExportBackupResultDto>("export_vault_backup", opts),
  duckduckgoGetConfig: () => invoke<DdgConfigDto>("duckduckgo_get_config"),
  duckduckgoSaveToken: (token: string, username?: string) =>
    invoke<DdgConfigDto>("duckduckgo_save_token", { token, username }),
  duckduckgoRequestOtp: (username: string) =>
    invoke<string>("duckduckgo_request_otp_cmd", { username }),
  duckduckgoVerifyOtp: (username: string, otp: string) =>
    invoke<DdgConfigDto>("duckduckgo_verify_otp_cmd", { username, otp }),
  duckduckgoClearConfig: () => invoke<void>("duckduckgo_clear_config"),
  duckduckgoGenerateAlias: () => invoke<string>("duckduckgo_generate_alias_cmd"),
  openExternalUrl: (url: string) => invoke<void>("open_external_url", { url }),
  copySecret: (text: string, isSecret: boolean, clearAfterSecs?: number) =>
    invoke<number>("copy_secret", { text, isSecret, clearAfterSecs }),
  getSecuritySettings: () => invoke<SecuritySettingsDto>("get_security_settings"),
  setSecuritySettings: (opts: {
    autoLockMode?: "idle" | "system_lock_only";
    autoLockMinutes?: number;
    clipboardClearSecs?: number;
  }) => invoke<SecuritySettingsDto>("set_security_settings", opts),
  reportActivity: () => invoke<void>("report_activity"),
  isRunningElevated: () => invoke<boolean>("is_running_elevated"),
  getAdminPrivilegeStatus: () =>
    invoke<AdminPrivilegeStatusDto>("get_admin_privilege_status"),
  setAdminPrivilegeMode: (enabled: boolean, relaunchNow?: boolean) =>
    invoke<AdminPrivilegeStatusDto>("set_admin_privilege_mode", { enabled, relaunchNow }),
  relaunchAsAdmin: () => invoke<void>("relaunch_as_admin"),
  getHotkeyStatus: () => invoke<HotkeyStatusDto>("get_hotkey_status"),
  setGlobalHotkey: (shortcut: string) => invoke<HotkeyStatusDto>("set_global_hotkey", { shortcut }),
  getAutoTypeSettings: () => invoke<AutoTypeSettingsDto>("get_autotype_settings"),
  setAutoTypeSettings: (opts: {
    browserPopup?: BrowserPopupSettings;
    hideOnBlur?: boolean;
    tabDelayMs?: number;
    charDelayMs?: number;
    defaultSequence?: string;
  }) => invoke<AutoTypeSettingsDto>("set_autotype_settings", opts),
  registrationDraft: (id: string, remove = false) =>
    invoke<RegistrationReview | null>("registration_draft", { id, remove }),
  getQuickAccessContext: () => invoke<QuickAccessContextDto>("get_quick_access_context"),
  openQuickAccessPreview: () => invoke<void>("open_quick_access_preview"),
  hideQuickAccess: (restoreFocus = true) =>
    invoke<void>("hide_quick_access", { restoreFocus }),
  bindTargetToCipher: (cipherId: string) =>
    invoke<string>("bind_target_to_cipher", { cipherId }),
  forgetWindowRecommendation: (cipherId: string) =>
    invoke<string>("forget_window_recommendation", { cipherId }),
  probeCursorWindow: () => invoke<TargetWindowInfo | null>("probe_cursor_window"),
  waitForDragProbe: () => invoke<TargetWindowInfo | null>("wait_for_drag_probe"),
  executeQuickFill: (
    targetGeneration: number,
    cipherId: string,
    mode: string,
    shownSite?: string,
  ) =>
    invoke<QuickFillResultDto>("execute_quick_fill", {
      targetGeneration,
      cipherId,
      mode,
      shownSite,
      // 兼容热更新时仍在运行的旧版后端。
      copyTotpAfter: false,
      clearBeforeType: true,
    }),
  getDataStorageInfo: () => invoke<DataStorageInfoDto>("get_data_storage_info"),
  inspectTargetDataDir: (targetDir: string) =>
    invoke<TargetDataDirInspectDto>("inspect_target_data_dir", { targetDir }),
  pickDataDirectory: (initialDir?: string) =>
    invoke<string | null>("pick_data_directory", { initialDir }),
  changeDataDirectory: (targetDir: string, mode?: "migrate" | "use_existing") =>
    invoke<DataStorageInfoDto>("change_data_directory", { targetDir, mode }),
  openDataDirectory: () => invoke<void>("open_data_directory"),
  getDiagnosticLogStatus: () =>
    invoke<DiagnosticLogStatusDto>("get_diagnostic_log_status"),
  setVerboseLogging: (enabled: boolean) =>
    invoke<void>("set_verbose_logging", { enabled }),
  openLogDirectory: () => invoke<void>("open_log_directory"),
  exportDiagnosticReport: () =>
    invoke<ExportDiagnosticResultDto>("export_diagnostic_report"),
  logFrontendEvent: (level: "error" | "warn" | "debug", tag: string, message: string) =>
    invoke<void>("log_frontend_event", { level, tag, message }),
  checkAppUpdate: () => invoke<LatestReleaseInfoDto>("check_app_update"),
  downloadAndInstallUpdate: (opts: {
    url: string;
    assetName: string;
    expectedSha256: string | null;
  }) => invoke<void>("download_and_install_update", opts),
  pickAndPreviewImportFile: () =>
    invoke<ImportPreviewDto>("pick_and_preview_import_file"),
  executeVaultImport: (opts: {
    filePath: string;
    folderId: string | null;
    skipDuplicates: boolean;
  }) => invoke<ImportExecutionResultDto>("execute_vault_import", opts),
};
