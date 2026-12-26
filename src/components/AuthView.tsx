import { useEffect, useState, type FormEvent } from "react";
import {
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Loader2,
  Lock,
  LogOut,
  Server,
  ShieldCheck,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { api, type TwoFactorChallenge, type VaultSnapshot } from "@/lib/tauri";

interface AuthViewProps {
  mode: "logged_out" | "locked";
  savedEmail?: string | null;
  savedServerUrl?: string | null;
  pinEnabled?: boolean;
  pinRemainingAttempts?: number;
  winhelloEnabled?: boolean;
  onUnlocked: (snapshot: VaultSnapshot) => void;
  onLoggedOut: () => void;
}

type AuthMethod = "api_key" | "password";

const SERVER_PRESETS = [
  { label: "Bitwarden 官方 (US)", url: "https://vault.bitwarden.com", defaultAuth: "api_key" as AuthMethod },
  { label: "Bitwarden 欧区 (EU)", url: "https://vault.bitwarden.eu", defaultAuth: "api_key" as AuthMethod },
  { label: "自建 Vaultwarden", url: "https://", defaultAuth: "password" as AuthMethod },
];

const TWO_FACTOR_NAMES: Record<number, string> = {
  0: "身份验证器 App (TOTP)",
  1: "邮箱验证码",
  2: "Duo 认证",
  3: "YubiKey 硬件密钥",
  4: "U2F 安全密钥（旧版）",
  6: "组织 Duo 认证",
  7: "WebAuthn / 安全密钥（暂不支持，请选验证器或邮箱）",
};

export function AuthView({
  mode,
  savedEmail,
  savedServerUrl,
  pinEnabled = false,
  pinRemainingAttempts = 0,
  winhelloEnabled = false,
  onUnlocked,
  onLoggedOut,
}: AuthViewProps) {
  const initialServer = savedServerUrl || "https://vault.bitwarden.com";
  const isOfficialInitial =
    initialServer === "https://vault.bitwarden.com" ||
    initialServer === "https://vault.bitwarden.eu";

  const [serverUrl, setServerUrl] = useState(initialServer);
  const [authMethod, setAuthMethod] = useState<AuthMethod>(
    isOfficialInitial ? "api_key" : "password",
  );
  const [unlockMethod, setUnlockMethod] = useState<"pin" | "master">(
    pinEnabled ? "pin" : "master",
  );
  const [pinAvailable, setPinAvailable] = useState(pinEnabled);
  const [remainingPinAttempts, setRemainingPinAttempts] = useState(pinRemainingAttempts);
  const [pinCode, setPinCode] = useState("");
  const [showPin, setShowPin] = useState(false);

  useEffect(() => {
    setPinAvailable(pinEnabled);
    setUnlockMethod(pinEnabled ? "pin" : "master");
  }, [pinEnabled]);

  useEffect(() => {
    setRemainingPinAttempts(pinRemainingAttempts);
  }, [pinRemainingAttempts]);

  // 邮箱 + 主密码模式字段
  const [email, setEmail] = useState(savedEmail || "");
  // API Key 模式字段
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [showSecret, setShowSecret] = useState(false);

  const [masterPassword, setMasterPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [acceptInvalidCerts, setAcceptInvalidCerts] = useState(false);

  const [challenge, setChallenge] = useState<TwoFactorChallenge | null>(null);
  const [twoFactorProvider, setTwoFactorProvider] = useState<number>(0);
  const [twoFactorToken, setTwoFactorToken] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isSelfHosted =
    serverUrl !== "https://vault.bitwarden.com" &&
    serverUrl !== "https://vault.bitwarden.eu";

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (authMethod === "api_key") {
        const snapshot = await api.loginVaultApiKey({
          serverUrl: serverUrl.trim(),
          clientId: clientId.trim(),
          clientSecret: clientSecret.trim(),
          masterPassword,
          acceptInvalidCerts: isSelfHosted ? acceptInvalidCerts : false,
        });
        setMasterPassword("");
        setClientSecret("");
        onUnlocked(snapshot);
      } else {
        const res = await api.loginVault({
          serverUrl: serverUrl.trim(),
          email: email.trim(),
          masterPassword,
          acceptInvalidCerts: isSelfHosted ? acceptInvalidCerts : false,
          twoFactorProvider: challenge ? twoFactorProvider : null,
          twoFactorToken: challenge ? twoFactorToken.trim() : null,
        });

        if (res.kind === "twoFactorRequired") {
          setChallenge(res.challenge);
          const preferred = res.challenge.providers.includes(0)
            ? 0
            : res.challenge.providers[0] ?? 0;
          setTwoFactorProvider(preferred);
          setTwoFactorToken("");
        } else {
          setMasterPassword("");
          setTwoFactorToken("");
          onUnlocked(res.snapshot);
        }
      }
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleUnlockSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const snapshot =
        unlockMethod === "pin" && pinAvailable
          ? await api.unlockVaultWithPin(pinCode)
          : await api.unlockVault(masterPassword);
      setMasterPassword("");
      setPinCode("");
      onUnlocked(snapshot);
    } catch (err) {
      const msg = typeof err === "string" ? err : String(err);
      setError(msg);
      if (unlockMethod === "pin") {
        setPinCode("");
        if (msg.includes("已自动销毁") || msg.includes("已自动清除") || msg.includes("未启用快速 PIN")) {
          setRemainingPinAttempts(0);
          setPinAvailable(false);
          setUnlockMethod("master");
        } else {
          const match = msg.match(/还可尝试\s*(\d+)\s*次/);
          if (match) {
            setRemainingPinAttempts(Number(match[1]));
          } else {
            setRemainingPinAttempts((prev) => Math.max(0, prev - 1));
          }
        }
      }
    } finally {
      setLoading(false);
    }
  };

  const handleWinHelloUnlock = async () => {
    setError(null);
    setLoading(true);
    try {
      const snapshot = await api.unlockVaultWithWinHello();
      setMasterPassword("");
      setPinCode("");
      onUnlocked(snapshot);
    } catch (err) {
      setError(typeof err === "string" ? err : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = async () => {
    await api.logoutVault();
    setMasterPassword("");
    setClientSecret("");
    setChallenge(null);
    onLoggedOut();
  };

  return (
    <div className="lw-scroll flex h-full w-full justify-center overflow-y-auto bg-bg p-4 sm:p-6">
      <div className="my-auto min-w-0 w-full max-w-md rounded-2xl border border-border bg-surface p-5 shadow-sm sm:p-8">
        <div className="mb-5 flex items-center gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-primary text-primary-fg shadow-xs">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-lg font-semibold tracking-tight text-fg">LiteWarden</h1>
              <Badge variant="primary">{mode === "locked" ? "已锁定" : "登录"}</Badge>
            </div>
            <p className="text-xs text-fg-muted">
              {mode === "locked"
                ? "本地密码库已锁定，支持离线快速解锁"
                : "连接 Bitwarden 官方或自建 Vaultwarden 服务端"}
            </p>
          </div>
        </div>

        {mode === "locked" ? (
          <form onSubmit={handleUnlockSubmit} className="space-y-4">
            <div className="rounded-xl border border-border bg-surface-muted/60 px-3.5 py-3 text-xs">
              <div className="break-all font-medium text-fg">{savedEmail}</div>
              <div className="mt-0.5 truncate text-fg-muted">{savedServerUrl}</div>
            </div>

            {winhelloEnabled && (
              <Button
                type="button"
                variant="outline"
                size="lg"
                disabled={loading}
                onClick={() => void handleWinHelloUnlock()}
                className="w-full border-primary/40 bg-primary-soft/60 text-primary hover:bg-primary-soft"
              >
                {loading ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Fingerprint className="h-4 w-4" />
                )}
                使用 Windows Hello 生物识别解锁
              </Button>
            )}

            {pinAvailable && (
              <div className="grid grid-cols-2 gap-1.5 rounded-lg bg-surface-muted p-1 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMethod("pin");
                    setError(null);
                  }}
                  className={`rounded-md py-1.5 font-medium transition-colors cursor-pointer ${
                    unlockMethod === "pin"
                      ? "bg-surface text-primary shadow-xs"
                      : "text-fg-muted hover:text-fg"
                  }`}
                >
                  快速 PIN 解锁
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMethod("master");
                    setError(null);
                  }}
                  className={`rounded-md py-1.5 font-medium transition-colors cursor-pointer ${
                    unlockMethod === "master"
                      ? "bg-surface text-primary shadow-xs"
                      : "text-fg-muted hover:text-fg"
                  }`}
                >
                  主密码解锁
                </button>
              </div>
            )}

            {unlockMethod === "pin" && pinAvailable ? (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="unlock-pin" className="font-medium text-fg-muted">
                    快速 PIN
                  </label>
                  {remainingPinAttempts > 0 && (
                    <span className="text-[11px] text-fg-subtle">
                      可用尝试次数：{remainingPinAttempts}
                    </span>
                  )}
                </div>
                <div className="relative">
                  <Input
                    id="unlock-pin"
                    name="pin"
                    type={showPin ? "text" : "password"}
                    autoComplete="off"
                    enterKeyHint="done"
                    required
                    autoFocus
                    placeholder="输入快速 PIN 码解锁"
                    value={pinCode}
                    onChange={(e) => setPinCode(e.target.value)}
                    className="pr-9 tracking-widest"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPin((v) => !v)}
                    aria-label={showPin ? "隐藏 PIN" : "显示 PIN"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                  >
                    {showPin ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-1.5">
                <label htmlFor="unlock-password" className="block text-xs font-medium text-fg-muted">
                  主密码
                </label>
                <div className="relative">
                  <Input
                    id="unlock-password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    enterKeyHint="done"
                    required
                    autoFocus
                    placeholder="输入主密码解锁密码库"
                    value={masterPassword}
                    onChange={(e) => setMasterPassword(e.target.value)}
                    className="pr-9"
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
            )}

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger"
              >
                {error}
              </div>
            )}

            <Button type="submit" className="w-full" size="lg" disabled={loading}>
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
              {loading
                ? "正在验证并解密..."
                : unlockMethod === "pin" && pinAvailable
                  ? "使用 PIN 解锁"
                  : "使用主密码解锁"}
            </Button>

            <div className="pt-1 text-center">
              <Button type="button" variant="ghost" size="sm" onClick={handleLogout}>
                <LogOut className="h-3.5 w-3.5" />
                退出并切换账号
              </Button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleLoginSubmit} className="space-y-4">
            {!challenge ? (
              <>
                <div className="space-y-2">
                  <span className="block text-xs font-medium text-fg-muted">服务端选择</span>
                  <div className="flex flex-wrap gap-1.5">
                    {SERVER_PRESETS.map((preset) => {
                      const isCustomPreset = preset.url === "https://";
                      const active = isCustomPreset ? isSelfHosted : serverUrl === preset.url;
                      return (
                        <button
                          key={preset.label}
                          type="button"
                          onClick={() => {
                            if (isCustomPreset) {
                              setServerUrl((prev) =>
                                prev === "https://vault.bitwarden.com" ||
                                prev === "https://vault.bitwarden.eu" ||
                                !prev.trim()
                                  ? "https://"
                                  : prev,
                              );
                            } else {
                              setServerUrl(preset.url);
                            }
                            setAuthMethod(preset.defaultAuth);
                            setError(null);
                          }}
                          className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                            active
                              ? "border-primary bg-primary-soft text-primary"
                              : "border-border bg-surface-muted/50 text-fg-muted hover:text-fg"
                          }`}
                        >
                          {preset.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="server-url" className="block text-xs font-medium text-fg-muted">
                    服务器地址
                  </label>
                  <div className="relative">
                    <Server className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-subtle" />
                    <Input
                      id="server-url"
                      name="serverUrl"
                      type="text"
                      inputMode="url"
                      spellCheck={false}
                      enterKeyHint="next"
                      required
                      placeholder="https://vw.example.com"
                      value={serverUrl}
                      onChange={(e) => setServerUrl(e.target.value)}
                      className="pl-8"
                    />
                  </div>
                </div>

                {/* 认证方式切换 */}
                <fieldset className="space-y-1.5">
                  <legend className="text-xs font-medium text-fg-muted">认证方式</legend>
                  <div className="space-y-1.5 pt-0.5">
                    <label
                      className={`flex items-center gap-2.5 rounded-lg border px-3 py-2 text-xs transition-colors cursor-pointer ${
                        authMethod === "api_key"
                          ? "border-primary bg-primary-soft/60 text-fg"
                          : "border-border bg-surface-muted/40 text-fg-muted hover:text-fg"
                      }`}
                    >
                      <input
                        type="radio"
                        name="authMethod"
                        checked={authMethod === "api_key"}
                        onChange={() => {
                          setAuthMethod("api_key");
                          setError(null);
                        }}
                        className="h-3.5 w-3.5 accent-primary"
                      />
                      <span>
                        <strong className="font-medium text-fg">API Key + 主密码</strong>
                        <span className="ml-1 text-fg-muted">（官方云推荐，免邮件设备验证）</span>
                      </span>
                    </label>
                    <label
                      className={`flex items-center gap-2.5 rounded-lg border px-3 py-2 text-xs transition-colors cursor-pointer ${
                        authMethod === "password"
                          ? "border-primary bg-primary-soft/60 text-fg"
                          : "border-border bg-surface-muted/40 text-fg-muted hover:text-fg"
                      }`}
                    >
                      <input
                        type="radio"
                        name="authMethod"
                        checked={authMethod === "password"}
                        onChange={() => {
                          setAuthMethod("password");
                          setError(null);
                        }}
                        className="h-3.5 w-3.5 accent-primary"
                      />
                      <span>
                        <strong className="font-medium text-fg">邮箱 + 主密码</strong>
                        <span className="ml-1 text-fg-muted">（适合自建 Vaultwarden）</span>
                      </span>
                    </label>
                  </div>
                </fieldset>

                {authMethod === "api_key" ? (
                  <>
                    <div className="space-y-1.5">
                      <label htmlFor="api-client-id" className="block text-xs font-medium text-fg-muted">
                        Client ID
                      </label>
                      <Input
                        id="api-client-id"
                        name="clientId"
                        type="text"
                        autoComplete="username"
                        spellCheck={false}
                        enterKeyHint="next"
                        required
                        placeholder="user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                        value={clientId}
                        onChange={(e) => setClientId(e.target.value)}
                      />
                    </div>

                    <div className="space-y-1.5">
                      <label
                        htmlFor="api-client-secret"
                        className="block text-xs font-medium text-fg-muted"
                      >
                        Client Secret
                      </label>
                      <div className="relative">
                        <Input
                          id="api-client-secret"
                          name="clientSecret"
                          type={showSecret ? "text" : "password"}
                          autoComplete="off"
                          spellCheck={false}
                          enterKeyHint="next"
                          required
                          placeholder="在网页版「账号设置 → 安全 → 密钥」中查看"
                          value={clientSecret}
                          onChange={(e) => setClientSecret(e.target.value)}
                          className="pr-9"
                        />
                        <button
                          type="button"
                          onClick={() => setShowSecret((v) => !v)}
                          aria-label={showSecret ? "隐藏 Client Secret" : "显示 Client Secret"}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg cursor-pointer"
                        >
                          {showSecret ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </button>
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="space-y-1.5">
                    <label htmlFor="login-email" className="block text-xs font-medium text-fg-muted">
                      账号邮箱
                    </label>
                    <Input
                      id="login-email"
                      name="email"
                      type="email"
                      autoComplete="username"
                      spellCheck={false}
                      enterKeyHint="next"
                      required
                      placeholder="name@example.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                    />
                  </div>
                )}

                <div className="space-y-1.5">
                  <label
                    htmlFor="login-password"
                    className="block text-xs font-medium text-fg-muted"
                  >
                    主密码
                  </label>
                  <div className="relative">
                    <Input
                      id="login-password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete="current-password"
                      enterKeyHint="done"
                      required
                      placeholder="输入主密码"
                      value={masterPassword}
                      onChange={(e) => setMasterPassword(e.target.value)}
                      className="pr-9"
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

                <p className="text-xs leading-5 text-fg-muted">
                  主密码在本机处理，不发送明文。
                  {authMethod === "api_key"
                    ? "登录会将 Client ID 和 Client Secret 发给所选服务器，请先核对地址。"
                    : "登录会将邮箱和本机计算的密码验证值发给所选服务器。"}
                </p>
                {isSelfHosted && (/^http:/i.test(serverUrl.trim()) || acceptInvalidCerts) && (
                  <p role="alert" className="text-xs leading-5 text-danger">
                    {/^http:/i.test(serverUrl.trim())
                      ? "HTTP 连接未加密，登录凭据可能被截获。建议改用 HTTPS。"
                      : "已跳过证书校验，无法可靠确认服务器身份。建议使用受信任的证书。"}
                  </p>
                )}
                {isSelfHosted && (
                  <label
                    title="此选项会接受无效证书，无法限定为某一张自签名证书"
                    className="flex items-center gap-2 text-xs text-fg-muted cursor-pointer select-none"
                  >
                    <input
                      type="checkbox"
                      checked={acceptInvalidCerts}
                      onChange={(e) => setAcceptInvalidCerts(e.target.checked)}
                      className="h-3.5 w-3.5 rounded accent-primary"
                    />
                    跳过 HTTPS 证书校验（含自签名证书，有风险）
                  </label>
                )}
              </>
            ) : (
              <div className="space-y-4">
                <div className="rounded-xl border border-primary/30 bg-primary-soft px-3.5 py-3 text-xs text-fg">
                  <div className="flex items-center gap-1.5 font-medium text-primary">
                    <KeyRound className="h-4 w-4" />
                    需要两步验证（2FA）
                  </div>
                  <p className="mt-1 text-fg-muted">
                    {challenge.emailHint
                      ? `验证邮件已发送至 ${challenge.emailHint}`
                      : "请输入你的两步验证码以完成安全登录"}
                  </p>
                </div>

                {challenge.providers.length > 1 && (
                  <div className="space-y-1.5">
                    <label
                      htmlFor="two-factor-provider"
                      className="block text-xs font-medium text-fg-muted"
                    >
                      验证方式
                    </label>
                    <select
                      id="two-factor-provider"
                      value={twoFactorProvider}
                      onChange={(e) => setTwoFactorProvider(Number(e.target.value))}
                      className="flex h-9 w-full rounded-lg border border-border bg-surface px-3 text-sm text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50"
                    >
                      {challenge.providers.map((p) => (
                        <option key={p} value={p}>
                          {TWO_FACTOR_NAMES[p] ?? `方式 #${p}`}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div className="space-y-1.5">
                  <label
                    htmlFor="two-factor-token"
                    className="block text-xs font-medium text-fg-muted"
                  >
                    验证码
                  </label>
                  <Input
                    id="two-factor-token"
                    name="twoFactorToken"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    enterKeyHint="done"
                    required
                    autoFocus
                    placeholder="输入 6 位验证码"
                    value={twoFactorToken}
                    onChange={(e) => setTwoFactorToken(e.target.value)}
                  />
                </div>

                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setChallenge(null);
                    setError(null);
                  }}
                >
                  返回修改账号信息
                </Button>
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-xs text-danger break-all"
              >
                {error}
              </div>
            )}

            <Button type="submit" className="w-full" size="lg" disabled={loading}>
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading
                ? "正在登录并同步密文库..."
                : challenge
                  ? "验证并登录"
                  : "登录并同步"}
            </Button>

            <p className="text-center text-[11px] text-fg-subtle">
              本地密码库缓存以密文保存
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
