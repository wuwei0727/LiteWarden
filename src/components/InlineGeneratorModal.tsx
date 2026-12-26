import { useCallback, useEffect, useState } from "react";
import {
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Loader2,
  Mail,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Wand2,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, SecretInput } from "@/components/ui/input";
import {
  loadSavedPrefs,
  renderHighlightedValue,
  saveGeneratorPrefs,
  type GeneratorMode,
} from "@/components/GeneratorView";
import {
  api,
  type DdgConfigDto,
  type PassphraseOptions,
  type PasswordOptions,
  type PinOptions,
} from "@/lib/tauri";

interface InlineGeneratorModalProps {
  open: boolean;
  targetField: "username" | "password";
  initialMode?: GeneratorMode;
  onClose: () => void;
  onApplyUsername: (value: string) => void;
  onApplyPassword: (value: string) => void;
}

export function InlineGeneratorModal({
  open,
  targetField,
  initialMode,
  onClose,
  onApplyUsername,
  onApplyPassword,
}: InlineGeneratorModalProps) {
  const [prefsLoaded, setPrefsLoaded] = useState(() => loadSavedPrefs());
  const [mode, setMode] = useState<GeneratorMode>(
    initialMode ?? (targetField === "username" ? "duckduckgo" : prefsLoaded.mode === "duckduckgo" ? "password" : prefsLoaded.mode),
  );
  const [passwordOpts, setPasswordOpts] = useState<PasswordOptions>(prefsLoaded.password);
  const [passphraseOpts, setPassphraseOpts] = useState<PassphraseOptions>(prefsLoaded.passphrase);
  const [pinOpts, setPinOpts] = useState<PinOptions>(prefsLoaded.pin);

  const [generated, setGenerated] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [ddgConfig, setDdgConfig] = useState<DdgConfigDto>({ configured: false, username: "" });
  const [ddgAuthTab, setDdgAuthTab] = useState<"otp" | "token">("otp");
  const [ddgTokenInput, setDdgTokenInput] = useState("");
  const [ddgUserInput, setDdgUserInput] = useState("");
  const [ddgOtpInput, setDdgOtpInput] = useState("");
  const [ddgOtpSent, setDdgOtpSent] = useState(false);
  const [ddgReadError, setDdgReadError] = useState(false);
  const [ddgNotice, setDdgNotice] = useState<string | null>(null);
  const [ddgBusy, setDdgBusy] = useState(false);

  const runGenerate = useCallback(
    async (
      targetMode: GeneratorMode,
      pwdOpts: PasswordOptions,
      phraseOpts: PassphraseOptions,
      pOpts: PinOptions,
      ddgReady: boolean,
    ) => {
      setError(null);
      if (targetMode === "duckduckgo") {
        if (!ddgReady) {
          setGenerated("");
          return;
        }
        setBusy(true);
        try {
          const alias = await api.duckduckgoGenerateAlias();
          setGenerated(alias);
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        } finally {
          setBusy(false);
        }
        return;
      }

      setBusy(true);
      try {
        let value = "";
        if (targetMode === "password") {
          value = await api.generatePassword(pwdOpts);
        } else if (targetMode === "passphrase") {
          value = await api.generatePassphrase(phraseOpts);
        } else {
          value = await api.generatePin(pOpts);
        }
        setGenerated(value);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(false);
      }
    },
    [],
  );

  // 打开弹窗时刷新本地偏好与 DDG 配置并自动生成一次
  useEffect(() => {
    if (!open) return;
    const latest = loadSavedPrefs();
    setPrefsLoaded(latest);
    setPasswordOpts(latest.password);
    setPassphraseOpts(latest.passphrase);
    setPinOpts(latest.pin);
    const nextMode: GeneratorMode =
      initialMode ??
      (targetField === "username"
        ? "duckduckgo"
        : latest.mode === "duckduckgo"
          ? "password"
          : latest.mode);
    setMode(nextMode);
    setError(null);
    setCopied(false);

    let cancelled = false;
    void api
      .duckduckgoGetConfig()
      .then((cfg) => {
        if (cancelled) return;
        setDdgReadError(false);
        setDdgConfig(cfg);
        if (cfg.username) setDdgUserInput(cfg.username);
        void runGenerate(nextMode, latest.password, latest.passphrase, latest.pin, cfg.configured);
      })
      .catch(() => {
        if (cancelled) return;
        setDdgReadError(true);
        void runGenerate(nextMode, latest.password, latest.passphrase, latest.pin, false);
      });

    return () => {
      cancelled = true;
    };
  }, [open, initialMode, targetField, runGenerate]);

  // 同步偏好到 localStorage
  useEffect(() => {
    if (!open) return;
    saveGeneratorPrefs({
      mode,
      password: passwordOpts,
      passphrase: passphraseOpts,
      pin: pinOpts,
    });
  }, [open, mode, passwordOpts, passphraseOpts, pinOpts]);

  // Esc 关闭
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleModeSwitch = (next: GeneratorMode) => {
    setMode(next);
    void runGenerate(next, passwordOpts, passphraseOpts, pinOpts, ddgConfig.configured);
  };

  const handleCopy = async () => {
    if (!generated) return;
    try {
      await api.copySecret(generated, mode !== "duckduckgo");
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // 忽略剪贴板异常
    }
  };

  const handleSaveDdgToken = async () => {
    if (!ddgTokenInput.trim()) return;
    setDdgBusy(true);
    setDdgNotice(null);
    setError(null);
    try {
      const cfg = await api.duckduckgoSaveToken(ddgTokenInput, ddgUserInput || undefined);
      setDdgReadError(false);
      setDdgConfig(cfg);
      setDdgTokenInput("");
      const alias = await api.duckduckgoGenerateAlias();
      setGenerated(alias);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDdgBusy(false);
    }
  };

  const handleRequestDdgOtp = async () => {
    if (!ddgUserInput.trim()) return;
    setDdgBusy(true);
    setDdgNotice(null);
    setError(null);
    try {
      const user = await api.duckduckgoRequestOtp(ddgUserInput);
      setDdgUserInput(user);
      setDdgOtpSent(true);
      setDdgNotice(`验证码已发送至 ${user}@duck.com 转发邮箱`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDdgBusy(false);
    }
  };

  const handleVerifyDdgOtp = async () => {
    if (!ddgUserInput.trim() || !ddgOtpInput.trim()) return;
    setDdgBusy(true);
    setDdgNotice(null);
    setError(null);
    try {
      const cfg = await api.duckduckgoVerifyOtp(ddgUserInput, ddgOtpInput);
      setDdgReadError(false);
      setDdgConfig(cfg);
      setDdgOtpInput("");
      setDdgOtpSent(false);
      setDdgNotice(null);
      const alias = await api.duckduckgoGenerateAlias();
      setGenerated(alias);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDdgBusy(false);
    }
  };

  const applyAsUsername = mode === "duckduckgo" || targetField === "username";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-3 backdrop-blur-[1px]"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-md flex-col overflow-hidden rounded-2xl border border-border bg-surface shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* 头部 */}
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            <Wand2 className="h-4 w-4 text-primary" />
            <span className="text-sm font-semibold text-fg">凭据生成器</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭生成器"
            className="rounded-lg p-1 text-fg-muted hover:bg-surface-muted hover:text-fg cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 模式切换 */}
        <div className="grid grid-cols-4 gap-1 border-b border-border bg-surface-muted/40 p-1.5 text-[11px]">
          {(
            [
              ["password", "随机密码", KeyRound],
              ["passphrase", "密码短语", Sparkles],
              ["pin", "PIN 码", ShieldCheck],
              ["duckduckgo", "DDG 邮箱", Mail],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              onClick={() => handleModeSwitch(id)}
              className={`flex items-center justify-center gap-1 rounded-lg py-1.5 font-medium transition-colors cursor-pointer ${
                mode === id
                  ? "bg-primary text-white shadow-xs"
                  : "text-fg-muted hover:bg-surface hover:text-fg"
              }`}
            >
              <Icon className="h-3 w-3 shrink-0" />
              <span className="truncate">{label}</span>
            </button>
          ))}
        </div>

        {/* 内容区 */}
        <div className="flex-1 space-y-3 overflow-y-auto p-4 text-xs">
          {/* 结果展示 */}
          <div className="rounded-xl border border-border bg-bg/70 p-3 space-y-2.5">
            <div className="min-h-[42px] flex items-center justify-center break-all text-center font-mono text-sm leading-relaxed select-all">
              {busy ? (
                <span className="inline-flex items-center gap-1.5 text-xs text-fg-muted">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  正在生成...
                </span>
              ) : generated ? (
                <span>{renderHighlightedValue(generated, mode)}</span>
              ) : (
                <span className="text-xs text-fg-subtle">
                  {mode === "duckduckgo" && !ddgConfig.configured
                    ? "请先在下方配置 DuckDuckGo API Token"
                    : "点击下方按钮生成"}
                </span>
              )}
            </div>

            <div className="flex items-center justify-end gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={busy || (mode === "duckduckgo" && !ddgConfig.configured)}
                onClick={() =>
                  void runGenerate(mode, passwordOpts, passphraseOpts, pinOpts, ddgConfig.configured)
                }
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                {mode === "duckduckgo" ? "新邮箱" : "换一个"}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!generated}
                onClick={() => void handleCopy()}
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? "已复制" : "复制"}
              </Button>
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-[11px] text-red-500">
              {error}
            </div>
          )}

          {/* 参数调节区 */}
          {mode === "password" && (
            <div className="space-y-2.5 rounded-xl border border-border bg-bg/40 p-3">
              <div className="flex items-center justify-between">
                <span className="text-fg-muted">密码长度</span>
                <span className="font-mono font-semibold text-primary">{passwordOpts.length} 位</span>
              </div>
              <input
                type="range"
                min={6}
                max={64}
                value={passwordOpts.length}
                onChange={(e) => {
                  const next = { ...passwordOpts, length: Number(e.target.value) };
                  setPasswordOpts(next);
                  void runGenerate("password", next, passphraseOpts, pinOpts, ddgConfig.configured);
                }}
                className="w-full accent-primary cursor-pointer"
              />
              <div className="grid grid-cols-2 gap-1.5 pt-1">
                {(
                  [
                    ["uppercase", "大写字母 (A-Z)"],
                    ["lowercase", "小写字母 (a-z)"],
                    ["digits", "数字 (0-9)"],
                    ["symbols", "特殊符号 (!@#$)"],
                    ["avoidAmbiguous", "排除易混 (0O/1lI)"],
                    ["excludeStrictSymbols", "排除括号类符号"],
                  ] as const
                ).map(([key, label]) => {
                  const checked = Boolean(passwordOpts[key]);
                  return (
                    <label
                      key={key}
                      className="flex items-center gap-1.5 rounded-lg border border-border/70 bg-surface px-2 py-1.5 text-[11px] cursor-pointer hover:border-primary/40"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={(e) => {
                          const next = { ...passwordOpts, [key]: e.target.checked };
                          if (
                            !next.uppercase &&
                            !next.lowercase &&
                            !next.digits &&
                            !next.symbols
                          ) {
                            return;
                          }
                          setPasswordOpts(next);
                          void runGenerate("password", next, passphraseOpts, pinOpts, ddgConfig.configured);
                        }}
                        className="accent-primary"
                      />
                      <span className="truncate text-fg">{label}</span>
                    </label>
                  );
                })}
              </div>
            </div>
          )}

          {mode === "passphrase" && (
            <div className="space-y-2.5 rounded-xl border border-border bg-bg/40 p-3">
              <div className="flex items-center justify-between">
                <span className="text-fg-muted">单词数量</span>
                <span className="font-mono font-semibold text-primary">{passphraseOpts.wordCount} 个</span>
              </div>
              <input
                type="range"
                min={3}
                max={10}
                value={passphraseOpts.wordCount}
                onChange={(e) => {
                  const next = { ...passphraseOpts, wordCount: Number(e.target.value) };
                  setPassphraseOpts(next);
                  void runGenerate("passphrase", passwordOpts, next, pinOpts, ddgConfig.configured);
                }}
                className="w-full accent-primary cursor-pointer"
              />
              <div className="flex items-center justify-between gap-2 pt-1">
                <span className="text-fg-muted">分隔符</span>
                <div className="flex items-center gap-1">
                  {["-", ".", "_", " "].map((sep) => (
                    <button
                      key={sep}
                      type="button"
                      onClick={() => {
                        const next = { ...passphraseOpts, separator: sep };
                        setPassphraseOpts(next);
                        void runGenerate("passphrase", passwordOpts, next, pinOpts, ddgConfig.configured);
                      }}
                      className={`rounded-md border px-2.5 py-1 font-mono text-[11px] cursor-pointer ${
                        passphraseOpts.separator === sep
                          ? "border-primary bg-primary-soft text-primary font-semibold"
                          : "border-border bg-surface text-fg-muted hover:text-fg"
                      }`}
                    >
                      {sep === " " ? "空格" : sep}
                    </button>
                  ))}
                </div>
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {(
                  [
                    ["capitalize", "首字母大写"],
                    ["includeNumber", "附加随机数字"],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    className="flex items-center gap-1.5 rounded-lg border border-border/70 bg-surface px-2 py-1.5 text-[11px] cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={Boolean(passphraseOpts[key])}
                      onChange={(e) => {
                        const next = { ...passphraseOpts, [key]: e.target.checked };
                        setPassphraseOpts(next);
                        void runGenerate("passphrase", passwordOpts, next, pinOpts, ddgConfig.configured);
                      }}
                      className="accent-primary"
                    />
                    <span className="text-fg">{label}</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          {mode === "pin" && (
            <div className="space-y-2.5 rounded-xl border border-border bg-bg/40 p-3">
              <div className="flex items-center justify-between">
                <span className="text-fg-muted">PIN 位数</span>
                <span className="font-mono font-semibold text-primary">{pinOpts.length} 位</span>
              </div>
              <input
                type="range"
                min={4}
                max={12}
                value={pinOpts.length}
                onChange={(e) => {
                  const next = { ...pinOpts, length: Number(e.target.value) };
                  setPinOpts(next);
                  void runGenerate("pin", passwordOpts, passphraseOpts, next, ddgConfig.configured);
                }}
                className="w-full accent-primary cursor-pointer"
              />
              <label className="flex items-center gap-1.5 rounded-lg border border-border/70 bg-surface px-2 py-1.5 text-[11px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={pinOpts.avoidRepeating}
                  onChange={(e) => {
                    const next = { ...pinOpts, avoidRepeating: e.target.checked };
                    setPinOpts(next);
                    void runGenerate("pin", passwordOpts, passphraseOpts, next, ddgConfig.configured);
                  }}
                  className="accent-primary"
                />
                <span className="text-fg">避免相邻重复数字</span>
              </label>
            </div>
          )}

          {mode === "duckduckgo" && (
            <div className="space-y-2 rounded-xl border border-border bg-bg/40 p-3">
              {ddgReadError && (
                <p role="alert" className="text-danger">无法读取本机令牌，请检查 Windows 账户或重新绑定 DuckDuckGo。</p>
              )}
              {ddgConfig.configured ? (
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-emerald-600 dark:text-emerald-400">
                    已绑定 DuckDuckGo{ddgConfig.username ? `（${ddgConfig.username}@duck.com）` : ""}
                  </span>
                  <button
                    type="button"
                    onClick={() => setDdgConfig({ configured: false, username: "" })}
                    className="text-fg-muted hover:text-fg hover:underline cursor-pointer"
                  >
                    更换 Token
                  </button>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="inline-flex rounded-md border border-border bg-surface p-0.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() => { setDdgAuthTab("otp"); setError(null); }}
                        className={`rounded px-2 py-0.5 transition-colors cursor-pointer ${
                          ddgAuthTab === "otp"
                            ? "bg-primary text-white font-medium"
                            : "text-fg-muted hover:text-fg"
                        }`}
                      >
                        验证码登录
                      </button>
                      <button
                        type="button"
                        onClick={() => { setDdgAuthTab("token"); setError(null); }}
                        className={`rounded px-2 py-0.5 transition-colors cursor-pointer ${
                          ddgAuthTab === "token"
                            ? "bg-primary text-white font-medium"
                            : "text-fg-muted hover:text-fg"
                        }`}
                      >
                        粘贴 Token
                      </button>
                    </div>
                    <button
                      type="button"
                      onClick={() => void api.openExternalUrl("https://duckduckgo.com/email/")}
                      className="inline-flex items-center gap-1 text-[11px] text-primary hover:underline cursor-pointer"
                    >
                      打开官网
                      <ExternalLink className="h-3 w-3" />
                    </button>
                  </div>

                  {ddgAuthTab === "otp" ? (
                    <div className="space-y-2">
                      <div className="flex gap-1.5">
                        <Input
                          value={ddgUserInput}
                          onChange={(e) => setDdgUserInput(e.target.value)}
                          placeholder="DuckDuckGo 用户名"
                          className="h-8 text-xs"
                        />
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          disabled={ddgBusy || !ddgUserInput.trim()}
                          onClick={() => void handleRequestDdgOtp()}
                          className="shrink-0"
                        >
                          {ddgOtpSent ? "重发" : "发验证码"}
                        </Button>
                      </div>
                      <Input
                        value={ddgOtpInput}
                        onChange={(e) => setDdgOtpInput(e.target.value)}
                        placeholder="粘贴邮件里的英文口令"
                        className="h-8 font-mono text-xs"
                      />
                      {ddgNotice && <div className="text-[11px] text-emerald-500">{ddgNotice}</div>}
                      <Button
                        type="button"
                        size="sm"
                        disabled={ddgBusy || !ddgUserInput.trim() || !ddgOtpInput.trim()}
                        onClick={() => void handleVerifyDdgOtp()}
                        className="w-full"
                      >
                        {ddgBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                        验证并生成转发邮箱
                      </Button>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <Input
                        value={ddgUserInput}
                        onChange={(e) => setDdgUserInput(e.target.value)}
                        placeholder="可选：DuckDuckGo 用户名"
                        className="h-8 text-xs"
                      />
                      <SecretInput
                        label="DuckDuckGo Token"
                        value={ddgTokenInput}
                        onChange={(e) => setDdgTokenInput(e.target.value)}
                        placeholder="粘贴纯 DuckDuckGo Bearer Token"
                        className="h-8 font-mono text-xs"
                      />
                      <Button
                        type="button"
                        size="sm"
                        disabled={ddgBusy || !ddgTokenInput.trim()}
                        onClick={() => void handleSaveDdgToken()}
                        className="w-full"
                      >
                        {ddgBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
                        保存并生成转发邮箱
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* 底部应用栏 */}
        <div className="flex items-center justify-end gap-2 border-t border-border bg-surface-muted/30 px-4 py-2.5">
          <Button type="button" size="sm" variant="ghost" onClick={onClose}>
            取消
          </Button>
          {mode !== "duckduckgo" && targetField === "username" && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={!generated}
              onClick={() => {
                onApplyPassword(generated);
                onClose();
              }}
            >
              填入密码
            </Button>
          )}
          {applyAsUsername ? (
            <Button
              type="button"
              size="sm"
              disabled={!generated}
              onClick={() => {
                onApplyUsername(generated);
                onClose();
              }}
            >
              填入账号
            </Button>
          ) : (
            <Button
              type="button"
              size="sm"
              disabled={!generated}
              onClick={() => {
                onApplyPassword(generated);
                onClose();
              }}
            >
              填入密码
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
