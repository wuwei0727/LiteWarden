import { useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  Copy,
  ExternalLink,
  History,
  KeyRound,
  Mail,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
  Unlink,
  Wand2,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, SecretInput } from "@/components/ui/input";
import {
  api,
  type DdgConfigDto,
  type PassphraseOptions,
  type PasswordOptions,
  type PinOptions,
} from "@/lib/tauri";

import { loadSavedPrefs, saveGeneratorPrefs, type GeneratorMode } from "@/lib/generatorPrefs";
export { loadSavedPrefs, saveGeneratorPrefs, type GeneratorMode, type SavedGeneratorPrefs } from "@/lib/generatorPrefs";

export interface GeneratorHistoryItem {
  id: string;
  mode: GeneratorMode;
  value: string;
  createdAt: number;
}

interface GeneratorViewProps {
  onCopy: (text: string, label: string, isSecret: boolean) => Promise<boolean>;
  history: GeneratorHistoryItem[];
  onAddHistory: (item: GeneratorHistoryItem) => void;
  onClearHistory: () => void;
  onCreateCipher: (preset: { username?: string; password?: string }) => void;
}

export function renderHighlightedValue(value: string, mode: GeneratorMode) {
  if (!value) return null;
  if (mode === "duckduckgo") {
    const at = value.indexOf("@");
    if (at > 0) {
      return (
        <>
          <span className="text-fg">{value.slice(0, at)}</span>
          <span className="text-sky-400">{value.slice(at)}</span>
        </>
      );
    }
    return <span className="text-fg">{value}</span>;
  }

  return Array.from(value).map((ch, idx) => {
    if (ch >= "0" && ch <= "9") {
      return (
        <span key={idx} className="text-sky-400">
          {ch}
        </span>
      );
    }
    if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z")) {
      return (
        <span key={idx} className="text-fg">
          {ch}
        </span>
      );
    }
    return (
      <span key={idx} className="text-rose-400">
        {ch}
      </span>
    );
  });
}

function estimateEntropyBits(
  value: string,
  mode: GeneratorMode,
  pwdOpts: PasswordOptions,
  phraseOpts: PassphraseOptions,
): number {
  if (!value) return 0;
  if (mode === "passphrase") {
    const words = phraseOpts.wordCount;
    return Math.round(words * 9 + (phraseOpts.includeNumber ? 3.3 : 0));
  }
  if (mode === "pin") {
    return Math.round(value.length * Math.log2(10));
  }
  if (mode === "duckduckgo") {
    return 40;
  }
  let poolSize = 0;
  if (pwdOpts.uppercase) poolSize += pwdOpts.avoidAmbiguous ? 24 : 26;
  if (pwdOpts.lowercase) poolSize += pwdOpts.avoidAmbiguous ? 25 : 26;
  if (pwdOpts.digits) poolSize += pwdOpts.avoidAmbiguous ? 8 : 10;
  if (pwdOpts.symbols) poolSize += pwdOpts.excludeStrictSymbols ? 12 : 18;
  if (poolSize <= 0) poolSize = 33;
  return Math.round(value.length * Math.log2(poolSize));
}

function getStrengthMeta(bits: number) {
  if (bits < 36) {
    return { label: "弱", color: "bg-danger", text: "text-danger", pct: 24 };
  }
  if (bits < 55) {
    return { label: "一般", color: "bg-amber-500", text: "text-amber-500", pct: 48 };
  }
  if (bits < 72) {
    return { label: "较强", color: "bg-sky-500", text: "text-sky-500", pct: 72 };
  }
  if (bits < 85) {
    return { label: "强", color: "bg-emerald-500", text: "text-emerald-500", pct: 88 };
  }
  return { label: "极强", color: "bg-emerald-500", text: "text-emerald-500", pct: 100 };
}

function modeBadgeLabel(mode: GeneratorMode): string {
  switch (mode) {
    case "password":
      return "密码";
    case "passphrase":
      return "口令";
    case "pin":
      return "PIN";
    case "duckduckgo":
      return "Duck";
  }
}

export function GeneratorView({
  onCopy,
  history,
  onAddHistory,
  onClearHistory,
  onCreateCipher,
}: GeneratorViewProps) {
  const initialPrefs = useMemo(() => loadSavedPrefs(), []);
  const [mode, setMode] = useState<GeneratorMode>(initialPrefs.mode);
  const [passwordOpts, setPasswordOpts] = useState<PasswordOptions>(initialPrefs.password);
  const [passphraseOpts, setPassphraseOpts] = useState<PassphraseOptions>(
    initialPrefs.passphrase,
  );
  const [pinOpts, setPinOpts] = useState<PinOptions>(initialPrefs.pin);

  const generation = useRef(0);
  const [generated, setGenerated] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // DuckDuckGo 状态
  const [ddgConfig, setDdgConfig] = useState<DdgConfigDto>({ configured: false, username: "" });
  const [ddgAuthTab, setDdgAuthTab] = useState<"otp" | "token">("otp");
  const [ddgUserInput, setDdgUserInput] = useState("");
  const [ddgOtpInput, setDdgOtpInput] = useState("");
  const [ddgOtpSent, setDdgOtpSent] = useState(false);
  const [ddgTokenInput, setDdgTokenInput] = useState("");
  const [ddgBusy, setDdgBusy] = useState(false);
  const [ddgReadError, setDdgReadError] = useState(false);
  const [ddgNotice, setDdgNotice] = useState<string | null>(null);
  const [pwdLengthDraft, setPwdLengthDraft] = useState(() => String(initialPrefs.password.length));
  const [pwdLengthErr, setPwdLengthErr] = useState<string | null>(null);

  // 持久化配置
  useEffect(() => {
    saveGeneratorPrefs({
      mode,
      password: passwordOpts,
      passphrase: passphraseOpts,
      pin: pinOpts,
    });
  }, [mode, passwordOpts, passphraseOpts, pinOpts]);

  // 加载 DuckDuckGo 配置
  useEffect(() => {
    void api
      .duckduckgoGetConfig()
      .then((cfg) => {
        setDdgReadError(false);
        setDdgConfig(cfg);
        if (cfg.username) setDdgUserInput(cfg.username);
      })
      .catch(() => setDdgReadError(true));
  }, []);

  const pushHistory = (nextMode: GeneratorMode, val: string) => {
    if (!val) return;
    onAddHistory({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      mode: nextMode,
      value: val,
      createdAt: Date.now(),
    });
  };

  const regenerate = async (targetMode: GeneratorMode = mode, recordHistory = true) => {
    const request = ++generation.current;
    setErrorMsg(null);
    if (targetMode !== "duckduckgo") setGenerated("");
    if (targetMode === "duckduckgo" && !ddgConfig.configured) return;
    setBusy(true);
    try {
      let result: string;
      if (targetMode === "password") {
        result = await api.generatePassword(passwordOpts);
      } else if (targetMode === "passphrase") {
        result = await api.generatePassphrase(passphraseOpts);
      } else if (targetMode === "pin") {
        result = await api.generatePin(pinOpts);
      } else {
        result = await api.duckduckgoGenerateAlias();
      }
      if (request !== generation.current) return;
      setGenerated(result);
      if (recordHistory) pushHistory(targetMode, result);
    } catch (err) {
      if (request === generation.current) setErrorMsg(String(err));
    } finally {
      if (request === generation.current) setBusy(false);
    }
  };

  // 切换模式或调整参数后，忽略上一次异步生成的结果。
  useEffect(() => {
    if (mode !== "duckduckgo") {
      void regenerate(mode, false);
    } else {
      setBusy(false);
      setErrorMsg(null);
      setGenerated("");
    }
    return () => { ++generation.current; };
  }, [mode, passwordOpts, passphraseOpts, pinOpts]);

  const handleCopy = async (val: string, itemMode: GeneratorMode, id = "main") => {
    if (!val) return;
    const label =
      itemMode === "duckduckgo"
        ? "DuckDuckGo 转发邮箱"
        : itemMode === "passphrase"
          ? "易记口令"
          : itemMode === "pin"
            ? "PIN 码"
            : "随机密码";
    if (!(await onCopy(val, label, itemMode !== "duckduckgo"))) return;
    setCopiedId(id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === id ? null : prev));
    }, 1400);
  };

  const entropyBits = estimateEntropyBits(generated, mode, passwordOpts, passphraseOpts);
  const strength = getStrengthMeta(entropyBits);

  return (
    <div className="lw-scroll h-full overflow-y-auto p-4 @min-[620px]/tools:p-6">
      <div className="mx-auto max-w-5xl space-y-5">
        {/* 标题与模式切换 */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-primary-soft text-primary">
              <Wand2 className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-fg">生成器</h2>
              <p className="text-xs text-fg-muted">
                本地密码学安全随机数引擎 · 支持口令、PIN 与 DuckDuckGo 邮箱别名转发
              </p>
            </div>
          </div>

          <div className="grid w-full grid-cols-2 gap-1 rounded-xl border border-border bg-surface p-1 @min-[500px]/tools:flex @min-[500px]/tools:w-auto">
            {(
              [
                ["password", "随机密码", KeyRound],
                ["passphrase", "易记口令", Sparkles],
                ["pin", "PIN 码", ShieldCheck],
                ["duckduckgo", "DuckDuckGo", Mail],
              ] as const
            ).map(([key, label, Icon]) => {
              const active = mode === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => setMode(key)}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                    active
                      ? "bg-primary text-white shadow-xs"
                      : "text-fg-muted hover:bg-surface-muted hover:text-fg"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                </button>
              );
            })}
          </div>
        </div>

        {/* 主内容双栏布局 */}
        <div className="grid grid-cols-1 gap-5 @min-[900px]/tools:grid-cols-12">
          {/* 左侧：结果预览 + 参数设置 */}
          <div className="space-y-4 @min-[900px]/tools:col-span-7">
            {/* 结果卡片 */}
            <div className="rounded-xl border border-border bg-surface p-4 space-y-3">
              <div className="min-h-[54px] break-all rounded-lg bg-surface-muted px-3.5 py-3 font-mono text-base font-medium tracking-wide flex items-center">
                {generated ? (
                  <span>{renderHighlightedValue(generated, mode)}</span>
                ) : mode === "duckduckgo" ? (
                  <span className="text-xs font-sans text-fg-muted">
                    {busy || ddgBusy ? "正在申请转发邮箱…" : ddgConfig.configured
                      ? "生成 @duck.com 别名，邮件会转发到你的真实邮箱"
                      : "请先在下方绑定 DuckDuckGo 邮箱账号或 API Token"}
                  </span>
                ) : (
                  <span className="text-xs text-fg-muted">{errorMsg ? "生成失败，请重试" : "正在生成..."}</span>
                )}
              </div>

              {/* 强度与熵值提示（非 DuckDuckGo 模式显示） */}
              {mode !== "duckduckgo" && generated && (
                <div className="space-y-1.5">
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-muted">
                    <div
                      className={`h-full rounded-full transition-all ${strength.color}`}
                      style={{ width: `${strength.pct}%` }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-fg-muted">
                    <span>
                      强度评级：<strong className={strength.text}>{strength.label}</strong>
                    </span>
                    <span className="font-mono">≈ {entropyBits} bits 熵</span>
                  </div>
                </div>
              )}

              {errorMsg && <div className="text-xs text-danger">{errorMsg}</div>}

              <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={busy || (mode === "duckduckgo" && (ddgBusy || !ddgConfig.configured))}
                  onClick={() => void regenerate(mode, true)}
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                  {mode === "duckduckgo" ? (busy || ddgBusy ? "生成中…" : errorMsg ? "重试生成" : "生成新转发邮箱") : "重新生成"}
                </Button>
                <Button
                  size="sm"
                  disabled={!generated}
                  onClick={() => void handleCopy(generated, mode, "main")}
                >
                  {copiedId === "main" ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedId === "main" ? "已复制" : mode === "duckduckgo" ? "复制邮箱" : "安全复制"}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!generated}
                  onClick={() =>
                    onCreateCipher(
                      mode === "duckduckgo" ? { username: generated } : { password: generated },
                    )
                  }
                >
                  <Plus className="h-3.5 w-3.5" />
                  新建条目
                </Button>
              </div>
            </div>

            {/* 随机密码参数 */}
            {mode === "password" && (
              <div className="space-y-4 rounded-xl border border-border bg-surface p-4 text-sm">
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <label htmlFor="pwd-length-input" className="font-medium text-fg-muted">
                      密码长度（5–128 位）
                    </label>
                    <div className="flex items-center gap-1.5">
                      <Input
                        id="pwd-length-input"
                        type="number"
                        min={5}
                        max={128}
                        value={pwdLengthDraft}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setPwdLengthDraft(raw);
                          if (raw.trim() === "") {
                            setPwdLengthErr("值必须在 5 和 128 之间");
                            return;
                          }
                          const parsed = Number.parseInt(raw, 10);
                          if (Number.isNaN(parsed) || parsed < 5 || parsed > 128) {
                            setPwdLengthErr("值必须在 5 和 128 之间");
                            return;
                          }
                          setPwdLengthErr(null);
                          setPasswordOpts((o) => ({ ...o, length: parsed }));
                        }}
                        onBlur={() => {
                          const parsed = Number.parseInt(pwdLengthDraft, 10);
                          const clamped = Number.isNaN(parsed)
                            ? passwordOpts.length
                            : Math.min(128, Math.max(5, parsed));
                          setPwdLengthDraft(String(clamped));
                          setPwdLengthErr(null);
                          if (clamped !== passwordOpts.length) {
                            setPasswordOpts((o) => ({ ...o, length: clamped }));
                          }
                        }}
                        className="h-7 w-20 text-center font-mono text-xs font-semibold text-primary"
                      />
                      <span className="text-fg-muted">位</span>
                    </div>
                  </div>
                  <input
                    id="pwd-length"
                    type="range"
                    min={5}
                    max={128}
                    value={passwordOpts.length}
                    onChange={(e) => {
                      const next = Number(e.target.value);
                      setPwdLengthDraft(String(next));
                      setPwdLengthErr(null);
                      setPasswordOpts((o) => ({ ...o, length: next }));
                    }}
                    className="w-full accent-primary cursor-pointer"
                  />
                  {pwdLengthErr && <div className="text-[11px] text-danger">{pwdLengthErr}</div>}
                  <div className="flex flex-wrap gap-1.5">
                    {[8, 12, 16, 24, 32, 64, 128].map((len) => (
                      <button
                        key={len}
                        type="button"
                        onClick={() => {
                          setPwdLengthDraft(String(len));
                          setPwdLengthErr(null);
                          setPasswordOpts((o) => ({ ...o, length: len }));
                        }}
                        className={`rounded-md border px-2 py-0.5 text-[11px] font-mono cursor-pointer ${
                          passwordOpts.length === len
                            ? "border-primary bg-primary-soft text-primary font-semibold"
                            : "border-border text-fg-muted hover:text-fg"
                        }`}
                      >
                        {len} 位
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2.5 @min-[620px]/tools:grid-cols-2">
                  {(
                    [
                      ["uppercase", "包含大写字母 (A-Z)"],
                      ["lowercase", "包含小写字母 (a-z)"],
                      ["digits", "包含数字 (0-9)"],
                      ["symbols", "包含特殊符号 (!@#$...)"],
                      ["avoidAmbiguous", "排除易混淆字符 (0/O/1/l/I)"],
                      ["excludeStrictSymbols", "排除生僻符号 (去掉 ()[]{})"],
                    ] as const
                  ).map(([key, label]) => (
                    <label
                      key={key}
                      className="flex items-center justify-between rounded-lg border border-border bg-surface-muted/40 px-3 py-2 text-xs text-fg cursor-pointer select-none"
                    >
                      <span>{label}</span>
                      <input
                        type="checkbox"
                        checked={Boolean(passwordOpts[key])}
                        onChange={(e) =>
                          setPasswordOpts((o) => ({ ...o, [key]: e.target.checked }))
                        }
                        className="h-4 w-4 accent-primary"
                      />
                    </label>
                  ))}
                </div>
              </div>
            )}

            {/* 易记口令参数 */}
            {mode === "passphrase" && (
              <div className="space-y-4 rounded-xl border border-border bg-surface p-4 text-sm">
                <div>
                  <div className="mb-1.5 flex items-center justify-between text-xs">
                    <label htmlFor="phrase-count" className="font-medium text-fg-muted">
                      单词数量
                    </label>
                    <span className="font-mono font-semibold text-primary">
                      {passphraseOpts.wordCount} 个词
                    </span>
                  </div>
                  <input
                    id="phrase-count"
                    type="range"
                    min={3}
                    max={10}
                    value={passphraseOpts.wordCount}
                    onChange={(e) =>
                      setPassphraseOpts((o) => ({ ...o, wordCount: Number(e.target.value) }))
                    }
                    className="w-full accent-primary cursor-pointer"
                  />
                </div>

                <div className="space-y-1.5">
                  <div className="text-xs font-medium text-fg-muted">单词分隔符</div>
                  <div className="flex flex-wrap gap-1.5">
                    {[
                      { val: "-", label: "连字符 (-)" },
                      { val: "_", label: "下划线 (_)" },
                      { val: ".", label: "点号 (.)" },
                      { val: " ", label: "空格" },
                      { val: "", label: "无分隔符" },
                    ].map((item) => (
                      <button
                        key={item.label}
                        type="button"
                        onClick={() => setPassphraseOpts((o) => ({ ...o, separator: item.val }))}
                        className={`rounded-md border px-2.5 py-1 text-xs cursor-pointer ${
                          passphraseOpts.separator === item.val
                            ? "border-primary bg-primary-soft text-primary font-medium"
                            : "border-border text-fg-muted hover:text-fg"
                        }`}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-2.5 @min-[620px]/tools:grid-cols-2">
                  <label className="flex items-center justify-between rounded-lg border border-border bg-surface-muted/40 px-3 py-2 text-xs text-fg cursor-pointer select-none">
                    <span>单词首字母大写</span>
                    <input
                      type="checkbox"
                      checked={passphraseOpts.capitalize}
                      onChange={(e) =>
                        setPassphraseOpts((o) => ({ ...o, capitalize: e.target.checked }))
                      }
                      className="h-4 w-4 accent-primary"
                    />
                  </label>
                  <label className="flex items-center justify-between rounded-lg border border-border bg-surface-muted/40 px-3 py-2 text-xs text-fg cursor-pointer select-none">
                    <span>随机附加数字</span>
                    <input
                      type="checkbox"
                      checked={passphraseOpts.includeNumber}
                      onChange={(e) =>
                        setPassphraseOpts((o) => ({ ...o, includeNumber: e.target.checked }))
                      }
                      className="h-4 w-4 accent-primary"
                    />
                  </label>
                </div>
              </div>
            )}

            {/* PIN 码参数 */}
            {mode === "pin" && (
              <div className="space-y-4 rounded-xl border border-border bg-surface p-4 text-sm">
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <label htmlFor="pin-length" className="font-medium text-fg-muted">
                      PIN 位数
                    </label>
                    <span className="font-mono font-semibold text-primary">
                      {pinOpts.length} 位
                    </span>
                  </div>
                  <input
                    id="pin-length"
                    type="range"
                    min={4}
                    max={12}
                    value={pinOpts.length}
                    onChange={(e) =>
                      setPinOpts((o) => ({ ...o, length: Number(e.target.value) }))
                    }
                    className="w-full accent-primary cursor-pointer"
                  />
                  <div className="flex flex-wrap gap-1.5">
                    {[4, 6, 8, 10, 12].map((len) => (
                      <button
                        key={len}
                        type="button"
                        onClick={() => setPinOpts((o) => ({ ...o, length: len }))}
                        className={`rounded-md border px-2.5 py-0.5 text-[11px] font-mono cursor-pointer ${
                          pinOpts.length === len
                            ? "border-primary bg-primary-soft text-primary font-semibold"
                            : "border-border text-fg-muted hover:text-fg"
                        }`}
                      >
                        {len} 位
                      </button>
                    ))}
                  </div>
                </div>

                <label className="flex items-center justify-between rounded-lg border border-border bg-surface-muted/40 px-3 py-2 text-xs text-fg cursor-pointer select-none">
                  <span>避免相邻重复或简单顺子数字（如 11、12）</span>
                  <input
                    type="checkbox"
                    checked={pinOpts.avoidRepeating}
                    onChange={(e) =>
                      setPinOpts((o) => ({ ...o, avoidRepeating: e.target.checked }))
                    }
                    className="h-4 w-4 accent-primary"
                  />
                </label>
              </div>
            )}

            {/* DuckDuckGo 邮箱别名转发配置 */}
            {mode === "duckduckgo" && (
              <div className="space-y-3.5 rounded-xl border border-border bg-surface p-4 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="font-medium text-fg">DuckDuckGo Email Protection</div>
                    <p className="mt-0.5 text-[11px] text-fg-muted">
                      生成一次性私有 <span className="font-mono">@duck.com</span> 转发地址，发往该地址的邮件会自动去除追踪器并转发到你的真实邮箱。
                    </p>
                  </div>
                  {(ddgConfig.configured || ddgReadError) && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="shrink-0 text-fg-muted hover:text-danger"
                      onClick={async () => {
                        try {
                          await api.duckduckgoClearConfig();
                        } catch {
                          setErrorMsg("未能清除 DuckDuckGo 配置，请重试。");
                          return;
                        }
                        setDdgReadError(false);
                        setDdgConfig({ configured: false, username: "" });
                        setDdgTokenInput("");
                        setDdgNotice("已解除 DuckDuckGo 账号绑定");
                        setGenerated("");
                      }}
                    >
                      <Unlink className="h-3.5 w-3.5" />
                      解绑
                    </Button>
                  )}
                </div>

                {ddgReadError && (
                  <p role="alert" className="text-danger">无法读取本机令牌，请检查 Windows 账户或重新绑定 DuckDuckGo。</p>
                )}
                {ddgConfig.configured ? (
                  <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 px-3 py-2.5 text-[11px] text-fg flex items-center justify-between">
                    <span>
                      已绑定 DuckDuckGo 服务
                      {ddgConfig.username ? `（${ddgConfig.username}@duck.com）` : ""}
                    </span>
                    <span className="font-medium text-emerald-500">令牌已由 Windows 加密</span>
                  </div>
                ) : (
                  <div className="space-y-3 rounded-lg border border-border bg-surface-muted/30 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="inline-flex rounded-md border border-border bg-surface p-0.5 text-[11px]">
                        <button
                          type="button"
                          onClick={() => { setDdgAuthTab("otp"); setErrorMsg(null); }}
                          className={`rounded px-2 py-0.5 transition-colors cursor-pointer ${
                            ddgAuthTab === "otp"
                              ? "bg-primary text-white font-medium"
                              : "text-fg-muted hover:text-fg"
                          }`}
                        >
                          邮箱验证码登录（推荐）
                        </button>
                        <button
                          type="button"
                          onClick={() => { setDdgAuthTab("token"); setErrorMsg(null); }}
                          className={`rounded px-2 py-0.5 transition-colors cursor-pointer ${
                            ddgAuthTab === "token"
                              ? "bg-primary text-white font-medium"
                              : "text-fg-muted hover:text-fg"
                          }`}
                        >
                          手动粘贴 Token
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
                      <div className="space-y-2.5">
                        <div className="rounded bg-surface px-2.5 py-2 text-[11px] text-fg-muted space-y-1">
                          <div>直接通过邮箱一次性口令获取独立长效 Token，不会因浏览器清理或退出而失效：</div>
                          <div>1. 输入你的 <span className="font-mono text-fg">@duck.com</span> 用户名并发送验证码；</div>
                          <div>2. 将转发邮箱收到的英文单词口令粘贴到下方即可完成授权。</div>
                        </div>

                        <div className="flex gap-2">
                          <Input
                            value={ddgUserInput}
                            onChange={(e) => setDdgUserInput(e.target.value)}
                            placeholder="DuckDuckGo 用户名（如 3193162647）"
                            className="h-8 text-xs"
                          />
                          <Button
                            size="sm"
                            variant="outline"
                            className="shrink-0"
                            disabled={busy || ddgBusy || !ddgUserInput.trim()}
                            onClick={async () => {
                              setDdgBusy(true);
                              setDdgNotice(null);
                              setErrorMsg(null);
                              try {
                                const user = await api.duckduckgoRequestOtp(ddgUserInput);
                                setDdgUserInput(user);
                                setDdgOtpSent(true);
                                setDdgNotice(`验证码已发送至 ${user}@duck.com 对应的转发邮箱，请查收`);
                              } catch (err) {
                                setErrorMsg(String(err));
                              } finally {
                                setDdgBusy(false);
                              }
                            }}
                          >
                            {ddgOtpSent ? "重新发送" : "发送验证码"}
                          </Button>
                        </div>

                        <div className="flex gap-2">
                          <Input
                            value={ddgOtpInput}
                            onChange={(e) => setDdgOtpInput(e.target.value)}
                            placeholder="粘贴邮件中的英文口令（如 word1 word2 ...）"
                            className="h-8 text-xs font-mono"
                          />
                          <Button
                            size="sm"
                            className="shrink-0"
                            disabled={busy || ddgBusy || !ddgUserInput.trim() || !ddgOtpInput.trim()}
                            onClick={async () => {
                              setDdgBusy(true);
                              setDdgNotice(null);
                              setErrorMsg(null);
                              const request = ++generation.current;
                              try {
                                const cfg = await api.duckduckgoVerifyOtp(ddgUserInput, ddgOtpInput);
                                setDdgReadError(false);
                                setDdgConfig(cfg);
                                setDdgOtpInput("");
                                setDdgOtpSent(false);
                                if (request !== generation.current) return;
                                setDdgNotice("授权成功，正在生成转发邮箱...");
                                const alias = await api.duckduckgoGenerateAlias();
                                if (request !== generation.current) return;
                                setDdgNotice(null);
                                setGenerated(alias);
                                pushHistory("duckduckgo", alias);
                              } catch (err) {
                                if (request === generation.current) { setDdgNotice(null); setErrorMsg(String(err)); }
                              } finally {
                                setDdgBusy(false);
                              }
                            }}
                          >
                            验证并绑定
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-2.5">
                        <div className="rounded bg-surface px-2.5 py-2 text-[11px] text-fg-muted space-y-1">
                          <div>1. 点击右上角「打开官网」先登录你的 @duck.com 账号；</div>
                          <div>2. 按 F12 打开网络面板，点击生成私有地址，复制请求头中的 <span className="font-mono text-fg">Authorization: Bearer ...</span> 令牌；</div>
                          <div>3. 粘贴到下方保存后即可在本软件内无限一键生成。</div>
                        </div>

                        <div className="space-y-2">
                          <Input
                            value={ddgUserInput}
                            onChange={(e) => setDdgUserInput(e.target.value)}
                            placeholder="可选：备注你的 DuckDuckGo 用户名"
                            className="h-8 text-xs"
                          />
                          <div className="flex gap-2">
                            <SecretInput
                              label="DuckDuckGo Token" wrapperClassName="flex-1"
                              value={ddgTokenInput}
                              onChange={(e) => setDdgTokenInput(e.target.value)}
                              placeholder="粘贴 DuckDuckGo Bearer Token"
                              className="h-8 text-xs font-mono"
                            />
                            <Button
                              size="sm"
                              disabled={busy || ddgBusy || !ddgTokenInput.trim()}
                              onClick={async () => {
                                setDdgBusy(true);
                                setDdgNotice(null);
                                setErrorMsg(null);
                                const request = ++generation.current;
                                try {
                                  const cfg = await api.duckduckgoSaveToken(
                                    ddgTokenInput,
                                    ddgUserInput || undefined,
                                  );
                                  setDdgReadError(false);
                                  setDdgConfig(cfg);
                                  setDdgTokenInput("");
                                  if (request !== generation.current) return;
                                  setDdgNotice("Token 已保存，正在生成转发邮箱...");
                                  const alias = await api.duckduckgoGenerateAlias();
                                  if (request !== generation.current) return;
                                  setDdgNotice(null);
                                  setGenerated(alias);
                                  pushHistory("duckduckgo", alias);
                                } catch (err) {
                                  if (request === generation.current) { setDdgNotice(null); setErrorMsg(String(err)); }
                                } finally {
                                  setDdgBusy(false);
                                }
                              }}
                            >
                              保存
                            </Button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {ddgNotice && <div className="text-[11px] text-emerald-500">{ddgNotice}</div>}
              </div>
            )}
          </div>

          {/* 右侧：生成历史记录 */}
          <div className="@min-[900px]/tools:col-span-5">
            <div className="rounded-xl border border-border bg-surface p-4 space-y-3 h-full flex flex-col">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-fg">
                  <History className="h-4 w-4 text-primary" />
                  生成历史记录
                  <span className="text-[11px] font-normal text-fg-muted">
                    （仅当前会话内存保存）
                  </span>
                </div>
                {history.length > 0 && (
                  <button
                    type="button"
                    onClick={onClearHistory}
                    className="inline-flex items-center gap-1 text-[11px] text-fg-muted hover:text-danger cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" />
                    清空
                  </button>
                )}
              </div>

              {history.length === 0 ? (
                <div className="flex flex-1 min-h-[200px] items-center justify-center rounded-lg border border-dashed border-border p-4 text-center text-xs text-fg-subtle">
                  点击「重新生成」或「生成新转发邮箱」后，历史记录会显示在这里，防止手滑刷新丢失。
                </div>
              ) : (
                <div className="lw-scroll max-h-[420px] space-y-2 overflow-y-auto pr-1">
                  {history.map((item) => (
                    <div
                      key={item.id}
                      className="group rounded-lg border border-border bg-surface-muted/35 px-3 py-2 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0 flex-1 break-all font-mono text-xs">
                          {renderHighlightedValue(item.value, item.mode)}
                        </div>
                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            type="button"
                            title="复制"
                            onClick={() => void handleCopy(item.value, item.mode, item.id)}
                            className="rounded p-1 text-fg-muted hover:bg-surface hover:text-fg cursor-pointer"
                          >
                            {copiedId === item.id ? (
                              <Check className="h-3.5 w-3.5 text-emerald-500" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                          <button
                            type="button"
                            title="用此内容新建条目"
                            onClick={() =>
                              onCreateCipher(
                                item.mode === "duckduckgo"
                                  ? { username: item.value }
                                  : { password: item.value },
                              )
                            }
                            className="rounded p-1 text-fg-muted hover:bg-surface hover:text-primary cursor-pointer"
                          >
                            <Plus className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                      <div className="flex items-center justify-between text-[10px] text-fg-subtle">
                        <span className="rounded bg-surface px-1.5 py-0.5 text-fg-muted">
                          {modeBadgeLabel(item.mode)}
                        </span>
                        <span>
                          {new Date(item.createdAt).toLocaleTimeString([], {
                            hour: "2-digit",
                            minute: "2-digit",
                            second: "2-digit",
                          })}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
