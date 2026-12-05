import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronUp,
  Crosshair,
  Loader2,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, hasExplicitPort, type TargetWindowInfo } from "@/lib/tauri";

const BROWSER_EXE_SET = new Set([
  "chrome.exe",
  "msedge.exe",
  "firefox.exe",
  "brave.exe",
  "vivaldi.exe",
  "opera.exe",
  "arc.exe",
  "zen.exe",
  "360chrome.exe",
  "360chromex.exe",
  "qqbrowser.exe",
  "sogouexplorer.exe",
  "iexplore.exe",
]);

const SEQUENCE_PRESETS = [
  { id: "default", label: "默认（跟随全局：{USERNAME}{TAB}{PASSWORD}）", value: "" },
  {
    id: "submit",
    label: "自动提交登录（{USERNAME}{TAB}{PASSWORD}{ENTER}）",
    value: "{USERNAME}{TAB}{PASSWORD}{ENTER}",
  },
  {
    id: "two-step",
    label: "两步登录（{USERNAME}{ENTER}{DELAY 500}{PASSWORD}{ENTER}）",
    value: "{USERNAME}{ENTER}{DELAY 500}{PASSWORD}{ENTER}",
  },
  {
    id: "password-only",
    label: "仅密码并回车（{PASSWORD}{ENTER}）",
    value: "{PASSWORD}{ENTER}",
  },
  { id: "custom", label: "自定义按键序列", value: "__CUSTOM__" },
] as const;

function encodeRuleSegment(value: string): string {
  return value
    .replace(/%/g, "%25")
    .replace(/\//g, "%2F")
    .replace(/\?/g, "%3F")
    .replace(/#/g, "%23")
    .replace(/&/g, "%26");
}

function normalizeExeInput(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.includes("\\") || trimmed.includes("/")) {
    const parts = trimmed.split(/[\\/]/).filter(Boolean);
    return parts[parts.length - 1] ?? trimmed;
  }
  return trimmed;
}

function parseRuleUriForEdit(rawUri: string): {
  field: "exe" | "title";
  isRegex: boolean;
  pattern: string;
  seq: string;
} {
  try {
    const u = new URL(rawUri);
    const fieldParam = u.searchParams.get("field");
    const field: "exe" | "title" = fieldParam === "title" ? "title" : "exe";
    const isRegex = u.searchParams.get("match") === "regex";
    const seq = u.searchParams.get("seq") ?? "";
    const rawSeg = u.pathname.replace(/^\/win\//, "").replace(/^\/+/, "");
    let pattern = rawSeg;
    try {
      pattern = decodeURIComponent(rawSeg);
    } catch {
      // 保留原始片段
    }
    return { field, isRegex, pattern, seq };
  } catch {
    return { field: "exe", isRegex: false, pattern: rawUri, seq: "" };
  }
}

interface DesktopRuleModalProps {
  open: boolean;
  saving?: boolean;
  initialTarget?: TargetWindowInfo | null;
  initialRuleUri?: string | null;
  /** 详情页可直接保存网页地址；编辑页可不传（或同样传以追加网页 URI） */
  onSaveRuleUri: (ruleUri: string) => Promise<void> | void;
  onSaveWebUri?: (webUrl: string, useHostPortMatch: boolean) => Promise<void> | void;
  onClose: () => void;
}

export function DesktopRuleModal({
  open,
  saving = false,
  initialTarget = null,
  initialRuleUri = null,
  onSaveRuleUri,
  onSaveWebUri,
  onClose,
}: DesktopRuleModalProps) {
  const isEditMode = Boolean(initialRuleUri);
  const [draggingProbe, setDraggingProbe] = useState(false);
  const [capturedWindow, setCapturedWindow] = useState<TargetWindowInfo | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);

  const [matchField, setMatchField] = useState<"exe" | "title">("exe");
  const [isRegex, setIsRegex] = useState(false);
  const [patternValue, setPatternValue] = useState("");
  const [sampleText, setSampleText] = useState("");

  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [seqPreset, setSeqPreset] = useState<string>("default");
  const [customSequence, setCustomSequence] = useState("");
  const [submitError, setSubmitError] = useState<string | null>(null);

  const applyCapturedWindow = (info: TargetWindowInfo) => {
    setCapturedWindow(info);
    if (info.isBrowser) {
      // 浏览器禁用进程级泛匹配，自动切到窗口标题并回填
      setMatchField("title");
      setPatternValue(info.title || "");
      setSampleText(info.title || "");
    } else if (info.exeName) {
      setMatchField("exe");
      setPatternValue(info.exeName);
      setSampleText(info.exeName);
    } else if (info.title) {
      setMatchField("title");
      setPatternValue(info.title);
      setSampleText(info.title);
    }
  };

  useEffect(() => {
    if (!open) return;
    setDraggingProbe(false);
    setCapturedWindow(null);
    setProbeError(null);
    setSubmitError(null);

    if (initialRuleUri) {
      const parsed = parseRuleUriForEdit(initialRuleUri);
      setMatchField(parsed.field);
      setIsRegex(parsed.isRegex);
      setPatternValue(parsed.pattern);
      setSampleText(parsed.isRegex ? "" : parsed.pattern);
      if (parsed.seq) {
        const matchedPreset = SEQUENCE_PRESETS.find((p) => p.value === parsed.seq);
        if (matchedPreset) {
          setSeqPreset(matchedPreset.id);
          setCustomSequence("");
        } else {
          setSeqPreset("custom");
          setCustomSequence(parsed.seq);
        }
        setAdvancedOpen(true);
      } else {
        setSeqPreset("default");
        setCustomSequence("");
        setAdvancedOpen(false);
      }
      return;
    }

    setMatchField("exe");
    setIsRegex(false);
    setPatternValue("");
    setSampleText("");
    setAdvancedOpen(false);
    setSeqPreset("default");
    setCustomSequence("");
    if (initialTarget) {
      applyCapturedWindow(initialTarget);
    }
  }, [open, initialTarget, initialRuleUri]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !draggingProbe && !saving) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, draggingProbe, saving, onClose]);

  const effectiveSequence = useMemo(() => {
    if (seqPreset === "default") return "";
    if (seqPreset === "custom") return customSequence.trim();
    return SEQUENCE_PRESETS.find((p) => p.id === seqPreset)?.value ?? "";
  }, [seqPreset, customSequence]);

  const normalizedPattern = useMemo(() => {
    if (matchField === "exe" && !isRegex) {
      return normalizeExeInput(patternValue);
    }
    return patternValue.trim();
  }, [matchField, isRegex, patternValue]);

  // 实时试匹配校验（对齐后端 matcher.rs 逻辑）
  const sampleCheck = useMemo(() => {
    const p = normalizedPattern;
    const s = sampleText.trim();
    if (!p) {
      return { validRegex: true, matched: null as boolean | null, error: null as string | null };
    }
    if (!isRegex) {
      if (!s) return { validRegex: true, matched: null, error: null };
      return {
        validRegex: true,
        matched: s.toLowerCase() === p.toLowerCase(),
        error: null,
      };
    }
    try {
      const re = new RegExp(p, "i");
      if (!s) return { validRegex: true, matched: null, error: null };
      return { validRegex: true, matched: re.test(s), error: null };
    } catch (err) {
      return {
        validRegex: false,
        matched: false,
        error: err instanceof Error ? err.message : "正则表达式语法无效",
      };
    }
  }, [normalizedPattern, sampleText, isRegex]);

  const browserExeWarning = useMemo(() => {
    if (matchField !== "exe" || isRegex) return false;
    return BROWSER_EXE_SET.has(normalizedPattern.toLowerCase());
  }, [matchField, isRegex, normalizedPattern]);

  const previewUri = useMemo(() => {
    const raw = patternValue.trim();
    if (raw.startsWith("litewarden://") || raw.startsWith("wardtype://")) {
      return raw;
    }
    if (!normalizedPattern) {
      return `litewarden://win/<待输入>?field=${matchField}`;
    }
    const params = new URLSearchParams();
    params.set("field", matchField);
    if (isRegex) params.set("match", "regex");
    if (effectiveSequence) params.set("seq", effectiveSequence);
    return `litewarden://win/${encodeRuleSegment(normalizedPattern)}?${params.toString()}`;
  }, [patternValue, normalizedPattern, matchField, isRegex, effectiveSequence]);

  if (!open) return null;

  const handleFieldChange = (nextField: "exe" | "title") => {
    setMatchField(nextField);
    if (capturedWindow) {
      const nextVal =
        nextField === "exe" ? capturedWindow.exeName || "" : capturedWindow.title || "";
      if (nextVal) {
        setPatternValue(nextVal);
        setSampleText(nextVal);
      }
    }
  };

  const startProbe = async () => {
    if (draggingProbe || saving) return;
    setDraggingProbe(true);
    setProbeError(null);
    setSubmitError(null);
    try {
      const info = await api.waitForDragProbe();
      if (!info) {
        setProbeError("未探测到外部窗口，请按住拖到目标应用窗口上再松手");
        return;
      }
      applyCapturedWindow(info);
    } catch (err) {
      setProbeError(typeof err === "string" ? err : String(err));
    } finally {
      setDraggingProbe(false);
    }
  };

  const handleSave = async () => {
    setSubmitError(null);
    const raw = patternValue.trim();
    if (!raw) {
      setSubmitError("请填写匹配值或正则表达式");
      return;
    }
    if (isRegex && !sampleCheck.validRegex) {
      setSubmitError(`正则表达式有误：${sampleCheck.error}`);
      return;
    }
    if (browserExeWarning) {
      setSubmitError("浏览器进程禁用泛匹配，请切换为「窗口标题」或直接保存网页地址");
      return;
    }

    const finalUri =
      raw.startsWith("litewarden://") || raw.startsWith("wardtype://") ? raw : previewUri;

    try {
      await onSaveRuleUri(finalUri);
      onClose();
    } catch (err) {
      setSubmitError(typeof err === "string" ? err : String(err));
    }
  };

  const handleSaveCapturedWebUrl = async () => {
    if (!onSaveWebUri || !capturedWindow?.browserUrl) return;
    setSubmitError(null);
    try {
      const url = capturedWindow.browserUrl;
      await onSaveWebUri(url, hasExplicitPort(url));
      onClose();
    } catch (err) {
      setSubmitError(typeof err === "string" ? err : String(err));
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-[1px]"
      onClick={() => {
        if (!draggingProbe && !saving) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="desktop-rule-modal-title"
        className="w-full max-w-lg rounded-2xl border border-border bg-surface shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        {/* 顶部标题栏 */}
        <div className="flex items-start justify-between gap-3 border-b border-border/70 px-5 py-4">
          <div className="min-w-0">
            <h3 id="desktop-rule-modal-title" className="text-sm font-semibold text-fg">
              {isEditMode ? "编辑桌面自动填充规则" : "添加桌面自动填充规则"}
            </h3>
            <p className="mt-0.5 text-[11px] text-fg-muted">
              绑定桌面应用的 EXE 进程名或窗口标题，按快捷键时自动将该条目置顶推荐。
            </p>
          </div>
          <button
            type="button"
            disabled={draggingProbe || saving}
            onClick={onClose}
            className="rounded-lg p-1 text-fg-subtle hover:bg-surface-muted hover:text-fg cursor-pointer disabled:opacity-40"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* 主体表单 */}
        <div className="lw-scroll max-h-[75vh] overflow-y-auto p-5 space-y-4 text-xs">
          {/* 顶部拖拽准星抓窗口区域 */}
          <button
            type="button"
            disabled={saving}
            onPointerDown={() => void startProbe()}
            className={`w-full rounded-xl border px-4 py-3 text-left transition-colors select-none ${
              draggingProbe
                ? "border-primary bg-primary text-primary-fg cursor-crosshair"
                : "border-primary/45 bg-primary-soft/70 text-primary hover:bg-primary-soft cursor-grab"
            }`}
          >
            <div className="flex items-center gap-2 font-medium">
              <Crosshair className="h-4 w-4 shrink-0" />
              <span>
                {draggingProbe
                  ? "按住拖动到目标应用窗口上松手（Esc 取消）..."
                  : "按住此处不放，拖动鼠标到目标应用窗口上松开"}
              </span>
            </div>
            {capturedWindow && (
              <div
                className={`mt-1 truncate font-mono text-[11px] ${
                  draggingProbe ? "text-primary-fg/90" : "text-fg-muted"
                }`}
              >
                已捕获：{capturedWindow.exeName}
                {capturedWindow.title ? ` · ${capturedWindow.title}` : ""}
              </div>
            )}
          </button>

          {probeError && (
            <div className="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-[11px] text-danger">
              {probeError}
            </div>
          )}

          {/* 捕获到浏览器网址时的快捷直存提示 */}
          {capturedWindow?.isBrowser && capturedWindow.browserUrl && onSaveWebUri && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/25 bg-primary-soft/40 px-3 py-2 text-[11px]">
              <div className="min-w-0 flex-1">
                <div className="font-medium text-fg">检测到浏览器网页地址（推荐直接存为网站 URI）</div>
                <div className="truncate font-mono text-fg-muted">{capturedWindow.browserUrl}</div>
              </div>
              <Button
                type="button"
                size="sm"
                disabled={saving}
                onClick={() => void handleSaveCapturedWebUrl()}
              >
                {hasExplicitPort(capturedWindow.browserUrl) ? "存为网页（含端口）" : "存为网页地址"}
              </Button>
            </div>
          )}

          {/* 匹配字段 + 匹配方式 */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="block font-medium text-fg-muted">匹配字段</label>
              <select
                value={matchField}
                onChange={(e) => handleFieldChange(e.target.value as "exe" | "title")}
                className="flex h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 cursor-pointer"
              >
                <option value="exe">应用 EXE 文件名（推荐）</option>
                <option value="title">窗口标题</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="block font-medium text-fg-muted">匹配方式</label>
              <div className="grid grid-cols-2 rounded-lg border border-border bg-surface-muted p-0.5 h-9">
                <button
                  type="button"
                  onClick={() => setIsRegex(false)}
                  className={`rounded-md text-[11px] font-medium transition-colors cursor-pointer ${
                    !isRegex
                      ? "bg-surface text-primary shadow-xs"
                      : "text-fg-muted hover:text-fg"
                  }`}
                >
                  精确匹配（推荐）
                </button>
                <button
                  type="button"
                  onClick={() => setIsRegex(true)}
                  className={`rounded-md text-[11px] font-medium transition-colors cursor-pointer ${
                    isRegex
                      ? "bg-surface text-primary shadow-xs"
                      : "text-fg-muted hover:text-fg"
                  }`}
                >
                  正则表达式
                </button>
              </div>
            </div>
          </div>

          {/* 匹配值 / 正则表达式 */}
          <div className="space-y-1.5">
            <label className="block font-medium text-fg-muted">
              {isRegex ? "正则表达式（忽略大小写）" : "匹配值"}
            </label>
            <Input
              autoFocus
              placeholder={
                isRegex
                  ? matchField === "exe"
                    ? "例如：^(WeChat|QQ)\\.exe$"
                    : "例如：.*远程桌面.*"
                  : matchField === "exe"
                    ? "例如：QQ.exe 或 steam.exe（支持粘贴完整路径自动提取）"
                    : "例如：远程桌面连接"
              }
              value={patternValue}
              onChange={(e) => {
                const next = e.target.value;
                setPatternValue(next);
                // 若用户尚未手工编辑样本，同步填充方便即刻验证
                if (!sampleText || sampleText === patternValue) {
                  setSampleText(next);
                }
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  void handleSave();
                }
              }}
              className="font-mono text-xs"
            />
            {browserExeWarning && (
              <div className="flex items-center justify-between gap-2 rounded-lg bg-amber-soft px-2.5 py-1.5 text-[11px] text-amber">
                <span className="flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  浏览器进程禁止泛匹配，请改用「窗口标题」或网站 URI
                </span>
                <button
                  type="button"
                  onClick={() => setMatchField("title")}
                  className="shrink-0 rounded border border-amber/40 bg-surface px-2 py-0.5 text-[10px] font-medium cursor-pointer"
                >
                  切为窗口标题
                </button>
              </div>
            )}
            {isRegex && !sampleCheck.validRegex && (
              <div className="text-[11px] text-danger">正则语法错误：{sampleCheck.error}</div>
            )}
          </div>

          {/* 试匹配样本 */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label className="font-medium text-fg-muted">
                试匹配样本（可修改文本测试边界情况）
              </label>
              {sampleCheck.matched === true && (
                <span className="inline-flex items-center gap-1 rounded-md bg-success-soft px-2 py-0.5 text-[11px] font-medium text-success">
                  <Check className="h-3 w-3" />
                  样本匹配命中
                </span>
              )}
              {sampleCheck.matched === false && (
                <span className="inline-flex items-center gap-1 rounded-md bg-danger-soft px-2 py-0.5 text-[11px] font-medium text-danger">
                  <X className="h-3 w-3" />
                  未命中
                </span>
              )}
            </div>
            <Input
              placeholder={
                matchField === "exe" ? "输入测试进程名，如 QQ.exe" : "输入测试窗口标题"
              }
              value={sampleText}
              onChange={(e) => setSampleText(e.target.value)}
              className="font-mono text-xs"
            />
          </div>

          {/* 高级选项（默认折叠） */}
          <div className="rounded-xl border border-border bg-bg/50">
            <button
              type="button"
              onClick={() => setAdvancedOpen((v) => !v)}
              className="flex w-full items-center justify-between px-3.5 py-2.5 text-xs font-medium text-fg cursor-pointer hover:bg-surface-muted/40"
            >
              <span>高级选项</span>
              {advancedOpen ? (
                <ChevronUp className="h-4 w-4 text-fg-subtle" />
              ) : (
                <ChevronDown className="h-4 w-4 text-fg-subtle" />
              )}
            </button>
            {advancedOpen && (
              <div className="border-t border-border/70 px-3.5 py-3 space-y-3">
                <div className="space-y-1.5">
                  <label className="block font-medium text-fg-muted">专属按键序列（可选）</label>
                  <select
                    value={seqPreset}
                    onChange={(e) => setSeqPreset(e.target.value)}
                    className="flex h-9 w-full rounded-lg border border-border bg-surface px-2.5 text-xs text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50 cursor-pointer"
                  >
                    {SEQUENCE_PRESETS.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </div>

                {seqPreset === "custom" && (
                  <div className="space-y-1">
                    <Input
                      placeholder="例如：{USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{ENTER}"
                      value={customSequence}
                      onChange={(e) => setCustomSequence(e.target.value)}
                      className="font-mono text-xs"
                    />
                    <div className="text-[10px] text-fg-subtle">
                      支持 {"{USERNAME}"} {"{PASSWORD}"} {"{TOTP}"} {"{TAB}"} {"{SHIFT+TAB}"}{" "}
                      {"{ENTER}"} {"{DELAY 500}"} {"{FIELD:字段名}"}
                    </div>
                  </div>
                )}

                <div className="space-y-1">
                  <div className="text-[11px] font-medium text-fg-muted">
                    生成的桌面规则 URI（以「从不」随 Bitwarden 加密同步）
                  </div>
                  <div className="break-all rounded-lg border border-border bg-surface px-2.5 py-2 font-mono text-[11px] text-fg-muted select-all">
                    {previewUri}
                  </div>
                </div>
              </div>
            )}
          </div>

          {submitError && (
            <div className="rounded-lg border border-danger/30 bg-danger-soft px-3 py-2 text-[11px] text-danger">
              {submitError}
            </div>
          )}
        </div>

        {/* 底部操作栏 */}
        <div className="flex items-center justify-end gap-2 border-t border-border/70 px-5 py-3">
          <Button type="button" variant="ghost" size="sm" disabled={saving} onClick={onClose}>
            取消
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={saving || !normalizedPattern || browserExeWarning || (isRegex && !sampleCheck.validRegex)}
            onClick={() => void handleSave()}
          >
            {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {saving ? "保存同步中..." : isEditMode ? "保存规则" : "添加规则"}
          </Button>
        </div>
      </div>
    </div>
  );
}
