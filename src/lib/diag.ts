import { api } from "./tauri";

const recentErrors = new Map<string, number>();
const DEDUP_WINDOW_MS = 10_000;
let handlersInstalled = false;

function formatErrorSummary(err: unknown, componentStack?: string): string {
  let base = "";
  if (err instanceof Error) {
    const stackLines = (err.stack || "")
      .split(/\r?\n/)
      .slice(1, 5)
      .map((l) => l.trim())
      .join(" | ");
    base = stackLines
      ? `${err.name}: ${err.message} [${stackLines}]`
      : `${err.name}: ${err.message}`;
  } else if (typeof err === "string") {
    base = err;
  } else {
    try {
      base = JSON.stringify(err);
    } catch {
      base = String(err);
    }
  }

  if (componentStack) {
    const comp = componentStack
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 4)
      .join(" > ");
    if (comp) {
      base = `${base} (components: ${comp})`;
    }
  }

  return base.slice(0, 500);
}

export function reportFrontendError(
  tag: string,
  err: unknown,
  componentStack?: string,
): void {
  const summary = formatErrorSummary(err, componentStack);
  const key = `${tag}:${summary.slice(0, 120)}`;
  const now = Date.now();
  const last = recentErrors.get(key);
  if (last && now - last < DEDUP_WINDOW_MS) {
    return;
  }
  recentErrors.set(key, now);
  if (recentErrors.size > 40) {
    const oldest = recentErrors.keys().next().value;
    if (oldest) recentErrors.delete(oldest);
  }

  void api.logFrontendEvent("error", tag, summary).catch(() => {
    // 忽略日志上报本身的异常，防止递归报错
  });
}

export function initGlobalErrorHandlers(): void {
  if (handlersInstalled) return;
  handlersInstalled = true;

  window.addEventListener("error", (event) => {
    const err =
      event.error ??
      `${event.message || "Script error"} (${event.filename || "unknown"}:${event.lineno}:${event.colno})`;
    reportFrontendError("window_error", err);
  });

  window.addEventListener("unhandledrejection", (event) => {
    reportFrontendError("unhandled_rejection", event.reason);
  });
}
