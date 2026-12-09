import { Component, type ErrorInfo, type ReactNode } from "react";
import { reportFrontendError } from "@/lib/diag";
import { api } from "@/lib/tauri";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  errorMessage: string;
  exportNotice: string | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = {
    hasError: false,
    errorMessage: "",
    exportNotice: null,
  };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return {
      hasError: true,
      errorMessage: error?.message || "界面渲染发生意外错误",
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    reportFrontendError("react_boundary", error, info.componentStack ?? undefined);
  }

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="flex h-screen w-screen flex-col items-center justify-center bg-bg p-6 text-fg">
        <div className="w-full max-w-md rounded-xl border border-border bg-surface p-5 space-y-3 shadow-sm">
          <div className="text-sm font-semibold text-danger">界面发生异常</div>
          <p className="text-xs text-fg-muted leading-relaxed">
            异常详情已脱敏记录到本地日志。你可以尝试重新加载界面，或导出诊断报告以便排查原因。
          </p>
          <div className="rounded-lg border border-border/70 bg-bg-subtle/60 px-3 py-2 font-mono text-[11px] text-fg-muted break-all">
            {this.state.errorMessage}
          </div>
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-white hover:bg-primary/90"
            >
              重新加载
            </button>
            <button
              type="button"
              onClick={async () => {
                try {
                  const res = await api.exportDiagnosticReport();
                  if (!res.cancelled && res.path) {
                    this.setState({ exportNotice: `已导出至 ${res.path}` });
                  }
                } catch (err) {
                  this.setState({
                    exportNotice: `导出失败: ${typeof err === "string" ? err : String(err)}`,
                  });
                }
              }}
              className="rounded-md border border-border bg-bg px-3 py-1.5 text-xs font-medium text-fg hover:bg-bg-subtle"
            >
              导出诊断报告
            </button>
            <button
              type="button"
              onClick={() => {
                void api.openLogDirectory().catch(() => {});
              }}
              className="rounded-md border border-border bg-bg px-3 py-1.5 text-xs font-medium text-fg hover:bg-bg-subtle"
            >
              打开日志目录
            </button>
          </div>
          {this.state.exportNotice && (
            <div className="text-[11px] text-fg-muted break-all">{this.state.exportNotice}</div>
          )}
        </div>
      </div>
    );
  }
}
