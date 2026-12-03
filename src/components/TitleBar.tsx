import { useEffect, useState, type MouseEvent } from "react";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import {
  Copy,
  Lock,
  Minus,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
  Square,
  X,
} from "lucide-react";

interface TitleBarProps {
  onLock?: () => void;
  sidebarCollapsed?: boolean;
  onToggleSidebar?: () => void;
}

export function TitleBar({ onLock, sidebarCollapsed, onToggleSidebar }: TitleBarProps) {
  const [maximized, setMaximized] = useState(false);

  useEffect(() => {
    const win = getCurrentWebviewWindow();
    const syncMax = () => {
      void win.isMaximized().then(setMaximized).catch(() => {});
    };
    syncMax();
    let unlisten: (() => void) | undefined;
    void win.onResized(() => syncMax()).then((fn) => {
      unlisten = fn;
    });
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const handleDragMouseDown = (e: MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0 || (e.target as HTMLElement).closest("button")) {
      return;
    }
    if (e.detail === 2) {
      void getCurrentWebviewWindow().toggleMaximize();
    } else {
      void getCurrentWebviewWindow().startDragging();
    }
  };

  return (
    <header
      data-tauri-drag-region
      onMouseDown={handleDragMouseDown}
      className="flex h-9 shrink-0 select-none items-center justify-between border-b border-border bg-surface text-fg"
    >
      {/* 左侧品牌标识与侧边栏折叠按钮 */}
      <div className="flex h-full items-center gap-1.5 pl-3">
        <div className="pointer-events-none flex items-center gap-2">
          <div className="flex h-5 w-5 items-center justify-center rounded-md bg-primary text-primary-fg">
            <ShieldCheck className="h-3.5 w-3.5" />
          </div>
          <span className="text-xs font-semibold tracking-tight text-fg">LiteWarden</span>
        </div>
        {onToggleSidebar && (
          <button
            type="button"
            title={sidebarCollapsed ? "展开侧边栏" : "折叠侧边栏为极窄图标模式"}
            onClick={onToggleSidebar}
            className="ml-1 hidden h-6 w-6 items-center justify-center rounded-md text-fg-subtle transition-colors hover:bg-surface-hover hover:text-fg md:flex cursor-pointer"
          >
            {sidebarCollapsed ? (
              <PanelLeftOpen className="h-3.5 w-3.5" />
            ) : (
              <PanelLeftClose className="h-3.5 w-3.5" />
            )}
          </button>
        )}
      </div>

      {/* 右侧快捷锁定与原生风格窗口控制按钮 */}
      <div className="flex h-full items-center">
        {onLock && (
          <button
            type="button"
            title="锁定密码库"
            onClick={onLock}
            className="flex h-full items-center gap-1 px-2.5 text-[11px] text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg cursor-pointer"
          >
            <Lock className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">锁定</span>
          </button>
        )}
        <button
          type="button"
          aria-label="最小化"
          onClick={() => void getCurrentWebviewWindow().minimize()}
          className="flex h-full w-11 items-center justify-center text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg cursor-pointer"
        >
          <Minus className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          aria-label={maximized ? "还原窗口" : "最大化窗口"}
          onClick={() => void getCurrentWebviewWindow().toggleMaximize()}
          className="flex h-full w-11 items-center justify-center text-fg-muted transition-colors hover:bg-surface-hover hover:text-fg cursor-pointer"
        >
          {maximized ? <Copy className="h-3 w-3" /> : <Square className="h-3 w-3" />}
        </button>
        <button
          type="button"
          aria-label="关闭窗口"
          onClick={() => void getCurrentWebviewWindow().close()}
          className="flex h-full w-11 items-center justify-center text-fg-muted transition-colors hover:bg-danger hover:text-white cursor-pointer"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </header>
  );
}
