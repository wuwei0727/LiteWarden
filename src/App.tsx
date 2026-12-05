import { useEffect, useRef, useState, type ReactNode } from "react";
import { listen } from "@tauri-apps/api/event";
import { Loader2 } from "lucide-react";
import { AuthView } from "@/components/AuthView";
import { TitleBar } from "@/components/TitleBar";
import { VaultWorkspace } from "@/components/VaultWorkspace";
import { api, type AppStatusDto, type VaultSnapshot } from "@/lib/tauri";

export function App() {
  const [status, setStatus] = useState<AppStatusDto | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem("lw_sidebar_collapsed") === "true";
    } catch {
      return false;
    }
  });
  const lastReportRef = useRef<number>(0);

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem("lw_sidebar_collapsed", String(next));
      } catch {
        // 忽略存储异常
      }
      return next;
    });
  };

  const loadStatus = async () => {
    try {
      const res = await api.getAppStatus();
      setStatus(res);
      setInitError(null);
    } catch (err) {
      setInitError(typeof err === "string" ? err : String(err));
    }
  };

  useEffect(() => {
    void loadStatus();
    let unlistenLock: (() => void) | undefined;
    let unlistenUnlock: (() => void) | undefined;
    let unlistenSync: (() => void) | undefined;
    void listen("vault-locked", () => {
      void loadStatus();
    }).then((fn) => {
      unlistenLock = fn;
    });
    void listen("vault-unlocked", () => {
      void loadStatus();
    }).then((fn) => {
      unlistenUnlock = fn;
    });
    void listen<VaultSnapshot>("vault-synced", (event) => {
      const snap = event.payload;
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              status: "unlocked",
              email: snap.profile.email,
              serverUrl: snap.profile.serverUrl,
              syncedAt: snap.syncedAt,
              snapshot: snap,
            }
          : prev,
      );
    }).then((fn) => {
      unlistenSync = fn;
    });
    return () => {
      if (unlistenLock) unlistenLock();
      if (unlistenUnlock) unlistenUnlock();
      if (unlistenSync) unlistenSync();
    };
  }, []);

  useEffect(() => {
    if (status?.status !== "locked") return;
    const onFocus = () => {
      void loadStatus();
    };
    window.addEventListener("focus", onFocus);
    return () => {
      window.removeEventListener("focus", onFocus);
    };
  }, [status?.status]);

  useEffect(() => {
    if (status?.status !== "unlocked") return;
    const ping = () => {
      const now = Date.now();
      if (now - lastReportRef.current >= 20_000) {
        lastReportRef.current = now;
        void api.reportActivity().catch(() => {});
      }
    };
    window.addEventListener("pointerdown", ping, { passive: true });
    window.addEventListener("keydown", ping, { passive: true });
    return () => {
      window.removeEventListener("pointerdown", ping);
      window.removeEventListener("keydown", ping);
    };
  }, [status?.status]);

  const handleTopBarLock = () => {
    void api.lockVault().then(() => loadStatus());
  };

  const wrapWithTitleBar = (content: ReactNode, showWorkspaceControls = false) => (
    <div className="flex h-full flex-col overflow-hidden bg-bg text-fg">
      <TitleBar
        onLock={showWorkspaceControls ? handleTopBarLock : undefined}
        sidebarCollapsed={sidebarCollapsed}
        onToggleSidebar={showWorkspaceControls ? toggleSidebar : undefined}
      />
      <div className="min-h-0 flex-1 overflow-hidden">{content}</div>
    </div>
  );

  if (initError) {
    return wrapWithTitleBar(
      <div className="flex h-full items-center justify-center bg-bg p-6 text-center text-sm text-danger">
        初始化失败：{initError}
      </div>,
    );
  }

  if (!status) {
    return wrapWithTitleBar(
      <div className="flex h-full items-center justify-center bg-bg text-fg-muted">
        <Loader2 className="h-6 w-6 animate-spin" />
      </div>,
    );
  }

  if (status.status === "unlocked" && status.snapshot) {
    return wrapWithTitleBar(
      <VaultWorkspace
        snapshot={status.snapshot}
        sidebarCollapsed={sidebarCollapsed}
        onSnapshotUpdated={(snapshot: VaultSnapshot) =>
          setStatus((prev) =>
            prev
              ? {
                  ...prev,
                  status: "unlocked",
                  email: snapshot.profile.email,
                  serverUrl: snapshot.profile.serverUrl,
                  syncedAt: snapshot.syncedAt,
                  snapshot,
                }
              : prev,
          )
        }
        onLocked={() => {
          void loadStatus();
        }}
        onLoggedOut={() =>
          setStatus((prev) => ({
            status: "logged_out",
            email: null,
            serverUrl: null,
            syncedAt: null,
            pinEnabled: false,
            pinRemainingAttempts: 0,
            winhelloAvailable: prev?.winhelloAvailable ?? false,
            winhelloEnabled: false,
            snapshot: null,
          }))
        }
      />,
      true,
    );
  }

  return wrapWithTitleBar(
    <AuthView
      mode={status.status === "locked" ? "locked" : "logged_out"}
      savedEmail={status.email}
      savedServerUrl={status.serverUrl}
      pinEnabled={status.pinEnabled}
      pinRemainingAttempts={status.pinRemainingAttempts}
      winhelloEnabled={status.winhelloEnabled}
      onUnlocked={(snapshot) =>
        setStatus((prev) => ({
          status: "unlocked",
          email: snapshot.profile.email,
          serverUrl: snapshot.profile.serverUrl,
          syncedAt: snapshot.syncedAt,
          pinEnabled: prev?.pinEnabled ?? false,
          pinRemainingAttempts: prev?.pinRemainingAttempts ?? 0,
          winhelloAvailable: prev?.winhelloAvailable ?? false,
          winhelloEnabled: prev?.winhelloEnabled ?? false,
          snapshot,
        }))
      }
      onLoggedOut={() =>
        setStatus((prev) => ({
          status: "logged_out",
          email: null,
          serverUrl: null,
          syncedAt: null,
          pinEnabled: false,
          pinRemainingAttempts: 0,
          winhelloAvailable: prev?.winhelloAvailable ?? false,
          winhelloEnabled: false,
          snapshot: null,
        }))
      }
    />,
  );
}

export default App;
