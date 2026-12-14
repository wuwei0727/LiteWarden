import { useEffect, useRef, useState, type ReactNode } from "react";
import { subscribe } from "@/lib/events";
import { Button } from "@/components/ui/button";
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

  const statusRequest = useRef(0);
  const loadStatus = async () => {
    const request = ++statusRequest.current;
    try {
      const res = await api.getAppStatus();
      if (request !== statusRequest.current) return;
      setStatus(res);
      setInitError(null);
    } catch (err) {
      if (request === statusRequest.current) setInitError(String(err));
    }
  };

  const handleLocked = () => {
    setStatus(null);
    void loadStatus();
  };

  const updateSnapshot = (snapshot: VaultSnapshot) => {
    // 同步和写入回调只能更新当前已解锁的账户。
    setStatus((prev) => {
      const profile = prev?.snapshot?.profile;
      if (
        prev?.status !== "unlocked" ||
        profile?.id !== snapshot.profile.id ||
        profile.serverUrl !== snapshot.profile.serverUrl
      ) return prev;
      return { ...prev, email: snapshot.profile.email, syncedAt: snapshot.syncedAt, snapshot };
    });
  };

  const handleLogout = () => {
    ++statusRequest.current;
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
    }));
  };

  useEffect(() => {
    const unsubscribe = [
      subscribe("vault-locked", handleLocked),
      subscribe("vault-unlocked", () => void loadStatus()),
      subscribe<VaultSnapshot>("vault-synced", ({ payload }) => updateSnapshot(payload)),
    ];
    void loadStatus();
    return () => {
      ++statusRequest.current;
      unsubscribe.forEach((off) => off());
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
    void api.lockVault().then(handleLocked).catch((err) => {
      setStatus(null);
      setInitError(`锁定失败：${String(err)}`);
    });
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
      <div className="flex h-full flex-col items-center justify-center gap-4 bg-bg p-6 text-center text-sm">
        <p role="alert" className="break-all text-danger">{initError}</p>
        <Button onClick={() => { setInitError(null); void loadStatus(); }}>重新读取状态</Button>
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
        onSnapshotUpdated={updateSnapshot}
        onLocked={handleLocked}
        onLoggedOut={handleLogout}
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
      onUnlocked={(snapshot) => {
        ++statusRequest.current;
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
        }));
      }}
      onLoggedOut={handleLogout}
    />,
  );
}

export default App;
