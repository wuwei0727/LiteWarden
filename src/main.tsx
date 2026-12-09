import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { initThemeSync } from "./lib/theme";
import { initGlobalErrorHandlers } from "./lib/diag";
import { ErrorBoundary } from "./components/ErrorBoundary";
import "./index.css";

initThemeSync();
initGlobalErrorHandlers();

const App = lazy(() => import("./App"));
const QuickAccessWindow = lazy(() =>
  import("./components/QuickAccessWindow").then((m) => ({ default: m.QuickAccessWindow })),
);

let isQuickAccess = false;
try {
  isQuickAccess = getCurrentWebviewWindow().label === "quick-access";
} catch {
  isQuickAccess = false;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <Suspense fallback={<div className="h-screen w-screen bg-bg" />}>
        {isQuickAccess ? <QuickAccessWindow /> : <App />}
      </Suspense>
    </ErrorBoundary>
  </StrictMode>,
);
