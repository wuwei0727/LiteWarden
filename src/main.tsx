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

const LoginSave = lazy(() => import("./components/LoginSave"));
const AutofillPopup = lazy(() => import("./components/AutofillPopup"));

let windowLabel = "main";
try {
  windowLabel = getCurrentWebviewWindow().label;
} catch {
  // 普通浏览器预览使用主窗口。
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary>
      <Suspense fallback={<div className="h-screen w-screen bg-bg" />}>
        {windowLabel === "login-save" ? <LoginSave /> : windowLabel === "autofill-popup" ? <AutofillPopup /> :
          windowLabel === "quick-access" ? <QuickAccessWindow /> : <App />}
      </Suspense>
    </ErrorBoundary>
  </StrictMode>,
);
