import { StrictMode, Suspense, lazy } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { initThemeSync } from "./lib/theme";
import "./index.css";

initThemeSync();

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
    <Suspense fallback={<div className="h-screen w-screen bg-bg" />}>
      {isQuickAccess ? <QuickAccessWindow /> : <App />}
    </Suspense>
  </StrictMode>,
);
