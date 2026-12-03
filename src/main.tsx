import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import App from "./App";
import { QuickAccessWindow } from "./components/QuickAccessWindow";
import "./index.css";

let isQuickAccess = false;
try {
  isQuickAccess = getCurrentWebviewWindow().label === "quick-access";
} catch {
  isQuickAccess = false;
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>{isQuickAccess ? <QuickAccessWindow /> : <App />}</StrictMode>,
);
