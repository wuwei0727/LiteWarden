import { emit, listen } from "@tauri-apps/api/event";

export type ThemePreference = "system" | "light" | "dark";

const STORAGE_KEY = "color-scheme";

export function readThemePreference(): ThemePreference {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "light" || stored === "dark") {
      return stored;
    }
  } catch {
    // 忽略受限存储环境
  }
  return "system";
}

export function applyMetaColorScheme(pref: ThemePreference): void {
  const metaValue = pref === "system" ? "light dark" : pref;
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = metaValue;
  }
}

export function applyThemePreference(pref: ThemePreference): void {
  applyMetaColorScheme(pref);
  try {
    if (pref === "system") {
      localStorage.removeItem(STORAGE_KEY);
    } else {
      localStorage.setItem(STORAGE_KEY, pref);
    }
  } catch {
    // 即使持久化失败仍保持本次生效
  }
  void emit("theme-changed", pref).catch(() => {});
}

export function initThemeSync(): void {
  applyMetaColorScheme(readThemePreference());
  window.addEventListener("storage", (e) => {
    if (e.key === STORAGE_KEY) {
      applyMetaColorScheme(readThemePreference());
    }
  });
  void listen<ThemePreference>("theme-changed", (event) => {
    applyMetaColorScheme(event.payload);
  }).catch(() => {});
  void listen("quick-access-opened", () => {
    applyMetaColorScheme(readThemePreference());
  }).catch(() => {});
}

export function getSystemResolvedScheme(): "light" | "dark" {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
