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

export function applyThemePreference(pref: ThemePreference): void {
  const metaValue = pref === "system" ? "light dark" : pref;
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = metaValue;
  }
  try {
    if (pref === "system") {
      localStorage.removeItem(STORAGE_KEY);
    } else {
      localStorage.setItem(STORAGE_KEY, pref);
    }
  } catch {
    // 即使持久化失败仍保持本次生效
  }
}

export function getSystemResolvedScheme(): "light" | "dark" {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
