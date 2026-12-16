import type { PasswordOptions, PassphraseOptions, PinOptions } from "@/lib/tauri";

export type GeneratorMode = "password" | "passphrase" | "pin" | "duckduckgo";

const PREFS_STORAGE_KEY = "litewarden.generator.prefs.v1";

export interface SavedGeneratorPrefs {
  mode: GeneratorMode;
  password: PasswordOptions;
  passphrase: PassphraseOptions;
  pin: PinOptions;
}

const DEFAULT_PREFS: SavedGeneratorPrefs = {
  mode: "password",
  password: {
    length: 18,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    avoidAmbiguous: true,
    excludeStrictSymbols: false,
  },
  passphrase: {
    wordCount: 4,
    separator: "-",
    capitalize: true,
    includeNumber: true,
  },
  pin: {
    length: 6,
    avoidRepeating: true,
  },
};

export function loadSavedPrefs(): SavedGeneratorPrefs {
  try {
    const raw = window.localStorage.getItem(PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_PREFS;
    const parsed = JSON.parse(raw) as Partial<SavedGeneratorPrefs>;
    return {
      mode: parsed.mode ?? DEFAULT_PREFS.mode,
      password: { ...DEFAULT_PREFS.password, ...parsed.password },
      passphrase: { ...DEFAULT_PREFS.passphrase, ...parsed.passphrase },
      pin: { ...DEFAULT_PREFS.pin, ...parsed.pin },
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

export function saveGeneratorPrefs(payload: SavedGeneratorPrefs) {
  try {
    window.localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // 忽略本地存储异常
  }
}
