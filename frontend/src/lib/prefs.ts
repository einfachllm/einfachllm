// Per-browser UI preferences (theme, language). localStorage only — sessions
// are stateless and master-key logins have no user record to hang prefs on.
// The inline script in index.html reads the same keys before first paint.

export const THEMES = ["broadsheet", "dark", "porcelain", "blossom"] as const;
export type Theme = (typeof THEMES)[number];

export const LANGS = ["en", "de", "zh"] as const;
export type Lang = (typeof LANGS)[number];

const THEME_KEY = "einfachllm.theme";
const LANG_KEY = "einfachllm.lang";

/** Schemes that were removed: a stored choice moves to its closest successor.
 * The inline script in index.html carries the same map. */
const RETIRED_THEMES: Record<string, Theme> = {
  contrast: "blossom",
  colorful: "blossom",
  sepia: "porcelain",
  terminal: "dark",
};

export function loadTheme(): Theme {
  try {
    const stored = localStorage.getItem(THEME_KEY) ?? "";
    if (Object.hasOwn(RETIRED_THEMES, stored)) return RETIRED_THEMES[stored];
    return THEMES.includes(stored as Theme) ? (stored as Theme) : "broadsheet";
  } catch {
    return "broadsheet";
  }
}

/** Apply and persist: broadsheet is the default and carries no attribute. */
export function applyTheme(t: Theme): void {
  if (t === "broadsheet") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = t;
  try {
    localStorage.setItem(THEME_KEY, t);
  } catch {
    // ignore write failures (private mode, disabled storage)
  }
}

/** The Chinese strings are Simplified: a browser set to Traditional Chinese
 * starts in English. The inline script in index.html carries the same test. */
const SIMPLIFIED_CHINESE = /^zh(?!.*-(hant|tw|hk|mo)\b)\b/i;

/** The `<html lang>` value: the full tag makes the browser pick Simplified
 * glyphs for the characters Chinese and Japanese fonts draw differently. */
const htmlLang = (l: Lang): string => (l === "zh" ? "zh-CN" : l);

export function loadLang(): Lang {
  try {
    const l = localStorage.getItem(LANG_KEY) as Lang;
    if (LANGS.includes(l)) return l;
  } catch {
    // fall through to browser detection
  }
  if (/^de\b/i.test(navigator.language)) return "de";
  return SIMPLIFIED_CHINESE.test(navigator.language) ? "zh" : "en";
}

export function saveLang(l: Lang): void {
  document.documentElement.lang = htmlLang(l);
  try {
    localStorage.setItem(LANG_KEY, l);
  } catch {
    // ignore write failures
  }
}

// "Close" on the setup wizard: the dashboard stops redirecting a fresh
// install into it. Per browser, like the prefs above; the wizard itself stays
// reachable from the navigation. Kept in memory too, so a browser that refuses
// storage still honours the click for this page load.
const SETUP_DISMISSED_KEY = "einfachllm.setupDismissed";
const setupListeners = new Set<() => void>();
let setupDismissedNow = false;

export function setupDismissed(): boolean {
  if (setupDismissedNow) return true;
  try {
    return localStorage.getItem(SETUP_DISMISSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function dismissSetup(): void {
  setupDismissedNow = true;
  try {
    localStorage.setItem(SETUP_DISMISSED_KEY, "1");
  } catch {
    // ignore write failures; the in-memory flag still applies
  }
  setupListeners.forEach((listener) => listener());
}

export function subscribeSetupDismissed(listener: () => void): () => void {
  setupListeners.add(listener);
  return () => setupListeners.delete(listener);
}

// Visible columns of a configurable table, per browser like the prefs above.
// `null` = nothing stored (or unreadable): the caller uses its defaults.
const columnsKey = (table: string) => `einfachllm.columns.${table}`;

export function loadColumns(table: string): string[] | null {
  try {
    const raw = localStorage.getItem(columnsKey(table));
    if (raw == null) return null;
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.every((c) => typeof c === "string") ? parsed : null;
  } catch {
    return null;
  }
}

/** `null` forgets the stored choice, so the table falls back to its defaults. */
export function saveColumns(table: string, columns: string[] | null): void {
  try {
    if (columns == null) localStorage.removeItem(columnsKey(table));
    else localStorage.setItem(columnsKey(table), JSON.stringify(columns));
  } catch {
    // ignore write failures; the choice still applies for this page load
  }
}
