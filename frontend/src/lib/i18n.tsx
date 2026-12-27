// Hand-rolled i18n (no library — offline/sovereign, EN/DE/ZH only). en.ts is
// the source of truth; de.ts and zh.ts are typed Record<MessageKey, string> so
// tsc fails the build on missing or extra keys. Server-delivered strings (API errors,
// role/permission ids) and generated code snippets stay English by design.
import { createContext, useContext, useState, type ReactNode } from "react";
import { en, type MessageKey } from "../locales/en";
import { de } from "../locales/de";
import { zh } from "../locales/zh";
import { loadLang, saveLang, type Lang } from "./prefs";

const MESSAGES: Record<Lang, Record<MessageKey, string>> = { en, de, zh };

const LangContext = createContext<{ lang: Lang; setLang: (l: Lang) => void }>({
  lang: "en",
  setLang: () => {},
});

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(loadLang);
  const setLang = (l: Lang) => {
    setLangState(l);
    saveLang(l);
  };
  return <LangContext.Provider value={{ lang, setLang }}>{children}</LangContext.Provider>;
}

export function useLang(): { lang: Lang; setLang: (l: Lang) => void } {
  return useContext(LangContext);
}

function interpolate(msg: string, vars?: Record<string, string | number>): string {
  if (!vars) return msg;
  return msg.replace(/\{(\w+)\}/g, (m, name) => (name in vars ? String(vars[name]) : m));
}

/** Translation lookup with {name}-style interpolation. */
export function useT(): (key: MessageKey, vars?: Record<string, string | number>) => string {
  const { lang } = useContext(LangContext);
  return (key, vars) => interpolate(MESSAGES[lang][key] ?? en[key], vars);
}

/** Two-form plural (EN and DE distinguish only one/other, ZH has one
 * form and repeats it): picks the `<key>.one` / `<key>.other` message and injects {count}. */
export function useTn(): (
  key: string,
  count: number,
  vars?: Record<string, string | number>,
) => string {
  const t = useT();
  return (key, count, vars) =>
    t(`${key}.${count === 1 ? "one" : "other"}` as MessageKey, { count, ...vars });
}

export type { MessageKey };
