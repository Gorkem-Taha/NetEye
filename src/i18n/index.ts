import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./locales/en.json";
import tr from "./locales/tr.json";

export type SupportedLanguage = "en" | "tr";

const STORAGE_KEY = "neteye.language";

export function detectInitialLanguage(): SupportedLanguage {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "tr" || saved === "en") {
        return saved;
      }
    }
  } catch {
    // Ignore storage errors in restricted environments
  }

  if (typeof navigator !== "undefined" && typeof navigator.language === "string") {
    return navigator.language.toLowerCase().startsWith("tr") ? "tr" : "en";
  }

  return "en";
}

function syncDocumentLanguage(lang: string): void {
  if (typeof document !== "undefined") {
    document.documentElement.lang = lang.startsWith("tr") ? "tr" : "en";
  }
}

export async function setAppLanguage(lang: SupportedLanguage): Promise<void> {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(STORAGE_KEY, lang);
    }
  } catch {
    // Ignore storage errors
  }

  await i18n.changeLanguage(lang);
  syncDocumentLanguage(lang);
}

const initialLanguage = detectInitialLanguage();

void i18n.use(initReactI18next).init({
  resources: {
    en: { translation: en },
    tr: { translation: tr },
  },
  lng: initialLanguage,
  fallbackLng: "en",
  interpolation: {
    escapeValue: false,
  },
});

syncDocumentLanguage(initialLanguage);

export default i18n;
