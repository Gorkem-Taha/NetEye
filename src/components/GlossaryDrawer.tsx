import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { BookOpen, Search, X } from "lucide-react";
import {
  GLOSSARY_ENTRIES,
  resolveLang,
  type GlossaryCategory,
} from "../utils/explainer";

interface GlossaryDrawerProps {
  open: boolean;
  onClose: () => void;
}

type CategoryFilter = "all" | GlossaryCategory;

export function GlossaryDrawer({ open, onClose }: GlossaryDrawerProps) {
  const { t, i18n } = useTranslation();
  const [category, setCategory] = useState<CategoryFilter>("all");
  const [query, setQuery] = useState("");

  const lang = resolveLang(i18n.language);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [open, onClose]);

  const filteredEntries = useMemo(() => {
    const q = query.trim().toLowerCase();
    return GLOSSARY_ENTRIES.filter((entry) => {
      if (category !== "all" && entry.category !== category) {
        return false;
      }
      if (!q) return true;
      const fields = [
        entry.term[lang],
        entry.summary[lang],
        entry.shortTag ?? "",
        entry.example?.[lang] ?? "",
        entry.actionTip?.[lang] ?? "",
      ];
      return fields.some((item) => item.toLowerCase().includes(q));
    });
  }, [category, lang, query]);

  if (!open) {
    return null;
  }

  const categories: { id: CategoryFilter; label: string }[] = [
    { id: "all", label: t("guide.categories.all") },
    { id: "basics", label: t("guide.categories.basics") },
    { id: "states", label: t("guide.categories.states") },
    { id: "risks", label: t("guide.categories.risks") },
    { id: "protection", label: t("guide.categories.protection") },
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/65"
      onClick={onClose}
    >
      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby="glossary-drawer-title"
        data-testid="glossary-drawer"
        onClick={(event) => event.stopPropagation()}
        className="flex h-full w-full max-w-lg flex-col border-l border-[#222938] bg-[#0e1117] text-slate-100 shadow-2xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-[#222938] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#222938] bg-[#171c26] text-sky-400">
              <BookOpen className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="glossary-drawer-title"
                className="text-sm font-semibold text-slate-100"
              >
                {t("guide.title")}
              </h2>
              <p className="text-xs text-slate-400">{t("guide.subtitle")}</p>
            </div>
          </div>

          <button
            type="button"
            data-testid="glossary-close-button"
            onClick={onClose}
            aria-label={t("guide.close")}
            className="cursor-pointer rounded-md border border-[#222938] bg-[#12161f] p-1.5 text-slate-400 transition hover:bg-[#1c2230] hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Search & Category Tabs */}
        <div className="flex flex-col gap-3 border-b border-[#222938] bg-[#12161f] px-5 py-3">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              data-testid="glossary-search-input"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder={t("guide.searchPlaceholder")}
              aria-label={t("guide.searchPlaceholder")}
              className="w-full rounded-md border border-[#222938] bg-[#0b0d11] py-1.5 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500/60 focus:outline-none"
            />
          </div>

          <div
            role="group"
            aria-label={t("guide.categoryLabel")}
            className="flex flex-wrap gap-1.5"
          >
            {categories.map((item) => {
              const active = category === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`glossary-cat-${item.id}`}
                  aria-pressed={active}
                  onClick={() => setCategory(item.id)}
                  className={`cursor-pointer rounded-md border px-2.5 py-1 text-[11px] font-medium transition ${
                    active
                      ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                      : "border-[#222938] bg-[#0b0d11] text-slate-400 hover:bg-[#1c2230] hover:text-slate-200"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Entries List */}
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {filteredEntries.length === 0 ? (
            <div className="rounded-md border border-[#222938] bg-[#12161f] px-4 py-8 text-center text-xs text-slate-400">
              {t("guide.empty")}
            </div>
          ) : (
            <div className="flex flex-col gap-2.5">
              {filteredEntries.map((entry) => (
                <article
                  key={entry.id}
                  data-testid={`glossary-entry-${entry.id}`}
                  className="rounded-md border border-[#222938] bg-[#12161f] p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-slate-100">
                      {entry.term[lang]}
                    </h3>
                    {entry.shortTag && (
                      <span className="rounded border border-[#222938] bg-[#171c26] px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-300">
                        {entry.shortTag}
                      </span>
                    )}
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                    {entry.summary[lang]}
                  </p>
                  {entry.example && (
                    <p className="mt-2 rounded border border-[#222938] bg-[#0b0d11] px-2.5 py-1 font-mono text-[11px] text-slate-400">
                      {entry.example[lang]}
                    </p>
                  )}
                  {entry.actionTip && (
                    <p className="mt-2 text-[11px] font-medium text-emerald-400">
                      {entry.actionTip[lang]}
                    </p>
                  )}
                </article>
              ))}
            </div>
          )}
        </div>
      </aside>
    </div>
  );
}
