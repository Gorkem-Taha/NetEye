import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { CornerDownLeft, Search, X } from "lucide-react";

export type CommandGroup = "navigation" | "actions" | "apps" | "services";

export interface CommandPaletteItem {
  id: string;
  group: CommandGroup;
  label: string;
  subtitle?: string;
  keywords?: string;
  shortcut?: string;
  danger?: boolean;
  icon: ReactNode;
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  items: CommandPaletteItem[];
  onClose: () => void;
}

const GROUP_ORDER: CommandGroup[] = ["navigation", "actions", "apps", "services"];

function CommandPaletteDialog({
  items,
  onClose,
}: {
  items: CommandPaletteItem[];
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => window.cancelAnimationFrame(frame);
  }, []);

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const hay = `${item.label} ${item.subtitle ?? ""} ${item.keywords ?? ""}`.toLowerCase();
      return hay.includes(q);
    });
  }, [items, query]);

  const orderedGroups = useMemo(() => {
    const grouped = new Map<CommandGroup, CommandPaletteItem[]>();
    for (const item of filteredItems) {
      const list = grouped.get(item.group) ?? [];
      list.push(item);
      grouped.set(item.group, list);
    }
    return GROUP_ORDER.filter((g) => (grouped.get(g)?.length ?? 0) > 0).map(
      (g) => ({
        group: g,
        items: grouped.get(g) ?? [],
      }),
    );
  }, [filteredItems]);

  const flatOrderedItems = useMemo(
    () => orderedGroups.flatMap((g) => g.items),
    [orderedGroups],
  );

  const clampedActiveIndex =
    flatOrderedItems.length === 0
      ? 0
      : Math.min(activeIndex, flatOrderedItems.length - 1);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setActiveIndex((prev) =>
          flatOrderedItems.length === 0
            ? 0
            : (prev + 1) % flatOrderedItems.length,
        );
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        setActiveIndex((prev) =>
          flatOrderedItems.length === 0
            ? 0
            : (prev - 1 + flatOrderedItems.length) % flatOrderedItems.length,
        );
        return;
      }
      if (event.key === "Enter") {
        const chosen = flatOrderedItems[clampedActiveIndex];
        if (chosen) {
          event.preventDefault();
          chosen.onSelect();
          onClose();
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [flatOrderedItems, clampedActiveIndex, onClose]);

  if (typeof document === "undefined") {
    return null;
  }

  let runningIndex = -1;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t("commandPalette.title")}
      data-testid="command-palette"
      onClick={onClose}
      className="fixed inset-0 z-[120] flex items-start justify-center bg-black/70 px-4 pt-[12vh]"
    >
      <div
        onClick={(event) => event.stopPropagation()}
        className="w-full max-w-xl overflow-hidden rounded-md border border-[#2d364a] bg-[#12161f] shadow-2xl"
      >
        {/* Search Input */}
        <div className="flex items-center gap-2.5 border-b border-[#222938] bg-[#0e1117] px-3.5 py-2.5">
          <Search className="h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
            placeholder={t("commandPalette.placeholder")}
            aria-label={t("commandPalette.placeholder")}
            data-testid="command-palette-input"
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label={t("guide.close")}
            className="cursor-pointer rounded p-1 text-slate-500 hover:bg-[#1c2230] hover:text-slate-200"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>

        {/* Results */}
        <div className="max-h-[56vh] overflow-y-auto py-2">
          {orderedGroups.length === 0 ? (
            <p className="px-4 py-8 text-center text-xs text-slate-500">
              {t("commandPalette.empty")}
            </p>
          ) : (
            orderedGroups.map(({ group, items: groupItems }) => (
              <div key={group} className="mb-1.5 last:mb-0">
                <p className="px-3.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  {t(`commandPalette.groups.${group}`)}
                </p>
                {groupItems.map((item) => {
                  runningIndex += 1;
                  const idx = runningIndex;
                  const isActive = idx === clampedActiveIndex;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      data-testid={`command-item-${item.id}`}
                      onMouseEnter={() => setActiveIndex(idx)}
                      onClick={() => {
                        item.onSelect();
                        onClose();
                      }}
                      className={`flex w-full cursor-pointer items-center justify-between gap-3 px-3.5 py-2 text-left text-xs transition ${
                        isActive
                          ? "bg-[#1c2230] text-slate-100"
                          : "text-slate-300 hover:bg-[#171c26]"
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={`shrink-0 ${
                            item.danger
                              ? "text-rose-400"
                              : isActive
                                ? "text-sky-400"
                                : "text-slate-500"
                          }`}
                          aria-hidden="true"
                        >
                          {item.icon}
                        </span>
                        <span className="min-w-0">
                          <span
                            className={`block truncate font-medium ${
                              item.danger ? "text-rose-200" : ""
                            }`}
                          >
                            {item.label}
                          </span>
                          {item.subtitle && (
                            <span className="block truncate text-[11px] text-slate-500">
                              {item.subtitle}
                            </span>
                          )}
                        </span>
                      </span>

                      <span className="flex shrink-0 items-center gap-1.5">
                        {item.shortcut && (
                          <kbd className="rounded border border-[#2d364a] bg-[#0b0d11] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                            {item.shortcut}
                          </kbd>
                        )}
                        {isActive && (
                          <CornerDownLeft
                            className="h-3 w-3 text-sky-400"
                            aria-hidden="true"
                          />
                        )}
                      </span>
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        {/* Footer Hints */}
        <div className="flex items-center justify-between border-t border-[#222938] bg-[#0e1117] px-3.5 py-1.5 text-[10px] text-slate-500">
          <span>{t("commandPalette.hintNavigate")}</span>
          <span>ESC</span>
        </div>
      </div>
    </div>,
    document.body,
  );
}

export function CommandPalette({ open, items, onClose }: CommandPaletteProps) {
  if (!open) return null;
  return <CommandPaletteDialog items={items} onClose={onClose} />;
}
