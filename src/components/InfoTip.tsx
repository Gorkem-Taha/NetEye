import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { HelpCircle, X } from "lucide-react";
import {
  INFO_TIPS,
  resolveLang,
  type InfoTipTopic,
} from "../utils/explainer";

interface InfoTipProps {
  topic: InfoTipTopic;
  align?: "left" | "right";
  className?: string;
}

export function InfoTip({
  topic,
  align = "left",
  className = "",
}: InfoTipProps) {
  const { i18n, t } = useTranslation();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLSpanElement | null>(null);
  const popoverId = useId();

  const lang = resolveLang(i18n.language);
  const entry = INFO_TIPS[topic];

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (
        containerRef.current &&
        !containerRef.current.contains(event.target as Node)
      ) {
        setOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  return (
    <span
      ref={containerRef}
      className={`relative inline-flex items-center align-middle ${className}`}
    >
      <button
        type="button"
        data-testid={`infotip-${topic}`}
        aria-expanded={open}
        aria-controls={open ? popoverId : undefined}
        aria-label={`${t("guide.whatIsThis")}: ${entry.title[lang]}`}
        title={entry.title[lang]}
        onClick={(event) => {
          event.stopPropagation();
          setOpen((prev) => !prev);
        }}
        className={`inline-flex h-4 w-4 cursor-pointer items-center justify-center rounded-sm text-slate-500 transition hover:text-sky-400 focus:outline-none focus-visible:ring-1 focus-visible:ring-sky-400 ${
          open ? "text-sky-400" : ""
        }`}
      >
        <HelpCircle className="h-3.5 w-3.5" aria-hidden="true" />
      </button>

      {open && (
        <div
          id={popoverId}
          role="dialog"
          aria-label={entry.title[lang]}
          data-testid={`infotip-popover-${topic}`}
          onClick={(event) => event.stopPropagation()}
          className={`absolute top-full z-40 mt-1.5 w-72 rounded-md border border-[#2d364a] bg-[#171c26] p-3 text-left shadow-xl ${
            align === "right" ? "right-0" : "left-0"
          }`}
        >
          <div className="flex items-start justify-between gap-2">
            <p className="text-xs font-semibold text-slate-100">
              {entry.title[lang]}
            </p>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label={t("guide.close")}
              className="cursor-pointer rounded p-0.5 text-slate-400 hover:bg-[#222938] hover:text-slate-100"
            >
              <X className="h-3 w-3" aria-hidden="true" />
            </button>
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
            {entry.body[lang]}
          </p>
          {entry.tip && (
            <p className="mt-2 border-t border-[#222938] pt-2 text-[11px] leading-relaxed text-sky-300">
              {entry.tip[lang]}
            </p>
          )}
        </div>
      )}
    </span>
  );
}
