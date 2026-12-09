import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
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

const POPOVER_WIDTH = 288;
const VIEWPORT_MARGIN = 8;
const TRIGGER_GAP = 6;

export function InfoTip({
  topic,
  align = "left",
  className = "",
}: InfoTipProps) {
  const { i18n, t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number }>({
    top: 0,
    left: 0,
  });
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);
  const popoverId = useId();

  const lang = resolveLang(i18n.language);
  const entry = INFO_TIPS[topic];

  const updatePosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;

    const rect = trigger.getBoundingClientRect();
    const vw = window.innerWidth || 1024;
    const vh = window.innerHeight || 768;
    const popRect = popoverRef.current?.getBoundingClientRect();
    const popWidth =
      popRect && popRect.width > 0 ? popRect.width : POPOVER_WIDTH;
    const popHeight = popRect && popRect.height > 0 ? popRect.height : 170;

    let left = align === "right" ? rect.right - popWidth : rect.left;
    if (left + popWidth > vw - VIEWPORT_MARGIN) {
      left = vw - popWidth - VIEWPORT_MARGIN;
    }
    if (left < VIEWPORT_MARGIN) {
      left = VIEWPORT_MARGIN;
    }

    let top = rect.bottom + TRIGGER_GAP;
    if (
      top + popHeight > vh - VIEWPORT_MARGIN &&
      rect.top - TRIGGER_GAP - popHeight >= VIEWPORT_MARGIN
    ) {
      top = rect.top - TRIGGER_GAP - popHeight;
    } else if (top + popHeight > vh - VIEWPORT_MARGIN) {
      top = Math.max(VIEWPORT_MARGIN, vh - popHeight - VIEWPORT_MARGIN);
    }

    setCoords({ top, left });
  }, [align]);

  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
  }, [open, updatePosition]);

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        popoverRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };

    const handleReposition = () => {
      updatePosition();
    };

    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    window.addEventListener("resize", handleReposition);
    window.addEventListener("scroll", handleReposition, true);

    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("resize", handleReposition);
      window.removeEventListener("scroll", handleReposition, true);
    };
  }, [open, updatePosition]);

  const popover =
    open && typeof document !== "undefined"
      ? createPortal(
          <div
            ref={popoverRef}
            id={popoverId}
            role="dialog"
            aria-label={entry.title[lang]}
            data-testid={`infotip-popover-${topic}`}
            onClick={(event) => event.stopPropagation()}
            style={{
              position: "fixed",
              top: `${coords.top}px`,
              left: `${coords.left}px`,
              width: `${POPOVER_WIDTH}px`,
            }}
            className="z-[100] rounded-md border border-[#2d364a] bg-[#171c26] p-3 text-left shadow-2xl"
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
          </div>,
          document.body,
        )
      : null;

  return (
    <span
      className={`relative inline-flex items-center align-middle ${className}`}
    >
      <button
        ref={triggerRef}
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
      {popover}
    </span>
  );
}
