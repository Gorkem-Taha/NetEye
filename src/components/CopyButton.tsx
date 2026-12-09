import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy } from "lucide-react";
import { copyToClipboard } from "../utils/export";

interface CopyButtonProps {
  value: string;
  label?: string;
  size?: "xs" | "sm";
  className?: string;
  testId?: string;
  onCopied?: () => void;
}

export function CopyButton({
  value,
  label,
  size = "xs",
  className = "",
  testId,
  onCopied,
}: CopyButtonProps) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = async (event: React.MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    const ok = await copyToClipboard(value);
    if (!ok) return;

    setCopied(true);
    onCopied?.();
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => {
      setCopied(false);
    }, 1500);
  };

  const iconClass = size === "sm" ? "h-3.5 w-3.5" : "h-3 w-3";
  const btnClass = size === "sm" ? "p-1" : "p-0.5";
  const aria = copied
    ? t("copy.copied")
    : label
      ? `${t("copy.copy")} ${label}`
      : t("copy.copy");

  return (
    <button
      type="button"
      data-testid={testId}
      onClick={(event) => void handleCopy(event)}
      title={aria}
      aria-label={aria}
      className={`inline-flex shrink-0 cursor-pointer items-center justify-center rounded border border-transparent transition hover:border-[#2d364a] hover:bg-[#1c2230] ${
        copied ? "text-emerald-400" : "text-slate-500 hover:text-sky-300"
      } ${btnClass} ${className}`}
    >
      {copied ? (
        <Check className={iconClass} aria-hidden="true" />
      ) : (
        <Copy className={iconClass} aria-hidden="true" />
      )}
    </button>
  );
}
