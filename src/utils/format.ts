const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

/**
 * Formats a byte count into a human-readable string (B, KB, MB, GB, TB).
 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }

  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }

  let value = bytes;
  let unitIndex = 0;

  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }

  const formatted = value >= 100 ? value.toFixed(0) : value.toFixed(1);
  return `${formatted} ${BYTE_UNITS[unitIndex]}`;
}

/**
 * Formats a numeric count with locale grouping separators.
 */
export function formatNumber(value: number, locale = "en-US"): string {
  if (!Number.isFinite(value)) {
    return "0";
  }

  try {
    return new Intl.NumberFormat(locale).format(value);
  } catch {
    return String(value);
  }
}

/**
 * Truncates a cryptographic hash (e.g. SHA-256) for compact UI display.
 */
export function truncateHash(hash: string | null, length = 12): string {
  if (!hash) {
    return "—";
  }

  const trimmed = hash.trim();
  if (trimmed.length === 0) {
    return "—";
  }

  if (trimmed.length <= length) {
    return trimmed;
  }

  return `${trimmed.slice(0, length)}…`;
}

/**
 * Formats a Unix epoch timestamp (milliseconds) according to the active locale.
 */
export function formatTimestamp(unixMs: number, locale: string): string {
  if (!Number.isFinite(unixMs) || unixMs <= 0) {
    return "—";
  }

  const date = new Date(unixMs);
  if (Number.isNaN(date.getTime())) {
    return "—";
  }

  try {
    return new Intl.DateTimeFormat(locale, {
      dateStyle: "medium",
      timeStyle: "medium",
    }).format(date);
  } catch {
    return date.toISOString();
  }
}
