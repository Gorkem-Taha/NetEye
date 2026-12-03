/**
 * NetEye Browser Shield — URL Tracking Parameter Cleaner
 *
 * Pure ES module with zero external dependencies.
 * Strips known cross-site tracking query parameters while preserving
 * legitimate query parameters, ordering, and hash fragments.
 */

export const TRACKING_PARAMS_LIST = Object.freeze([
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
  "utm_id",
  "fbclid",
  "gclid",
  "dclid",
  "gbraid",
  "wbraid",
  "yclid",
  "mc_eid",
  "mc_cid",
  "msclkid",
  "igshid",
  "si",
  "ref_src",
  "_hsenc",
  "_hsmi",
  "mkt_tok",
  "vero_id",
  "oly_enc_id",
  "oly_anon_id",
  "spm",
  "wickedid",
]);

/** @type {ReadonlySet<string>} */
export const TRACKING_PARAMS = new Set(TRACKING_PARAMS_LIST);

/**
 * Normalize a domain or hostname for case-insensitive comparison.
 * Strips whitespace, leading "*." or ".", and trailing ".".
 *
 * @param {string} domain
 * @returns {string}
 */
export function normalizeDomain(domain) {
  if (typeof domain !== "string") {
    return "";
  }
  return domain
    .trim()
    .toLowerCase()
    .replace(/^\*\./, "")
    .replace(/^\.+/, "")
    .replace(/\.+$/, "");
}

/**
 * Return true if `hostname` matches any domain (or subdomain) in `exemptDomains`.
 *
 * @param {string} hostname
 * @param {Iterable<string>} [exemptDomains=[]]
 * @returns {boolean}
 */
export function isDomainExempt(hostname, exemptDomains = []) {
  const normalizedHost = normalizeDomain(hostname);
  if (!normalizedHost || !exemptDomains) {
    return false;
  }

  for (const rawEntry of exemptDomains) {
    const entry = normalizeDomain(rawEntry);
    if (!entry) {
      continue;
    }
    if (normalizedHost === entry || normalizedHost.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Strip tracking parameters from an HTTP(S) URL.
 * Gracefully leaves malformed, non-HTTP(S), or exempt-domain URLs untouched.
 *
 * @param {string} rawUrl
 * @param {Iterable<string>} [exemptDomains=[]]
 * @returns {{ cleanedUrl: string, removedParams: string[], changed: boolean }}
 */
export function cleanTrackingUrl(rawUrl, exemptDomains = []) {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
    return {
      cleanedUrl: typeof rawUrl === "string" ? rawUrl : "",
      removedParams: [],
      changed: false,
    };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      cleanedUrl: rawUrl,
      removedParams: [],
      changed: false,
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      cleanedUrl: rawUrl,
      removedParams: [],
      changed: false,
    };
  }

  if (isDomainExempt(parsed.hostname, exemptDomains)) {
    return {
      cleanedUrl: rawUrl,
      removedParams: [],
      changed: false,
    };
  }

  const originalEntries = Array.from(parsed.searchParams.entries());
  if (originalEntries.length === 0) {
    return {
      cleanedUrl: rawUrl,
      removedParams: [],
      changed: false,
    };
  }

  const keptParams = new URLSearchParams();
  const removedParams = [];

  for (const [key, value] of originalEntries) {
    if (TRACKING_PARAMS.has(key.toLowerCase())) {
      removedParams.push(key);
    } else {
      keptParams.append(key, value);
    }
  }

  if (removedParams.length === 0) {
    return {
      cleanedUrl: rawUrl,
      removedParams: [],
      changed: false,
    };
  }

  const nextSearch = keptParams.toString();
  parsed.search = nextSearch ? `?${nextSearch}` : "";

  return {
    cleanedUrl: parsed.toString(),
    removedParams,
    changed: true,
  };
}
