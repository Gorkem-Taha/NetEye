import { describe, expect, it } from "vitest";
import {
  formatBytes,
  formatNumber,
  formatRate,
  formatTimestamp,
  truncateHash,
} from "./format";

describe("formatBytes", () => {
  it("handles zero, negative, and non-finite values", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(-42)).toBe("0 B");
    expect(formatBytes(Number.NaN)).toBe("0 B");
    expect(formatBytes(Number.POSITIVE_INFINITY)).toBe("0 B");
  });

  it("formats byte counts below 1 KB as integer bytes", () => {
    expect(formatBytes(1)).toBe("1 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1023)).toBe("1023 B");
  });

  it("formats KB, MB, GB, and TB values accurately", () => {
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1024 * 250)).toBe("250 KB");
    expect(formatBytes(1024 ** 2)).toBe("1.0 MB");
    expect(formatBytes(5.5 * 1024 ** 2)).toBe("5.5 MB");
    expect(formatBytes(1024 ** 3)).toBe("1.0 GB");
    expect(formatBytes(2.25 * 1024 ** 4)).toBe("2.3 TB");
  });
});

describe("formatNumber", () => {
  it("formats integers with grouping separators", () => {
    expect(formatNumber(0)).toBe("0");
    expect(formatNumber(42)).toBe("42");
    expect(formatNumber(1234567, "en-US")).toBe("1,234,567");
  });

  it("handles non-finite values gracefully", () => {
    expect(formatNumber(Number.NaN)).toBe("0");
    expect(formatNumber(Number.POSITIVE_INFINITY)).toBe("0");
  });
});

describe("truncateHash", () => {
  it("returns em-dash for null or empty hashes", () => {
    expect(truncateHash(null)).toBe("—");
    expect(truncateHash("")).toBe("—");
    expect(truncateHash("   ")).toBe("—");
  });

  it("preserves short hashes and truncates long SHA-256 digests", () => {
    expect(truncateHash("abcdef123456")).toBe("abcdef123456");
    expect(
      truncateHash(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      ),
    ).toBe("e3b0c44298fc…");
    expect(truncateHash("0123456789abcdef", 8)).toBe("01234567…");
  });
});

describe("formatTimestamp", () => {
  it("returns em-dash for invalid timestamps", () => {
    expect(formatTimestamp(0, "en-US")).toBe("—");
    expect(formatTimestamp(-100, "en-US")).toBe("—");
    expect(formatTimestamp(Number.NaN, "en-US")).toBe("—");
  });

  it("formats valid timestamps as a non-empty localized string", () => {
    const formatted = formatTimestamp(1_733_220_000_000, "en-US");
    expect(formatted).not.toBe("—");
    expect(formatted.length).toBeGreaterThan(5);
  });
});

describe("formatRate", () => {
  it("handles zero, negative, and non-finite throughput values", () => {
    expect(formatRate(0)).toBe("0 B/s");
    expect(formatRate(-120)).toBe("0 B/s");
    expect(formatRate(Number.NaN)).toBe("0 B/s");
    expect(formatRate(Number.POSITIVE_INFINITY)).toBe("0 B/s");
  });

  it("formats B/s, KB/s, MB/s, and Gbps accurately", () => {
    expect(formatRate(512)).toBe("512 B/s");
    expect(formatRate(42.5 * 1024)).toBe("42.5 KB/s");
    expect(formatRate(250 * 1024)).toBe("250 KB/s");
    expect(formatRate(12.4 * 1024 ** 2)).toBe("12.4 MB/s");
    expect(formatRate(150_000_000)).toBe("1.2 Gbps");
    expect(formatRate(1_250_000_000)).toBe("10.0 Gbps");
  });
});
