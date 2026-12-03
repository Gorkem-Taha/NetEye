import { describe, expect, it } from "vitest";
import { formatBytes, formatTimestamp } from "./format";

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
