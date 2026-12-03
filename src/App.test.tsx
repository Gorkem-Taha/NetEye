import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type { NetworkOverview, RiskLevel } from "./types/network";

const mockFetchNetworkOverview = vi.fn<() => Promise<NetworkOverview>>();

vi.mock("./services/network", () => ({
  fetchNetworkOverview: () => mockFetchNetworkOverview(),
  isTauriRuntime: () => true,
}));

function makeOverview(overrides: Partial<NetworkOverview> = {}): NetworkOverview {
  return {
    hostname: "workstation-01",
    osName: "linux",
    osArch: "x86_64",
    online: true,
    defaultGateway: "10.0.0.1",
    primaryInterface: "eth0",
    dnsServers: ["1.1.1.1", "8.8.8.8"],
    interfaces: [
      {
        name: "eth0",
        kind: "ethernet",
        isUp: true,
        isLoopback: false,
        macAddress: "de:ad:be:ef:00:01",
        ipv4Addresses: ["10.0.0.25"],
        ipv6Addresses: ["fe80::1"],
        mtu: 1500,
        rxBytes: 2_097_152,
        txBytes: 524_288,
      },
      {
        name: "lo",
        kind: "loopback",
        isUp: true,
        isLoopback: true,
        macAddress: "00:00:00:00:00:00",
        ipv4Addresses: ["127.0.0.1"],
        ipv6Addresses: ["::1"],
        mtu: 65536,
        rxBytes: 1024,
        txBytes: 1024,
      },
    ],
    overallRisk: "safe",
    riskReasons: ["clean"],
    daemonStatus: "standalone",
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

describe("App", () => {
  beforeEach(() => {
    mockFetchNetworkOverview.mockReset();
  });

  it("renders network overview KPIs, DNS, gateway, and interface details", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    expect(screen.getByText("linux/x86_64")).toBeInTheDocument();
    expect(screen.getByText("10.0.0.1")).toBeInTheDocument();
    expect(screen.getByText("1.1.1.1")).toBeInTheDocument();
    expect(screen.getByText("8.8.8.8")).toBeInTheDocument();

    const table = screen.getByRole("table");
    expect(within(table).getByText("eth0")).toBeInTheDocument();
    expect(within(table).getByText("10.0.0.25")).toBeInTheDocument();
    expect(within(table).getByText("de:ad:be:ef:00:01")).toBeInTheDocument();
    expect(within(table).getByText("1500")).toBeInTheDocument();
    expect(within(table).getByText("2.0 MB")).toBeInTheDocument();
    expect(within(table).getByText("512 KB")).toBeInTheDocument();
    expect(within(table).getByText("lo")).toBeInTheDocument();
  });

  it("switches immediately between EN and TR languages", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("Network Interfaces")).toBeInTheDocument();
    expect(screen.getByText("Default Gateway")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "TR" }));

    expect(await screen.findByText("Ağ Arayüzleri")).toBeInTheDocument();
    expect(screen.getByText("Varsayılan Ağ Geçidi")).toBeInTheDocument();
    expect(screen.getByText("Güvenlik ve Risk Değerlendirmesi")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "EN" }));

    expect(await screen.findByText("Network Interfaces")).toBeInTheDocument();
    expect(screen.getByText("Default Gateway")).toBeInTheDocument();
  });

  it("triggers another fetch when clicking Refresh and updates displayed data", async () => {
    mockFetchNetworkOverview
      .mockResolvedValueOnce(makeOverview({ defaultGateway: "10.0.0.1" }))
      .mockResolvedValueOnce(makeOverview({ defaultGateway: "192.168.50.1" }));

    render(<App />);

    expect(await screen.findByText("10.0.0.1")).toBeInTheDocument();
    expect(mockFetchNetworkOverview).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    expect(await screen.findByText("192.168.50.1")).toBeInTheDocument();
    expect(mockFetchNetworkOverview).toHaveBeenCalledTimes(2);
  });

  it.each<{
    level: RiskLevel;
    expectedBadgeText: string;
    reasonCode: string;
    expectedReasonSnippet: string;
  }>([
    {
      level: "safe",
      expectedBadgeText: "Safe",
      reasonCode: "clean",
      expectedReasonSnippet: "Network configuration is clean",
    },
    {
      level: "suspicious",
      expectedBadgeText: "Suspicious",
      reasonCode: "plain_dns",
      expectedReasonSnippet: "Standard unencrypted DNS servers detected",
    },
    {
      level: "danger",
      expectedBadgeText: "Danger",
      reasonCode: "offline",
      expectedReasonSnippet: "No active external network uplink detected",
    },
  ])(
    "renders $level risk badge and translated reason",
    async ({ level, expectedBadgeText, reasonCode, expectedReasonSnippet }) => {
      mockFetchNetworkOverview.mockResolvedValueOnce(
        makeOverview({
          online: level !== "danger",
          overallRisk: level,
          riskReasons: [reasonCode],
        }),
      );

      render(<App />);

      const badge = await screen.findByTestId("overall-risk-badge");
      expect(badge).toHaveAttribute("data-risk", level);
      expect(badge).toHaveTextContent(expectedBadgeText);

      const banner = screen.getByTestId("risk-banner");
      expect(banner).toHaveTextContent(expectedReasonSnippet);
    },
  );

  it("toggles visibility of loopback and virtual interfaces", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    const table = await screen.findByRole("table");
    expect(within(table).getByText("lo")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Hide loopback & virtual/i }),
    );

    expect(within(table).queryByText("lo")).not.toBeInTheDocument();
    expect(within(table).getByText("eth0")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: /Show loopback & virtual/i }),
    );
    expect(within(table).getByText("lo")).toBeInTheDocument();
  });

  it("renders error state and recovers when clicking Try Again", async () => {
    mockFetchNetworkOverview
      .mockRejectedValueOnce(new Error("IPC bridge failed"))
      .mockResolvedValueOnce(makeOverview({ hostname: "recovered-host" }));

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent("IPC bridge failed");

    fireEvent.click(screen.getByRole("button", { name: "Try Again" }));

    await waitFor(() => {
      expect(screen.getByText("recovered-host")).toBeInTheDocument();
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
