import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type {
  DeepNetworkInventory,
  LiveTrafficSnapshot,
  NetworkDiagnostics,
  NetworkOverview,
  RiskLevel,
} from "./types/network";

const mockFetchNetworkOverview = vi.fn<() => Promise<NetworkOverview>>();
const mockFetchDeepNetworkInventory =
  vi.fn<() => Promise<DeepNetworkInventory>>();
const mockFetchLiveTrafficSnapshot =
  vi.fn<() => Promise<LiveTrafficSnapshot>>();
const mockRunNetworkDiagnostics =
  vi.fn<(includeExternalIp: boolean) => Promise<NetworkDiagnostics>>();

vi.mock("./services/network", () => ({
  fetchNetworkOverview: () => mockFetchNetworkOverview(),
  fetchDeepNetworkInventory: () => mockFetchDeepNetworkInventory(),
  fetchLiveTrafficSnapshot: () => mockFetchLiveTrafficSnapshot(),
  runNetworkDiagnostics: (includeExternalIp: boolean) =>
    mockRunNetworkDiagnostics(includeExternalIp),
  isTauriRuntime: () => true,
}));

function makeOverview(
  overrides: Partial<NetworkOverview> = {},
): NetworkOverview {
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

function makeInventory(
  overrides: Partial<DeepNetworkInventory> = {},
): DeepNetworkInventory {
  return {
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
        speedMbps: 1000,
        rxBytes: 2_097_152,
        txBytes: 524_288,
        rxPackets: 12_345,
        txPackets: 6_789,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 2,
        txDropped: 0,
      },
    ],
    routes: [
      {
        interface: "eth0",
        destination: "0.0.0.0",
        gateway: "10.0.0.1",
        netmask: "0.0.0.0",
        metric: 100,
        isDefault: true,
      },
      {
        interface: "eth0",
        destination: "10.0.0.0",
        gateway: "0.0.0.0",
        netmask: "255.255.255.0",
        metric: 100,
        isDefault: false,
      },
    ],
    arpNeighbors: [
      {
        ipAddress: "10.0.0.1",
        macAddress: "aa:bb:cc:dd:ee:01",
        interface: "eth0",
        state: "REACHABLE",
        isGateway: true,
        duplicateMacWarning: false,
      },
      {
        ipAddress: "10.0.0.50",
        macAddress: "aa:bb:cc:dd:ee:50",
        interface: "eth0",
        state: "STALE",
        isGateway: false,
        duplicateMacWarning: false,
      },
    ],
    wifi: {
      interface: "wlan0",
      ssid: "Office-Secure-5G",
      bssid: "11:22:33:44:55:66",
      frequencyMhz: 5240,
      channel: 48,
      signalDbm: -52,
      linkQualityPercent: 86,
      security: "WPA3-SAE",
      securityRisk: "safe",
    },
    arpSpoofSuspected: false,
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeTraffic(
  overrides: Partial<LiveTrafficSnapshot> = {},
): LiveTrafficSnapshot {
  return {
    connections: [
      {
        id: "conn-danger",
        protocol: "tcp",
        direction: "outbound",
        state: "ESTABLISHED",
        localAddress: "10.0.0.25",
        localPort: 50123,
        remoteAddress: "198.51.100.77",
        remotePort: 4444,
        remoteHost: "evil-c2.example",
        pid: 7777,
        processName: "rogue-bin",
        processPath: "/tmp/rogue-bin",
        processSha256:
          "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        isEncryptedPort: false,
        riskLevel: "danger",
        riskReasons: ["blocklisted_ip", "suspicious_port"],
        threatCategory: "c2_beacon",
        promptRecommended: true,
      },
      {
        id: "conn-suspicious",
        protocol: "tcp",
        direction: "inbound",
        state: "ESTABLISHED",
        localAddress: "10.0.0.25",
        localPort: 22,
        remoteAddress: "10.0.0.99",
        remotePort: 61234,
        remoteHost: null,
        pid: 1200,
        processName: "sshd",
        processPath: "/usr/sbin/sshd",
        processSha256:
          "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
        isEncryptedPort: true,
        riskLevel: "suspicious",
        riskReasons: ["inbound_unknown"],
        threatCategory: null,
        promptRecommended: false,
      },
      {
        id: "conn-safe",
        protocol: "tcp",
        direction: "outbound",
        state: "ESTABLISHED",
        localAddress: "10.0.0.25",
        localPort: 41200,
        remoteAddress: "140.82.121.4",
        remotePort: 443,
        remoteHost: "github.com",
        pid: 3001,
        processName: "firefox",
        processPath: "/usr/lib/firefox/firefox",
        processSha256:
          "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa",
        isEncryptedPort: true,
        riskLevel: "safe",
        riskReasons: ["encrypted_known_service"],
        threatCategory: null,
        promptRecommended: false,
      },
    ],
    listeningPorts: [
      {
        protocol: "tcp",
        address: "0.0.0.0",
        port: 22,
        isExposed: true,
        pid: 1200,
        processName: "sshd",
        processPath: "/usr/sbin/sshd",
        serviceHint: "SSH",
        riskLevel: "suspicious",
        riskReasons: ["exposed_listening_port"],
      },
      {
        protocol: "tcp",
        address: "127.0.0.1",
        port: 5432,
        isExposed: false,
        pid: 2045,
        processName: "postgres",
        processPath: "/usr/lib/postgresql/bin/postgres",
        serviceHint: "PostgreSQL",
        riskLevel: "safe",
        riskReasons: ["local_only_port"],
      },
    ],
    summary: {
      totalConnections: 3,
      outboundCount: 2,
      inboundCount: 1,
      listeningCount: 2,
      safeCount: 1,
      suspiciousCount: 1,
      dangerCount: 1,
    },
    threatDbEntries: 3500,
    collectedAtUnixMs: 1_733_220_000_000,
    ...overrides,
  };
}

function makeDiagnostics(includeExternalIp: boolean): NetworkDiagnostics {
  return {
    probes: [
      {
        target: "10.0.0.1",
        label: "Default Gateway",
        reachable: true,
        latencyMs: 1.2,
        jitterMs: 0.2,
        samples: 4,
        packetLossPercent: 0,
      },
      {
        target: "1.1.1.1",
        label: "Cloudflare DNS",
        reachable: true,
        latencyMs: 12.5,
        jitterMs: 0.9,
        samples: 4,
        packetLossPercent: 0,
      },
    ],
    externalIp: includeExternalIp
      ? { publicIp: "198.51.100.10", provider: "ipify.org" }
      : null,
    externalIpError: null,
    dnsServersObserved: ["1.1.1.1", "8.8.8.8"],
    ranAtUnixMs: 1_733_220_005_000,
  };
}

describe("App", () => {
  beforeEach(() => {
    mockFetchNetworkOverview.mockReset();
    mockFetchDeepNetworkInventory.mockReset();
    mockFetchLiveTrafficSnapshot.mockReset();
    mockRunNetworkDiagnostics.mockReset();

    mockFetchDeepNetworkInventory.mockResolvedValue(makeInventory());
    mockFetchLiveTrafficSnapshot.mockResolvedValue(makeTraffic());
    mockRunNetworkDiagnostics.mockImplementation(async (includeExternalIp) =>
      makeDiagnostics(includeExternalIp),
    );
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
    expect(
      screen.getByText("Güvenlik ve Risk Değerlendirmesi"),
    ).toBeInTheDocument();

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

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "IPC bridge failed",
    );

    fireEvent.click(screen.getByRole("button", { name: "Try Again" }));

    await waitFor(() => {
      expect(screen.getByText("recovered-host")).toBeInTheDocument();
    });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("switches between Overview, Live Traffic, Listening Ports, and Deep Inventory tabs", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    expect(screen.getByTestId("tab-overview")).toHaveAttribute(
      "aria-selected",
      "true",
    );

    // Switch to Live Traffic
    fireEvent.click(screen.getByTestId("tab-traffic"));
    expect(screen.getByTestId("tab-traffic")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByTestId("live-traffic-table")).toBeInTheDocument();
    expect(screen.getByTestId("threat-db-badge")).toHaveTextContent("3,500");

    // Switch to Listening Ports
    fireEvent.click(screen.getByTestId("tab-ports"));
    expect(screen.getByTestId("tab-ports")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByTestId("listening-ports-table")).toBeInTheDocument();

    // Switch to Deep Inventory
    fireEvent.click(screen.getByTestId("tab-inventory"));
    expect(screen.getByTestId("tab-inventory")).toHaveAttribute(
      "aria-selected",
      "true",
    );
    expect(screen.getByTestId("routing-table")).toBeInTheDocument();
    expect(screen.getByTestId("arp-table")).toBeInTheDocument();

    // Switch back to Overview
    fireEvent.click(screen.getByTestId("tab-overview"));
    expect(screen.getByTestId("live-traffic-strip")).toBeInTheDocument();
  });

  it("filters Live Traffic by risk level, direction, and search query", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-traffic"));

    const table = screen.getByTestId("live-traffic-table");
    expect(within(table).getByText("rogue-bin")).toBeInTheDocument();
    expect(within(table).getByText("sshd")).toBeInTheDocument();
    expect(within(table).getByText("firefox")).toBeInTheDocument();
    expect(within(table).getByTestId("prompt-trigger-badge")).toHaveTextContent(
      "Prompt Trigger",
    );

    // Filter by Danger (Red)
    fireEvent.click(screen.getByRole("button", { name: /Danger \(Red\)/i }));
    expect(within(table).getByText("rogue-bin")).toBeInTheDocument();
    expect(within(table).queryByText("sshd")).not.toBeInTheDocument();
    expect(within(table).queryByText("firefox")).not.toBeInTheDocument();

    // Filter by Safe (Green)
    fireEvent.click(screen.getByRole("button", { name: /Safe \(Green\)/i }));
    expect(within(table).getByText("firefox")).toBeInTheDocument();
    expect(within(table).queryByText("rogue-bin")).not.toBeInTheDocument();

    // Reset to All risks, then filter by Inbound direction
    fireEvent.click(screen.getByRole("button", { name: /^All\s+3$/i }));
    fireEvent.click(screen.getByRole("button", { name: /^Inbound$/i }));
    expect(within(table).getByText("sshd")).toBeInTheDocument();
    expect(within(table).queryByText("firefox")).not.toBeInTheDocument();
    expect(within(table).queryByText("rogue-bin")).not.toBeInTheDocument();

    // Reset direction to All Directions and filter by search query
    fireEvent.click(screen.getByRole("button", { name: /All Directions/i }));
    fireEvent.change(screen.getByLabelText("Filter live connections"), {
      target: { value: "github.com" },
    });
    expect(within(table).getByText("firefox")).toBeInTheDocument();
    expect(within(table).queryByText("rogue-bin")).not.toBeInTheDocument();
    expect(within(table).queryByText("sshd")).not.toBeInTheDocument();
  });

  it("renders Listening Ports exposed and local-only badges with counts", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-ports"));

    expect(screen.getByTestId("ports-total-count")).toHaveTextContent("2");
    expect(screen.getByTestId("ports-exposed-count")).toHaveTextContent("1");
    expect(screen.getByTestId("ports-local-count")).toHaveTextContent("1");

    const portsTable = screen.getByTestId("listening-ports-table");
    expect(within(portsTable).getByText("0.0.0.0")).toBeInTheDocument();
    expect(within(portsTable).getByText("127.0.0.1")).toBeInTheDocument();
    expect(within(portsTable).getByText("Exposed")).toBeInTheDocument();
    expect(within(portsTable).getByText("Local-only")).toBeInTheDocument();
    expect(within(portsTable).getByText("PostgreSQL")).toBeInTheDocument();
    expect(within(portsTable).getByText("SSH")).toBeInTheDocument();
  });

  it("renders Deep Inventory routes, ARP neighbors, spoof alert banner, and Wi-Fi details", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());
    mockFetchDeepNetworkInventory.mockResolvedValueOnce(
      makeInventory({
        arpSpoofSuspected: true,
        arpNeighbors: [
          {
            ipAddress: "10.0.0.1",
            macAddress: "aa:bb:cc:dd:ee:01",
            interface: "eth0",
            state: "REACHABLE",
            isGateway: true,
            duplicateMacWarning: true,
          },
          {
            ipAddress: "10.0.0.77",
            macAddress: "aa:bb:cc:dd:ee:01",
            interface: "eth0",
            state: "REACHABLE",
            isGateway: false,
            duplicateMacWarning: true,
          },
        ],
      }),
    );

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();
    fireEvent.click(screen.getByTestId("tab-inventory"));

    // ARP Spoof banner
    const spoofBanner = screen.getByTestId("arp-spoof-banner");
    expect(spoofBanner).toHaveTextContent("Potential ARP Spoofing Detected");

    // Wi-Fi panel
    const wifiCard = screen.getByTestId("wifi-card");
    expect(within(wifiCard).getByText("Office-Secure-5G")).toBeInTheDocument();
    expect(within(wifiCard).getByText("WPA3-SAE")).toBeInTheDocument();
    expect(within(wifiCard).getByText("-52 dBm")).toBeInTheDocument();

    // Extended interfaces table
    const extTable = screen.getByTestId("extended-interfaces-table");
    expect(within(extTable).getByText("1,000 Mbps")).toBeInTheDocument();
    expect(within(extTable).getByText("12,345")).toBeInTheDocument();

    // Routing table
    const routeTable = screen.getByTestId("routing-table");
    expect(within(routeTable).getByText("10.0.0.1")).toBeInTheDocument();
    expect(within(routeTable).getByText("Default")).toBeInTheDocument();

    // ARP neighbor table
    const arpTable = screen.getByTestId("arp-table");
    expect(within(arpTable).getByText("10.0.0.77")).toBeInTheDocument();
    expect(within(arpTable).getByText("Gateway")).toBeInTheDocument();
    expect(within(arpTable).getAllByText("Duplicate MAC")).toHaveLength(2);
  });

  it("keeps Network Diagnostics strictly on-demand and invokes it only on button click", async () => {
    mockFetchNetworkOverview.mockResolvedValueOnce(makeOverview());

    render(<App />);

    expect(await screen.findByText("workstation-01")).toBeInTheDocument();

    // Must NEVER be called automatically on mount
    expect(mockRunNetworkDiagnostics).not.toHaveBeenCalled();

    // Click Run Diagnostics with checkbox unchecked (default offline-first)
    fireEvent.click(screen.getByRole("button", { name: "Run Diagnostics" }));

    await waitFor(() => {
      expect(mockRunNetworkDiagnostics).toHaveBeenCalledTimes(1);
    });
    expect(mockRunNetworkDiagnostics).toHaveBeenLastCalledWith(false);
    expect(await screen.findByText("Cloudflare DNS")).toBeInTheDocument();
    expect(screen.queryByText("198.51.100.10")).not.toBeInTheDocument();

    // Check "Include External IP Check" and run again
    fireEvent.click(
      screen.getByRole("checkbox", { name: /Include External IP Check/i }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Run Diagnostics" }));

    await waitFor(() => {
      expect(mockRunNetworkDiagnostics).toHaveBeenCalledTimes(2);
    });
    expect(mockRunNetworkDiagnostics).toHaveBeenLastCalledWith(true);
    expect(await screen.findByText("198.51.100.10")).toBeInTheDocument();
  });
});
