import { invoke } from "@tauri-apps/api/core";
import type { NetworkOverview } from "../types/network";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function createPreviewNetworkOverview(): NetworkOverview {
  return {
    hostname: "neteye-preview",
    osName: "linux",
    osArch: "x86_64",
    online: true,
    defaultGateway: "192.168.1.1",
    primaryInterface: "wlan0",
    dnsServers: ["1.1.1.1", "9.9.9.9"],
    interfaces: [
      {
        name: "wlan0",
        kind: "wifi",
        isUp: true,
        isLoopback: false,
        macAddress: "a4:5e:60:c8:91:2b",
        ipv4Addresses: ["192.168.1.42"],
        ipv6Addresses: ["fe80::a65e:60ff:fec8:912b"],
        mtu: 1500,
        rxBytes: 1_842_931_200,
        txBytes: 312_489_984,
      },
      {
        name: "enp3s0",
        kind: "ethernet",
        isUp: false,
        isLoopback: false,
        macAddress: "3c:7c:3f:19:44:a0",
        ipv4Addresses: [],
        ipv6Addresses: [],
        mtu: 1500,
        rxBytes: 0,
        txBytes: 0,
      },
      {
        name: "wg0",
        kind: "vpn",
        isUp: false,
        isLoopback: false,
        macAddress: null,
        ipv4Addresses: ["10.8.0.2"],
        ipv6Addresses: [],
        mtu: 1420,
        rxBytes: 54_210_944,
        txBytes: 18_743_296,
      },
      {
        name: "docker0",
        kind: "virtual",
        isUp: true,
        isLoopback: false,
        macAddress: "02:42:9d:11:7c:08",
        ipv4Addresses: ["172.17.0.1"],
        ipv6Addresses: [],
        mtu: 1500,
        rxBytes: 4_194_304,
        txBytes: 2_621_440,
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
        rxBytes: 12_845_056,
        txBytes: 12_845_056,
      },
    ],
    overallRisk: "suspicious",
    riskReasons: ["plain_dns"],
    daemonStatus: "standalone",
    collectedAtUnixMs: Date.now(),
  };
}

export async function fetchNetworkOverview(): Promise<NetworkOverview> {
  if (isTauriRuntime()) {
    return invoke<NetworkOverview>("get_network_overview");
  }

  return createPreviewNetworkOverview();
}
