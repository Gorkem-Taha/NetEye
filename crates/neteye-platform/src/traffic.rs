use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use neteye_core::{
    ListeningPort, LiveConnection, LiveTrafficSnapshot, RiskLevel, ThreatIntelDb,
    TrafficDirection, TrafficRiskSummary, TransportProtocol, assess_listening_port,
    assess_live_connection, enrich_endpoint, is_encrypted_standard_port, is_exposed_bind_address,
    service_hint_for_port,
};

#[cfg(not(target_os = "windows"))]
use crate::current_unix_ms;
use crate::parsers::RawSocketEntry;
use crate::tls_dns::global_dns_snooping_cache;

/// Resolved process identity associated with a socket inode.
#[derive(Debug, Clone)]
pub(crate) struct ProcessSocketInfo {
    pub pid: u32,
    pub name: Option<String>,
    pub path: Option<String>,
    pub sha256: Option<String>,
}

/// Returns a process-wide cached reference to the offline threat intelligence database.
pub(crate) fn cached_threat_intel_db() -> &'static ThreatIntelDb {
    static THREAT_DB: OnceLock<ThreatIntelDb> = OnceLock::new();
    THREAT_DB.get_or_init(ThreatIntelDb::default_offline)
}

/// Collects a snapshot of live host connections and listening ports.
pub(crate) fn collect_live_traffic() -> LiveTrafficSnapshot {
    #[cfg(target_os = "windows")]
    {
        crate::windows::collect_windows_live_traffic()
    }

    #[cfg(not(target_os = "windows"))]
    {
        let threat_db = cached_threat_intel_db();
        let raw_sockets = read_platform_sockets();
        let inode_map = build_inode_process_map(&raw_sockets);

        build_traffic_snapshot(raw_sockets, &inode_map, threat_db, current_unix_ms())
    }
}

/// Converts raw parsed sockets and process ownership metadata into a scored snapshot.
pub(crate) fn build_traffic_snapshot(
    raw_sockets: Vec<RawSocketEntry>,
    inode_map: &HashMap<u64, ProcessSocketInfo>,
    threat_db: &ThreatIntelDb,
    collected_at_unix_ms: u64,
) -> LiveTrafficSnapshot {
    let mut listening_ports: Vec<ListeningPort> = Vec::new();
    let mut seen_listening: HashMap<(TransportProtocol, String, u16), usize> = HashMap::new();
    let mut listening_port_numbers: HashSet<u16> = HashSet::new();
    let mut active_raw = Vec::new();

    for socket in raw_sockets {
        if is_listening_socket(&socket) {
            listening_port_numbers.insert(socket.local_port);
            let proc_info = (socket.inode > 0)
                .then(|| inode_map.get(&socket.inode))
                .flatten();

            let key = (socket.protocol, socket.local_address.clone(), socket.local_port);
            if let Some(&existing_idx) = seen_listening.get(&key) {
                // Upgrade an earlier unattributed entry if a duplicate socket carries process info.
                if listening_ports[existing_idx].pid.is_none()
                    && let Some(info) = proc_info
                {
                    let (risk_level, risk_reasons) = assess_listening_port(
                        &socket.local_address,
                        socket.local_port,
                        true,
                        threat_db,
                    );
                    listening_ports[existing_idx].pid = Some(info.pid);
                    listening_ports[existing_idx].process_name = info.name.clone();
                    listening_ports[existing_idx].process_path = info.path.clone();
                    listening_ports[existing_idx].risk_level = risk_level;
                    listening_ports[existing_idx].risk_reasons = risk_reasons;
                }
                continue;
            }

            let process_known = proc_info.is_some();
            let (risk_level, risk_reasons) = assess_listening_port(
                &socket.local_address,
                socket.local_port,
                process_known,
                threat_db,
            );

            seen_listening.insert(key, listening_ports.len());
            listening_ports.push(ListeningPort {
                protocol: socket.protocol,
                address: socket.local_address.clone(),
                port: socket.local_port,
                is_exposed: is_exposed_bind_address(&socket.local_address),
                pid: proc_info.map(|info| info.pid),
                process_name: proc_info.and_then(|info| info.name.clone()),
                process_path: proc_info.and_then(|info| info.path.clone()),
                service_hint: service_hint_for_port(socket.local_port).map(str::to_string),
                risk_level,
                risk_reasons,
            });
        } else if !is_unbound_remote(&socket) {
            active_raw.push(socket);
        }
    }

    let mut connections = Vec::with_capacity(active_raw.len());
    for socket in active_raw {
        let direction = if listening_port_numbers.contains(&socket.local_port)
            || (socket.local_port < 1024 && socket.remote_port >= 1024)
        {
            TrafficDirection::Inbound
        } else {
            TrafficDirection::Outbound
        };

        let proc_info = (socket.inode > 0)
            .then(|| inode_map.get(&socket.inode))
            .flatten();
        let process_known = proc_info.is_some();

        let is_encrypted_port = match direction {
            TrafficDirection::Inbound => {
                is_encrypted_standard_port(socket.local_port)
                    || is_encrypted_standard_port(socket.remote_port)
            }
            TrafficDirection::Outbound | TrafficDirection::Listening => {
                is_encrypted_standard_port(socket.remote_port)
            }
        };

        let dns_cache = global_dns_snooping_cache();
        let (remote_host, domain_source) =
            if let Some(domain) = dns_cache.lookup_str(&socket.remote_address, collected_at_unix_ms)
            {
                (Some(domain), Some("dns_cache".to_string()))
            } else {
                (None, None)
            };

        let enriched = enrich_endpoint(&socket.remote_address, remote_host.as_deref());
        let remote_org = enriched.as_ref().map(|e| e.organization.to_string());
        let remote_category = enriched.as_ref().map(|e| e.category.to_string());

        let (risk_level, risk_reasons, threat_category, prompt_recommended) =
            assess_live_connection(
                direction,
                &socket.remote_address,
                socket.remote_port,
                remote_host.as_deref(),
                process_known,
                threat_db,
            );

        let id = format!(
            "{}-{}:{}-{}:{}-{}",
            socket.protocol.as_str(),
            socket.local_address,
            socket.local_port,
            socket.remote_address,
            socket.remote_port,
            socket.inode
        );

        connections.push(LiveConnection {
            id,
            protocol: socket.protocol,
            direction,
            state: socket.state,
            local_address: socket.local_address,
            local_port: socket.local_port,
            remote_address: socket.remote_address,
            remote_port: socket.remote_port,
            remote_host,
            remote_org,
            remote_category,
            domain_source,
            pid: proc_info.map(|info| info.pid),
            process_name: proc_info.and_then(|info| info.name.clone()),
            process_path: proc_info.and_then(|info| info.path.clone()),
            process_sha256: proc_info.and_then(|info| info.sha256.clone()),
            is_encrypted_port,
            risk_level,
            risk_reasons,
            threat_category,
            prompt_recommended,
        });
    }

    connections.sort_by(|a, b| {
        risk_severity_rank(a.risk_level)
            .cmp(&risk_severity_rank(b.risk_level))
            .then_with(|| compare_optional_names(a.process_name.as_deref(), b.process_name.as_deref()))
            .then_with(|| a.remote_port.cmp(&b.remote_port))
            .then_with(|| a.id.cmp(&b.id))
    });

    listening_ports.sort_by(|a, b| {
        b.is_exposed
            .cmp(&a.is_exposed)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.address.cmp(&b.address))
            .then_with(|| a.protocol.as_str().cmp(b.protocol.as_str()))
    });

    let mut outbound_count = 0;
    let mut inbound_count = 0;
    let mut safe_count = 0;
    let mut suspicious_count = 0;
    let mut danger_count = 0;

    for conn in &connections {
        match conn.direction {
            TrafficDirection::Outbound => outbound_count += 1,
            TrafficDirection::Inbound => inbound_count += 1,
            TrafficDirection::Listening => {}
        }
        match conn.risk_level {
            RiskLevel::Safe => safe_count += 1,
            RiskLevel::Suspicious => suspicious_count += 1,
            RiskLevel::Danger => danger_count += 1,
        }
    }

    let summary = TrafficRiskSummary {
        total_connections: connections.len(),
        outbound_count,
        inbound_count,
        listening_count: listening_ports.len(),
        safe_count,
        suspicious_count,
        danger_count,
    };

    LiveTrafficSnapshot {
        connections,
        listening_ports,
        summary,
        threat_db_entries: threat_db.entry_count(),
        collected_at_unix_ms,
    }
}

fn is_listening_socket(socket: &RawSocketEntry) -> bool {
    match socket.protocol {
        TransportProtocol::Tcp | TransportProtocol::Tcp6 => socket.state == "LISTEN",
        TransportProtocol::Udp | TransportProtocol::Udp6 => {
            socket.remote_port == 0 && (socket.remote_address == "0.0.0.0" || socket.remote_address == "::")
        }
    }
}

fn is_unbound_remote(socket: &RawSocketEntry) -> bool {
    socket.remote_port == 0
        && (socket.remote_address == "0.0.0.0" || socket.remote_address == "::")
}

fn risk_severity_rank(level: RiskLevel) -> u8 {
    match level {
        RiskLevel::Danger => 0,
        RiskLevel::Suspicious => 1,
        RiskLevel::Safe => 2,
    }
}

fn compare_optional_names(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (Some(left), Some(right)) => left
            .to_ascii_lowercase()
            .cmp(&right.to_ascii_lowercase())
            .then_with(|| left.cmp(right)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

#[cfg(target_os = "linux")]
fn read_platform_sockets() -> Vec<RawSocketEntry> {
    use crate::parsers::parse_proc_net_sockets;

    let sources: &[(&str, TransportProtocol)] = &[
        ("/proc/net/tcp", TransportProtocol::Tcp),
        ("/proc/net/tcp6", TransportProtocol::Tcp6),
        ("/proc/net/udp", TransportProtocol::Udp),
        ("/proc/net/udp6", TransportProtocol::Udp6),
    ];

    let mut all = Vec::new();
    for &(path, protocol) in sources {
        if let Ok(content) = std::fs::read_to_string(path) {
            all.extend(parse_proc_net_sockets(&content, protocol));
        }
    }
    all
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn read_platform_sockets() -> Vec<RawSocketEntry> {
    Vec::new()
}

#[cfg(target_os = "linux")]
fn build_inode_process_map(sockets: &[RawSocketEntry]) -> HashMap<u64, ProcessSocketInfo> {
    use std::path::Path;

    let target_inodes: HashSet<u64> = sockets
        .iter()
        .filter_map(|socket| (socket.inode > 0).then_some(socket.inode))
        .collect();

    if target_inodes.is_empty() {
        return HashMap::new();
    }

    let mut inode_to_pid: HashMap<u64, u32> = HashMap::new();
    let Ok(proc_entries) = std::fs::read_dir("/proc") else {
        return HashMap::new();
    };

    for entry in proc_entries.flatten() {
        let Ok(file_name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = file_name.parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(fd_dir) else {
            continue;
        };

        for fd_entry in fds.flatten() {
            let Ok(link_target) = std::fs::read_link(fd_entry.path()) else {
                continue;
            };
            let Some(target_str) = link_target.to_str() else {
                continue;
            };
            let Some(inode_str) = target_str
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
            else {
                continue;
            };
            if let Ok(inode) = inode_str.parse::<u64>()
                && target_inodes.contains(&inode)
            {
                inode_to_pid.entry(inode).or_insert(pid);
            }
        }
    }

    let mut pid_cache: HashMap<u32, ProcessSocketInfo> = HashMap::new();
    let mut result = HashMap::with_capacity(inode_to_pid.len());

    for (inode, pid) in inode_to_pid {
        let info = pid_cache
            .entry(pid)
            .or_insert_with(|| resolve_process_info(pid))
            .clone();
        result.insert(inode, info);
    }

    fn resolve_process_info(pid: u32) -> ProcessSocketInfo {
        let proc_dir = Path::new("/proc").join(pid.to_string());
        let name = std::fs::read_to_string(proc_dir.join("comm"))
            .ok()
            .map(|raw| raw.trim().to_string())
            .filter(|s| !s.is_empty());

        let exe_path = std::fs::read_link(proc_dir.join("exe")).ok();
        let path = exe_path.as_ref().map(|p| p.to_string_lossy().into_owned());
        let sha256 = exe_path.as_deref().and_then(compute_file_sha256_hex);

        ProcessSocketInfo {
            pid,
            name,
            path,
            sha256,
        }
    }

    result
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn build_inode_process_map(_sockets: &[RawSocketEntry]) -> HashMap<u64, ProcessSocketInfo> {
    HashMap::new()
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "windows")),
    allow(dead_code)
)]
pub(crate) fn compute_file_sha256_hex(path: &std::path::Path) -> Option<String> {
    use std::fmt::Write as _;
    use std::fs::File;
    use std::io::Read;
    use std::time::UNIX_EPOCH;

    use sha2::{Digest, Sha256};

    const MAX_HASHABLE_BINARY_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_SHA256_CACHE_ENTRIES: usize = 1024;
    type Sha256CacheKey = (String, u64, u64);
    type Sha256Cache = Mutex<HashMap<Sha256CacheKey, String>>;
    static HASH_CACHE: OnceLock<Sha256Cache> = OnceLock::new();

    let metadata = std::fs::metadata(path).ok()?;
    let file_len = metadata.len();
    if file_len > MAX_HASHABLE_BINARY_BYTES {
        return None;
    }

    let modified_unix_nanos = metadata
        .modified()
        .ok()
        .and_then(|ts| ts.duration_since(UNIX_EPOCH).ok())
        .map(|dur| dur.as_nanos().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0);

    let key = (
        path.to_string_lossy().into_owned(),
        file_len,
        modified_unix_nanos,
    );
    let cache = HASH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        return Some(cached.clone());
    }

    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read_bytes = file.read(&mut buffer).ok()?;
        if read_bytes == 0 {
            break;
        }
        hasher.update(&buffer[..read_bytes]);
    }
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_SHA256_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, hex.clone());
    }
    Some(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_sorts_traffic_snapshot_with_accurate_summary() {
        let db = ThreatIntelDb::default_offline();
        let sockets = vec![
            RawSocketEntry {
                protocol: TransportProtocol::Tcp,
                local_address: "127.0.0.1".to_string(),
                local_port: 5432,
                remote_address: "0.0.0.0".to_string(),
                remote_port: 0,
                state: "LISTEN".to_string(),
                inode: 100,
            },
            RawSocketEntry {
                protocol: TransportProtocol::Tcp,
                local_address: "0.0.0.0".to_string(),
                local_port: 8080,
                remote_address: "0.0.0.0".to_string(),
                remote_port: 0,
                state: "LISTEN".to_string(),
                inode: 101,
            },
            RawSocketEntry {
                protocol: TransportProtocol::Tcp,
                local_address: "192.168.1.42".to_string(),
                local_port: 50001,
                remote_address: "1.1.1.1".to_string(),
                remote_port: 443,
                state: "ESTABLISHED".to_string(),
                inode: 200,
            },
            RawSocketEntry {
                protocol: TransportProtocol::Tcp,
                local_address: "192.168.1.42".to_string(),
                local_port: 50002,
                remote_address: "198.51.100.66".to_string(),
                remote_port: 443,
                state: "ESTABLISHED".to_string(),
                inode: 201,
            },
            RawSocketEntry {
                protocol: TransportProtocol::Tcp,
                local_address: "192.168.1.42".to_string(),
                local_port: 8080,
                remote_address: "192.168.1.15".to_string(),
                remote_port: 49999,
                state: "ESTABLISHED".to_string(),
                inode: 202,
            },
        ];

        let mut inode_map = HashMap::new();
        inode_map.insert(
            100,
            ProcessSocketInfo {
                pid: 500,
                name: Some("postgres".to_string()),
                path: Some("/usr/bin/postgres".to_string()),
                sha256: Some("deadbeef".to_string()),
            },
        );
        inode_map.insert(
            200,
            ProcessSocketInfo {
                pid: 1000,
                name: Some("firefox".to_string()),
                path: Some("/usr/bin/firefox".to_string()),
                sha256: Some("cafebabe".to_string()),
            },
        );
        inode_map.insert(
            201,
            ProcessSocketInfo {
                pid: 2000,
                name: Some("curl".to_string()),
                path: Some("/usr/bin/curl".to_string()),
                sha256: None,
            },
        );
        inode_map.insert(
            202,
            ProcessSocketInfo {
                pid: 3000,
                name: Some("node".to_string()),
                path: Some("/usr/bin/node".to_string()),
                sha256: None,
            },
        );

        let snapshot = build_traffic_snapshot(sockets, &inode_map, &db, 1_700_000_000_000);

        // Exposed listening port comes first.
        assert_eq!(snapshot.listening_ports.len(), 2);
        assert!(snapshot.listening_ports[0].is_exposed);
        assert_eq!(snapshot.listening_ports[0].port, 8080);
        assert!(!snapshot.listening_ports[1].is_exposed);
        assert_eq!(snapshot.listening_ports[1].port, 5432);

        // Danger connection comes first.
        assert_eq!(snapshot.connections.len(), 3);
        assert_eq!(snapshot.connections[0].risk_level, RiskLevel::Danger);
        assert_eq!(snapshot.connections[0].remote_address, "198.51.100.66");
        assert!(snapshot.connections[0].prompt_recommended);

        // Inbound detection via listening port set.
        let inbound = snapshot
            .connections
            .iter()
            .find(|c| c.local_port == 8080)
            .expect("inbound connection");
        assert_eq!(inbound.direction, TrafficDirection::Inbound);
        assert_eq!(inbound.risk_level, RiskLevel::Safe);

        // Summary counts match.
        assert_eq!(snapshot.summary.total_connections, 3);
        assert_eq!(snapshot.summary.outbound_count, 2);
        assert_eq!(snapshot.summary.inbound_count, 1);
        assert_eq!(snapshot.summary.listening_count, 2);
        assert_eq!(snapshot.summary.danger_count, 1);
        assert_eq!(snapshot.summary.safe_count, 2);
        assert_eq!(snapshot.summary.suspicious_count, 0);
        assert_eq!(snapshot.threat_db_entries, db.entry_count());
    }

    #[test]
    fn cached_threat_intel_db_reuses_singleton_instance() {
        let first = cached_threat_intel_db();
        let second = cached_threat_intel_db();
        assert!(std::ptr::eq(first, second));
        assert!(first.entry_count() > 0);
    }

    #[test]
    fn compute_file_sha256_hex_caches_and_recomputes_on_change() {
        let temp_path = std::env::temp_dir().join(format!(
            "neteye-sha256-cache-test-{}.bin",
            std::process::id()
        ));

        std::fs::write(&temp_path, b"hello neteye").expect("write initial temp file");
        let first_hash = compute_file_sha256_hex(&temp_path).expect("hash initial file");
        let cached_hash = compute_file_sha256_hex(&temp_path).expect("hash cached file");
        assert_eq!(first_hash, cached_hash);
        assert_eq!(first_hash.len(), 64);

        // Changing file length guarantees a cache miss even if filesystem mtime granularity is coarse.
        std::fs::write(&temp_path, b"hello neteye updated binary payload")
            .expect("write updated temp file");
        let updated_hash = compute_file_sha256_hex(&temp_path).expect("hash updated file");
        assert_ne!(first_hash, updated_hash);

        let _ = std::fs::remove_file(&temp_path);
    }
}
