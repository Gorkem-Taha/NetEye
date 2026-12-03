use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use neteye_core::{ExternalIpInfo, LatencyProbe, NetworkDiagnostics};

use crate::parsers::parse_http_plain_ip_response;
use crate::{current_unix_ms, read_dns_servers};

const PROBE_SAMPLES: u32 = 3;
const PROBE_TIMEOUT: Duration = Duration::from_millis(1_200);
const EXTERNAL_IP_TIMEOUT: Duration = Duration::from_millis(2_500);
const EXTERNAL_IP_PROVIDER: &str = "api.ipify.org";
const EXTERNAL_IP_MAX_RESPONSE_BYTES: u64 = 4_096;

/// Runs on-demand TCP latency probes and an optional public IP lookup.
pub(crate) fn run_diagnostics(include_external_ip: bool) -> NetworkDiagnostics {
    let probes = vec![
        probe_tcp_latency("1.1.1.1:443", "Cloudflare", PROBE_SAMPLES, PROBE_TIMEOUT),
        probe_tcp_latency("9.9.9.9:443", "Quad9", PROBE_SAMPLES, PROBE_TIMEOUT),
    ];

    let (external_ip, external_ip_error) = if include_external_ip {
        match fetch_external_ip(EXTERNAL_IP_TIMEOUT) {
            Ok(public_ip) => (
                Some(ExternalIpInfo {
                    public_ip,
                    provider: EXTERNAL_IP_PROVIDER.to_string(),
                }),
                None,
            ),
            Err(error) => (None, Some(error)),
        }
    } else {
        (None, None)
    };

    NetworkDiagnostics {
        probes,
        external_ip,
        external_ip_error,
        dns_servers_observed: read_dns_servers(),
        ran_at_unix_ms: current_unix_ms(),
    }
}

/// Measures TCP connect latency, jitter, and packet loss against a `host:port` socket address.
pub(crate) fn probe_tcp_latency(
    target: &str,
    label: &str,
    samples: u32,
    timeout: Duration,
) -> LatencyProbe {
    let sample_count = samples.max(1);
    let Ok(addr) = target.parse::<SocketAddr>() else {
        return LatencyProbe {
            target: target.to_string(),
            label: label.to_string(),
            reachable: false,
            latency_ms: None,
            jitter_ms: None,
            samples: sample_count,
            packet_loss_percent: 100.0,
        };
    };

    let mut rtts_ms = Vec::with_capacity(sample_count as usize);

    for _ in 0..sample_count {
        let start = Instant::now();
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
            rtts_ms.push(elapsed_ms);
        }
    }

    let (latency_ms, jitter_ms) = compute_latency_and_jitter(&rtts_ms);
    let succeeded = rtts_ms.len() as u32;
    let lost = sample_count.saturating_sub(succeeded);
    let packet_loss_percent = round_two_decimals((f64::from(lost) / f64::from(sample_count)) * 100.0);

    LatencyProbe {
        target: target.to_string(),
        label: label.to_string(),
        reachable: !rtts_ms.is_empty(),
        latency_ms,
        jitter_ms,
        samples: sample_count,
        packet_loss_percent,
    }
}

fn compute_latency_and_jitter(samples_ms: &[f64]) -> (Option<f64>, Option<f64>) {
    if samples_ms.is_empty() {
        return (None, None);
    }

    let mean = samples_ms.iter().sum::<f64>() / (samples_ms.len() as f64);
    let jitter = if samples_ms.len() >= 2 {
        let diffs: f64 = samples_ms
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .sum();
        diffs / ((samples_ms.len() - 1) as f64)
    } else {
        0.0
    };

    (
        Some(round_two_decimals(mean)),
        Some(round_two_decimals(jitter)),
    )
}

fn round_two_decimals(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn fetch_external_ip(timeout: Duration) -> Result<String, String> {
    let addrs: Vec<SocketAddr> = (EXTERNAL_IP_PROVIDER, 80)
        .to_socket_addrs()
        .map_err(|err| format!("DNS resolution failed for {EXTERNAL_IP_PROVIDER}: {err}"))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("No addresses resolved for {EXTERNAL_IP_PROVIDER}"));
    }

    let mut last_error = String::from("Unable to connect to external IP provider");
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(err) => {
                last_error = format!("Connection to {addr} failed: {err}");
            }
        }
    }

    let mut stream = stream.ok_or(last_error)?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let request = format!(
        "GET / HTTP/1.1\r\nHost: {EXTERNAL_IP_PROVIDER}\r\nUser-Agent: NetEye/0.1\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("Failed sending HTTP request: {err}"))?;

    let mut raw_response = String::new();
    stream
        .take(EXTERNAL_IP_MAX_RESPONSE_BYTES)
        .read_to_string(&mut raw_response)
        .map_err(|err| format!("Failed reading HTTP response: {err}"))?;

    parse_http_plain_ip_response(&raw_response)
        .ok_or_else(|| "Provider returned an unexpected or non-IP response".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_latency_and_jitter_stats() {
        assert_eq!(compute_latency_and_jitter(&[]), (None, None));
        assert_eq!(compute_latency_and_jitter(&[10.0]), (Some(10.0), Some(0.0)));
        assert_eq!(
            compute_latency_and_jitter(&[10.0, 14.0, 12.0]),
            (Some(12.0), Some(3.0))
        );
    }

    #[test]
    fn invalid_probe_target_returns_unreachable() {
        let probe = probe_tcp_latency("not-a-socket-addr", "Invalid", 3, Duration::from_millis(50));
        assert!(!probe.reachable);
        assert_eq!(probe.latency_ms, None);
        assert_eq!(probe.jitter_ms, None);
        assert_eq!(probe.packet_loss_percent, 100.0);
    }
}
