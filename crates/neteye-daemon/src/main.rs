use std::process::ExitCode;

use neteye_daemon::{DaemonConfig, collect_snapshot};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);

    match args.next().as_deref() {
        Some("--once-json") => {
            let snapshot = collect_snapshot();
            match serde_json::to_string_pretty(&snapshot) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("neteye-daemon: failed to serialize snapshot: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("--help" | "-h") => {
            println!("neteye-daemon {}", env!("CARGO_PKG_VERSION"));
            println!("Usage: neteye-daemon [--once-json | --help]");
            ExitCode::SUCCESS
        }
        Some(flag) => {
            eprintln!("neteye-daemon: unknown argument '{flag}'");
            eprintln!("Usage: neteye-daemon [--once-json | --help]");
            ExitCode::FAILURE
        }
        None => {
            let config = DaemonConfig::default();
            let snapshot = collect_snapshot();
            let overview = &snapshot.overview;

            println!("neteye-daemon v{} (Phase 0 standalone snapshot)", snapshot.version);
            println!("  socket (planned): {}", config.socket_path);
            println!("  host:             {} ({} {})", overview.hostname, overview.os_name, overview.os_arch);
            println!("  online:           {}", overview.online);
            println!(
                "  primary iface:    {}",
                overview.primary_interface.as_deref().unwrap_or("none")
            );
            println!(
                "  default gateway:  {}",
                overview.default_gateway.as_deref().unwrap_or("none")
            );
            println!(
                "  dns servers:      {}",
                if overview.dns_servers.is_empty() {
                    "none".to_string()
                } else {
                    overview.dns_servers.join(", ")
                }
            );
            println!(
                "  risk:             {:?} ({})",
                overview.overall_risk,
                overview.risk_reasons.join(", ")
            );
            println!("  interfaces:       {}", overview.interfaces.len());

            ExitCode::SUCCESS
        }
    }
}
