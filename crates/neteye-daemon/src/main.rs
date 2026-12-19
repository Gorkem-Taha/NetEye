use std::path::PathBuf;
use std::process::ExitCode;

use neteye_daemon::{
    DaemonConfig, collect_android_plan, collect_browser_plan, collect_daemon_ipc_status,
    collect_deep_inventory, collect_firewall_plan, collect_live_telemetry, collect_live_traffic,
    collect_privacy_plan, collect_security_report_markdown, collect_service_app_atlas,
    collect_snapshot, run_native_messaging_stdio, run_persistent_ipc_server,
};

fn print_json<T: serde::Serialize>(label: &str, value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("neteye-daemon: failed to serialize {label}: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "Usage: neteye-daemon [--serve [--socket <path>] | --status | --once-json | --inventory-json | --traffic-json | --telemetry-json | --report-md | --services-json | --firewall-plan | --privacy-plan | --android-plan | --browser-plan | --native-messaging | --help]"
    );
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);

    match args.next().as_deref() {
        Some("--serve") => {
            let mut socket_override: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                if arg == "--socket" {
                    match args.next() {
                        Some(path) if !path.trim().is_empty() => {
                            socket_override = Some(PathBuf::from(path));
                        }
                        _ => {
                            eprintln!("neteye-daemon: --socket requires a non-empty file path");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    eprintln!("neteye-daemon: unknown --serve option '{arg}'");
                    print_usage();
                    return ExitCode::FAILURE;
                }
            }

            match run_persistent_ipc_server(socket_override) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("neteye-daemon: server error: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("--status") => print_json("daemon status", &collect_daemon_ipc_status()),
        Some("--once-json") => print_json("snapshot", &collect_snapshot()),
        Some("--inventory-json") => print_json("deep inventory", &collect_deep_inventory()),
        Some("--traffic-json") => print_json("live traffic", &collect_live_traffic()),
        Some("--telemetry-json") => print_json("live telemetry", &collect_live_telemetry()),
        Some("--report-md") => {
            println!("{}", collect_security_report_markdown());
            ExitCode::SUCCESS
        }
        Some("--services-json") => print_json("service-app atlas", &collect_service_app_atlas()),
        Some("--firewall-plan") => print_json("firewall plan", &collect_firewall_plan()),
        Some("--privacy-plan") => print_json("privacy plan", &collect_privacy_plan()),
        Some("--android-plan") => print_json("android plan", &collect_android_plan()),
        Some("--browser-plan") => print_json("browser companion plan", &collect_browser_plan()),
        Some("--native-messaging") => match run_native_messaging_stdio() {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("neteye-daemon: native messaging error: {error}");
                ExitCode::FAILURE
            }
        },
        Some("--help" | "-h") => {
            println!("neteye-daemon {}", env!("CARGO_PKG_VERSION"));
            print_usage();
            ExitCode::SUCCESS
        }
        Some(flag) => {
            eprintln!("neteye-daemon: unknown argument '{flag}'");
            print_usage();
            ExitCode::FAILURE
        }
        None => {
            let config = DaemonConfig::default();
            let snapshot = collect_snapshot();
            let overview = &snapshot.overview;
            let ipc = collect_daemon_ipc_status();

            println!("neteye-daemon v{} (standalone snapshot)", snapshot.version);
            println!(
                "  ipc daemon:       {} ({})",
                if ipc.connected { "connected" } else { "offline" },
                if ipc.connected {
                    ipc.socket_path.as_str()
                } else {
                    config.socket_path.as_str()
                }
            );
            println!(
                "  host:             {} ({} {})",
                overview.hostname, overview.os_name, overview.os_arch
            );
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
