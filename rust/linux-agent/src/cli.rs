//! Command line: same commands, messages and exit codes as the C# agent.

use crate::config::{LinuxConfig, DEFAULT_PATH};
use bastionops_core::lease::{Lease, LeaseState};
use bastionops_core::{diagnostics, logger, paths, process, risk::BehavioralDetectionConfig, sensor, telemetry};
use std::time::Duration;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_NEEDS_ROOT: i32 = 4;

const USAGE: &str = "BastionOps para Linux

Uso: bastionops <comando> [opciones]

  status                    Estado del servicio, aislamiento, sensores e incidentes
  incidents [--hours N]     Incidentes de las últimas N horas (por defecto 24)
  integrity                 Verifica la cadena de integridad de la telemetría
  isolate [--hours N]       Aísla el equipo (por defecto 2 h, máximo 24 h; vence solo)
          [--allow IP]...   Direcciones que siguen accesibles (p. ej. el SOC)
  restore-network           Retira el aislamiento de BastionOps de inmediato
  network-failsafe          Retira aislamientos vencidos (lo usa el temporizador)
  service                   Ejecuta el agente (lo usa systemd)
  version                   Versión

Configuración: /etc/bastionops/config.json   Registros: /var/log/bastionops
Recuperación de emergencia (como root): bastionops restore-network
  o bien: nft delete table inet bastionops_isolation";

pub fn run(args: Vec<String>) -> i32 {
    let command = args.first().map(|a| a.to_lowercase()).unwrap_or_else(|| "help".into());
    let result = std::panic::catch_unwind(|| match command.as_str() {
        "service" => service(),
        "status" => status(),
        "incidents" => incidents(&args),
        "integrity" => integrity(),
        "isolate" => isolate(&args),
        "restore-network" => restore_network(),
        "network-failsafe" => network_failsafe(),
        "version" | "--version" | "-v" => {
            println!("bastionops {} linux-x64", env!("CARGO_PKG_VERSION"));
            EXIT_OK
        }
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            EXIT_OK
        }
        _ => {
            eprintln!("{USAGE}");
            EXIT_USAGE
        }
    });
    result.unwrap_or_else(|panic| {
        let detail = panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
        eprintln!("Error: {detail}");
        diagnostics::record(&format!("command {command}"), &detail);
        EXIT_ERROR
    })
}

fn require_root() -> bool {
    if crate::unix::is_root() {
        return true;
    }
    eprintln!("Este comando requiere root: use sudo.");
    false
}

/// Logger + configuration + telemetry, in the same order as the C# agent.
fn bootstrap(for_service: bool) -> LinuxConfig {
    logger::initialize(None, true);
    logger::set_console(for_service);
    let config = LinuxConfig::load(DEFAULT_PATH);
    let t = config.telemetry();
    telemetry::initialize(&paths::telemetry_directory(), t.enabled, t.max_file_size_mb, t.retention_days, t.durable_critical_writes);
    if for_service {
        let behavioral: BehavioralDetectionConfig = config.behavioral();
        logger::configure_behavioral_detection(&behavioral);
    }
    config
}

fn service() -> i32 {
    if !require_root() {
        return EXIT_NEEDS_ROOT;
    }
    diagnostics::install_panic_hook();
    let config = bootstrap(true);
    crate::unix::install_stop_handlers();
    crate::agent::run(&config)
}

fn status() -> i32 {
    let state = process::run("/usr/bin/systemctl", &["is-active", "bastionops.service"], Duration::from_secs(10))
        .map(|r| r.stdout.trim().to_string())
        .unwrap_or_else(|_| "desconocido".into());
    println!("Servicio:    {}", if state.is_empty() { "desconocido" } else { &state });

    let isolated = crate::isolation::is_active();
    let (lease, expires) = Lease::default().read();
    if isolated {
        let until = match (lease, expires) {
            (LeaseState::Active, Some(e)) => format!(", vence {} UTC", &e.to_o()[..16].replace('T', " ")),
            _ => String::new(),
        };
        println!("Red:         AISLADA (plazo: {lease}{until})");
    } else {
        println!("Red:         disponible");
    }

    if !crate::unix::is_root() {
        println!("(Ejecute con sudo para ver sensores e incidentes.)");
        return EXIT_OK;
    }
    bootstrap(false);
    println!("Sensores:    {}", sensor::snapshot().to_display_string());
    println!("Telemetría:  {}", telemetry::summarize(24.0 * 3600.0).to_display_string());
    EXIT_OK
}

fn read_number(args: &[String], name: &str, fallback: f64) -> f64 {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(fallback)
}

fn incidents(args: &[String]) -> i32 {
    if !require_root() {
        return EXIT_NEEDS_ROOT;
    }
    bootstrap(false);
    let hours = read_number(args, "--hours", 24.0);
    let incidents = telemetry::read_recent_incidents(hours * 3600.0);
    if incidents.is_empty() {
        println!("Sin incidentes en las últimas {} h.", bastionops_core::json::fixed(hours, 1).trim_end_matches(".0"));
    }
    for incident in incidents {
        println!("{}", incident.to_display_string());
    }
    EXIT_OK
}

fn integrity() -> i32 {
    if !require_root() {
        return EXIT_NEEDS_ROOT;
    }
    bootstrap(false);
    println!("{}", telemetry::verify_integrity().to_display_string());
    EXIT_OK
}

fn isolate(args: &[String]) -> i32 {
    if !require_root() {
        return EXIT_NEEDS_ROOT;
    }
    let config = bootstrap(false);
    let hours = read_number(args, "--hours", bastionops_core::lease::DEFAULT_DURATION.as_secs_f64() / 3600.0);
    let mut allow = config.allow_addresses();
    for window in args.windows(2) {
        if window[0] == "--allow" {
            allow.push(window[1].clone());
        }
    }
    match crate::isolation::isolate(Duration::from_secs_f64(hours * 3600.0), &allow) {
        Ok(message) => {
            println!("{message}");
            println!("Para retirarlo antes: sudo bastionops restore-network");
            EXIT_OK
        }
        Err(message) => {
            eprintln!("{message}");
            EXIT_ERROR
        }
    }
}

fn restore_network() -> i32 {
    if !require_root() {
        return EXIT_NEEDS_ROOT;
    }
    bootstrap(false);
    if crate::isolation::restore("operator-recovery") {
        println!("Red restaurada: no queda ningún bloqueo de BastionOps.");
        EXIT_OK
    } else {
        println!("No se pudo confirmar. Ejecute como root: nft delete table inet bastionops_isolation");
        EXIT_ERROR
    }
}

fn network_failsafe() -> i32 {
    if !require_root() {
        return EXIT_NEEDS_ROOT;
    }
    bootstrap(false);
    if crate::isolation::enforce_lease("failsafe-timer") {
        EXIT_OK
    } else {
        EXIT_ERROR
    }
}
