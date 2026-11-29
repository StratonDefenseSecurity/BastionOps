//! Host isolation with nftables. Safety properties:
//! - its own table (inet bastionops_isolation); nothing else is touched;
//! - the lease is written BEFORE traffic is blocked; the agent and
//!   bastionops-failsafe.timer remove the table once it is missing, unreadable
//!   or expired;
//! - never saved to /etc/nftables.conf: a reboot always ends an isolation;
//! - loopback and the configured management addresses stay reachable.

use crate::ruleset::{self, TABLE_FAMILY, TABLE_NAME};
use bastionops_core::lease::{self, Lease, LeaseState};
use bastionops_core::{logger, process, telemetry};
use std::time::Duration;

pub fn nft_path() -> Option<&'static str> {
    ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"].into_iter().find(|p| std::path::Path::new(p).exists())
}

/// An unknown state (timeout, failure to start nft) is never reported as clean.
pub fn is_active() -> bool {
    let Some(nft) = nft_path() else { return false };
    match process::run(nft, &["list", "table", TABLE_FAMILY, TABLE_NAME], Duration::from_secs(10)) {
        Ok(result) => result.timed_out || result.exit_code == 0,
        Err(_) => true,
    }
}

pub fn isolate(requested: Duration, allow: &[String]) -> Result<String, String> {
    let Some(nft) = nft_path() else {
        return Err("nftables (nft) no está instalado; no se puede aislar el equipo. Instale el paquete 'nftables'.".into());
    };

    let duration = lease::clamp(requested);
    let expires = bastionops_core::time::Timestamp::now().add_duration(duration);
    let lease = Lease::default();
    if let Err(e) = lease.write(expires, &crate::unix::user_name()) {
        return Err(format!("No se pudo escribir el plazo del aislamiento ({e}); no se bloqueó nada."));
    }

    let (rules, rejected) = ruleset::build(allow);
    // Replace atomically: delete a previous isolation table and create the
    // new one in a single nft transaction.
    let script = format!("{}{}", if is_active() { format!("delete table {TABLE_FAMILY} {TABLE_NAME}\n") } else { String::new() }, rules);
    let script_path = bastionops_core::paths::state_directory().join("isolation.nft");
    if let Err(e) = telemetry::write_private_file(&script_path, script.as_bytes()) {
        lease.delete();
        return Err(format!("No se pudo preparar la regla de aislamiento: {e}"));
    }

    let path_text = script_path.to_string_lossy().into_owned();
    match process::run(nft, &["-f", &path_text], Duration::from_secs(15)) {
        Ok(result) if result.success() => {}
        Ok(result) => {
            lease.delete();
            let message = format!("nft rechazó la regla de aislamiento: {}", result.stderr.trim());
            logger::error(&format!("ISOLATION_FAILED {message}"), "Isolation");
            return Err(message);
        }
        Err(e) => {
            lease.delete();
            let message = format!("nft no se pudo ejecutar: {e}");
            logger::error(&format!("ISOLATION_FAILED {message}"), "Isolation");
            return Err(message);
        }
    }

    let ignored = if rejected.is_empty() {
        String::new()
    } else {
        format!(" Direcciones ignoradas por inválidas: {}.", rejected.join(", "))
    };
    let local = expires.add_seconds(bastionops_core::time::local_offset_seconds(expires.unix_seconds()) as f64);
    logger::audit(&format!("ISOLATION_ACTIVATED expires_utc={} by={}", expires.to_o(), crate::unix::user_name()), "Isolation");
    Ok(format!("Equipo aislado hasta {} (vence solo).{ignored}", local_minutes(&local)))
}

fn local_minutes(local: &bastionops_core::time::Timestamp) -> String {
    // "yyyy-MM-dd HH:mm" from the "O" representation of the shifted value.
    let o = local.to_o();
    format!("{} {}", &o[..10], &o[11..16])
}

/// Removes the isolation table and the lease, then verifies the end state.
pub fn restore(reason: &str) -> bool {
    Lease::default().delete();
    let Some(nft) = nft_path() else { return true };
    if is_active() {
        let _ = process::run(nft, &["delete", "table", TABLE_FAMILY, TABLE_NAME], Duration::from_secs(10));
    }
    let clean = !is_active();
    logger::audit(&format!("ISOLATION_REMOVED reason={reason} clean={clean}"), "Isolation");
    clean
}

/// Timer (boot + every 15 min) and agent entry point: removes the isolation
/// unless a valid, unexpired lease exists.
pub fn enforce_lease(caller: &str) -> bool {
    let lease = Lease::default();
    let (state, expires) = lease.read();
    if state == LeaseState::Active {
        return true;
    }
    if !is_active() {
        if matches!(state, LeaseState::Expired | LeaseState::Invalid) {
            lease.delete();
        }
        return true;
    }
    let expires_text = expires.map(|e| e.to_o()).unwrap_or_else(|| "0001-01-01T00:00:00.0000000".into());
    logger::audit(&format!("ISOLATION_EXPIRED caller={caller} lease={state} expires_utc={expires_text}"), "Isolation");
    restore(&format!("{caller}-lease-{}", state.as_str().to_lowercase()))
}
