//! Port of the installer's `NetworkSafety`: finds and removes BastionOps
//! isolation rules. A rule is touched only when its name starts with
//! `BastionOps_` or `CDS_`, it blocks, and it covers every program, service
//! and remote address (i.e. it isolates the host).

use crate::installer_log;
use bastionops_core::lease::{Lease, LeaseState};
use bastionops_core::process;
use std::path::PathBuf;
use std::time::Duration;
use windows::core::Interface;
use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, INetFwRule, NetFwPolicy2, NET_FW_ACTION_BLOCK};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_DISPATCH};

pub const SERVICE_NAME: &str = "CDSDaemon";
const GLOBAL_BLOCK_RULE: &str = "CDS_Default_Block_Outbound";
const PANIC_RULES: [&str; 2] = ["BastionOps_Panic_Block_Inbound", "BastionOps_Panic_Block_Outbound"];
pub const KNOWN_ISOLATION_RULES: [&str; 4] = [
    "CDS_Default_Block_Outbound",
    "BastionOps_Panic_Block_Inbound",
    "BastionOps_Panic_Block_Outbound",
    // Created by the old Start-BastionOps.bat option 10 (no lease).
    "BastionOps_Panic_Block",
];

fn system_tool(name: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(name).to_string_lossy().into_owned()
}

fn approval_path() -> PathBuf {
    bastionops_core::paths::state_directory().join("global-outbound-block.approved")
}

pub fn is_administrator() -> bool {
    // SAFETY: plain Win32 call without arguments.
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

/// Every BastionOps isolation-shaped rule, through the Windows Firewall API.
fn enumerate_isolation_rules() -> windows::core::Result<Vec<String>> {
    // SAFETY: standard COM usage; every interface is released by Drop and
    // every VARIANT is cleared after use.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
        let rules = policy.Rules()?;
        let enumerator: IEnumVARIANT = rules._NewEnum()?.cast()?;
        let mut found = Vec::new();
        loop {
            let mut items = [VARIANT::default()];
            let mut fetched = 0u32;
            enumerator.Next(&mut items, &mut fetched).ok()?;
            if fetched == 0 {
                break;
            }
            let variant = &mut items[0];
            if variant.Anonymous.Anonymous.vt == VT_DISPATCH {
                let dispatch = &variant.Anonymous.Anonymous.Anonymous.pdispVal;
                if let Some(rule) = dispatch.as_ref().and_then(|d| d.cast::<INetFwRule>().ok()) {
                    let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
                    let lower = name.to_ascii_lowercase();
                    if lower.starts_with("bastionops_") || lower.starts_with("cds_") {
                        let blocks = rule.Action().map(|a| a == NET_FW_ACTION_BLOCK).unwrap_or(false);
                        let application = rule.ApplicationName().map(|b| b.to_string()).unwrap_or_default();
                        let service = rule.ServiceName().map(|b| b.to_string()).unwrap_or_default();
                        let remote = rule.RemoteAddresses().map(|b| b.to_string()).unwrap_or_default();
                        let covers_everything = application.trim().is_empty()
                            && service.trim().is_empty()
                            && (remote.trim().is_empty() || remote.trim() == "*");
                        if blocks && covers_everything && !found.iter().any(|f: &String| f.eq_ignore_ascii_case(&name)) {
                            found.push(name);
                        }
                    }
                }
            }
            let _ = VariantClear(variant);
        }
        Ok(found)
    }
}

/// Lists isolation rules. With `respect_authorizations`, a valid lease keeps
/// the panic rules and the approval marker keeps the global block.
pub fn find_isolation_rules(respect_authorizations: bool) -> Vec<String> {
    let mut found = match enumerate_isolation_rules() {
        Ok(names) => names,
        Err(e) => {
            installer_log::write(&format!("Firewall API enumeration unavailable, using known rule names: {e}"));
            KNOWN_ISOLATION_RULES.iter().filter(|n| rule_exists(n)).map(|n| n.to_string()).collect()
        }
    };
    if respect_authorizations {
        if Lease::default().read().0 == LeaseState::Active {
            found.retain(|n| !PANIC_RULES.iter().any(|p| p.eq_ignore_ascii_case(n)));
        }
        if approval_path().exists() {
            found.retain(|n| !n.eq_ignore_ascii_case(GLOBAL_BLOCK_RULE));
        }
    }
    found
}

/// `netsh show rule`; an unknown state is never reported as clean.
pub fn rule_exists(name: &str) -> bool {
    let rule = format!("name={name}");
    match process::run(&system_tool("netsh.exe"), &["advfirewall", "firewall", "show", "rule", &rule], Duration::from_secs(15)) {
        Ok(result) if !result.timed_out => {
            let output = result.combined().to_lowercase();
            result.exit_code == 0 && !output.contains("no rules match") && !output.contains("ninguna regla coincide")
        }
        _ => true,
    }
}

/// Deletes the rules and verifies each one is gone.
pub fn remove_rules(names: &[String], reason: &str) -> bool {
    let mut success = true;
    let mut seen: Vec<String> = Vec::new();
    for name in names {
        if seen.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            continue;
        }
        seen.push(name.clone());
        let rule = format!("name={name}");
        if let Err(e) = process::run(&system_tool("netsh.exe"), &["advfirewall", "firewall", "delete", "rule", &rule], Duration::from_secs(15)) {
            installer_log::write(&format!("netsh delete failed for {name}: {e}"));
        }
        let still_present = rule_exists(name);
        success &= !still_present;
        installer_log::write(&format!("NETWORK_RULE_REMOVAL rule={name} reason={reason} removed={}", !still_present));
    }
    success
}

fn delete_file(path: &std::path::Path) {
    if path.exists() {
        if let Err(e) = std::fs::remove_file(path) {
            installer_log::write(&format!("Could not delete {}: {e}", path.display()));
        }
    }
}

fn sc(args: &[&str]) {
    if let Err(e) = process::run(&system_tool("sc.exe"), args, Duration::from_secs(30)) {
        installer_log::write(&format!("sc.exe {} failed: {e}", args.join(" ")));
    }
}

/// Operator recovery: stop (optionally disable) the service so it cannot
/// re-create a rule, then remove every BastionOps isolation rule and the lease.
pub fn restore_connectivity(disable_service: bool) -> bool {
    installer_log::write(&format!("NETWORK_RECOVERY requested (rust failsafe, disable_service={disable_service})"));
    sc(&["stop", SERVICE_NAME]);
    if disable_service {
        sc(&["config", SERVICE_NAME, "start=", "disabled"]);
    }

    let mut rules = find_isolation_rules(false);
    rules.extend(KNOWN_ISOLATION_RULES.iter().filter(|n| rule_exists(n)).map(|n| n.to_string()));
    let removed = remove_rules(&rules, "operator-recovery");
    Lease::default().delete();
    delete_file(&approval_path());
    let clean = find_isolation_rules(false).is_empty();
    installer_log::write(&format!("NETWORK_RECOVERY completed removed={removed} clean={clean}"));
    removed && clean
}

/// Scheduled-task entry point: removes only unauthorized isolation.
pub fn run_failsafe() -> bool {
    let lease = Lease::default();
    let unauthorized = find_isolation_rules(true);
    if unauthorized.is_empty() {
        if matches!(lease.read().0, LeaseState::Expired | LeaseState::Invalid) {
            lease.delete();
        }
        return true;
    }
    installer_log::write(&format!("NETWORK_FAILSAFE unauthorized isolation detected: {}", unauthorized.join(", ")));
    let removed = remove_rules(&unauthorized, "failsafe-unauthorized-or-expired");
    if lease.read().0 != LeaseState::Active {
        lease.delete();
    }
    removed
}
