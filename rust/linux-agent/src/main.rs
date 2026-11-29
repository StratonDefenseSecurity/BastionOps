//! `bastionops` — BastionOps agent for Linux (Rust port of the C# agent).
//! Same commands, paths, files and exit codes as the C# 2.3 agent.

// Pure modules: compiled (and unit-tested) on every platform.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod authparse;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod config;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod netparse;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod ruleset;

#[cfg(target_os = "linux")]
mod agent;
#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod isolation;
#[cfg(target_os = "linux")]
mod monitors;
#[cfg(target_os = "linux")]
mod process_monitor;
#[cfg(target_os = "linux")]
mod unix;

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(cli::run(std::env::args().skip(1).collect()));
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Este binario es para Linux. En Windows use BastionOps-Setup.exe.");
    std::process::exit(2);
}
