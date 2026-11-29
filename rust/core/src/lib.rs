//! BastionOps core (Rust).
//!
//! Byte-compatible port of the C# `src/shared` core. Every on-disk format is
//! identical to the C# implementation, so files written by either can be read
//! and verified by the other:
//!
//! * telemetry `events-*.jsonl` with its SHA-256 hash chain (the JSON writer
//!   reproduces System.Text.Json's default escaping, number and date format);
//! * `incidents-*.jsonl`, `state/sensor-health.json`, `state/panic-lease.json`;
//! * the adaptive-memory snapshot and the audit log line format.
//!
//! `tests/golden.rs` checks all of this against vectors produced by the C#
//! code (`tools/GoldenVectors`).

pub mod adaptive;
pub mod diagnostics;
pub mod ids;
pub mod incident;
pub mod json;
pub mod jsonc;
pub mod lease;
pub mod logger;
pub mod paths;
pub mod process;
pub mod redact;
pub mod risk;
pub mod sensor;
pub mod telemetry;
pub mod text;
pub mod time;
