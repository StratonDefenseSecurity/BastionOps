//! bastionops-failsafe.exe — BastionOps network failsafe for Windows.
//!
//! * `--network-failsafe` (scheduled task, SYSTEM, at boot + every 15 min):
//!   removes BastionOps isolation rules that have no valid lease/approval.
//! * `--restore-network [--disable-service]`: operator recovery; removes every
//!   BastionOps isolation rule.
//! * no arguments (double-click): interactive recovery.
//!
//! It only ever deletes BastionOps rules that block all traffic. It never
//! adds rules and never touches Windows, administrator or third-party rules.
//! It does not depend on .NET, the agent or the installer.

#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod installer_log;

#[cfg_attr(not(windows), allow(dead_code))]
const EXIT_OK: i32 = 0;
#[cfg_attr(not(windows), allow(dead_code))]
const EXIT_ACCESS_DENIED: i32 = 5;
const EXIT_INVALID_ARGUMENTS: i32 = 87;
#[cfg_attr(not(windows), allow(dead_code))]
const EXIT_CANCELLED: i32 = 1602;
#[cfg_attr(not(windows), allow(dead_code))]
const EXIT_FAILED: i32 = 1603;

#[cfg_attr(not(windows), allow(dead_code))]
const USAGE: &str = "BastionOps - red de seguridad y recuperación de red

  (sin argumentos)                    Recuperación interactiva (doble clic)
  --restore-network [--disable-service]
                                      Quita todas las reglas de aislamiento de BastionOps
                                      y detiene el servicio (opcional: lo desactiva)
  --network-failsafe                  Quita solo aislamientos vencidos o no autorizados
                                      (lo ejecuta la tarea programada)
  --quiet                             Sin mensajes en pantalla

Nunca toca reglas de Windows, de administradores ni de otros programas.
Códigos: 0 éxito, 5 sin permisos, 87 argumento inválido, 1602 cancelado, 1603 error.";

fn main() {
    std::process::exit(run());
}

#[cfg(not(windows))]
fn run() -> i32 {
    eprintln!("bastionops-failsafe es solo para Windows.");
    EXIT_INVALID_ARGUMENTS
}

#[cfg(windows)]
fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a.eq_ignore_ascii_case(flag));
    let quiet = has("--quiet");
    let say = |text: &str| {
        if !quiet {
            println!("{text}");
        }
    };

    if has("--help") || has("-h") || has("/?") {
        println!("{USAGE}");
        return EXIT_OK;
    }
    if let Some(unknown) = args.iter().find(|a| {
        !["--network-failsafe", "--restore-network", "--disable-service", "--quiet"].iter().any(|k| a.eq_ignore_ascii_case(k))
    }) {
        eprintln!("Argumento no reconocido: {unknown}\n\n{USAGE}");
        return EXIT_INVALID_ARGUMENTS;
    }
    if !firewall::is_administrator() {
        eprintln!("Se requieren permisos de administrador.");
        return EXIT_ACCESS_DENIED;
    }

    if has("--network-failsafe") {
        return match std::panic::catch_unwind(firewall::run_failsafe) {
            Ok(true) => EXIT_OK,
            Ok(false) => EXIT_FAILED,
            Err(_) => {
                installer_log::write("NETWORK_FAILSAFE panic");
                EXIT_FAILED
            }
        };
    }

    let interactive = args.is_empty();
    if interactive {
        println!("BastionOps - Restaurar conectividad\n");
        println!("Se detendrá el servicio de BastionOps (y se desactivará para que no vuelva a");
        println!("arrancar solo) y se quitarán únicamente sus reglas de aislamiento de red.");
        println!("El resto del Firewall de Windows no se modifica.\n");
        print!("¿Continuar? (S/N): ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !matches!(answer.trim().to_lowercase().as_str(), "s" | "si" | "sí" | "y" | "yes") {
            println!("Cancelado. No se cambió nada.");
            pause();
            return EXIT_CANCELLED;
        }
    }

    let disable_service = interactive || has("--disable-service");
    let restored = std::panic::catch_unwind(|| firewall::restore_connectivity(disable_service)).unwrap_or(false);
    if restored {
        say("LISTO: no queda ningún bloqueo de BastionOps.");
        if disable_service {
            say("El servicio quedó DESACTIVADO. Para reactivarlo: \"C:\\Program Files\\BastionOps\\BastionOpsSetup.exe\" --repair");
        } else {
            say("El servicio quedó detenido; se reanudará al reiniciar o con --repair.");
        }
        say("Si sigue sin Internet, el bloqueo no es de BastionOps: reinicie el equipo.");
    } else {
        say("No se pudo confirmar que se quitaron todas las reglas de BastionOps.");
        say("Reinicie en Modo seguro con funciones de red y vuelva a ejecutar este programa.");
        say(&format!("Registro: {}", installer_log::path().display()));
    }
    if interactive {
        pause();
    }
    if restored {
        EXIT_OK
    } else {
        EXIT_FAILED
    }
}

#[cfg(windows)]
fn pause() {
    print!("\nPresione Enter para cerrar...");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}
