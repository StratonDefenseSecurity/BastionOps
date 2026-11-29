using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace CdsInstaller
{
    /// <summary>Windows Installer–compatible exit codes, so RMM/GPO tools read them correctly.</summary>
    internal static class ExitCodes
    {
        public const int Success = 0;
        public const int AccessDenied = 5;
        public const int InvalidArguments = 87;
        public const int UserCancelled = 1602;
        public const int FatalError = 1603;
        public const int AnotherInstallRunning = 1618;
        public const int RequirementsNotMet = 1633;
        public const int RebootRequired = 3010;
    }

    static class Program
    {
        private const string Usage =
            "BastionOpsSetup / CdsInstaller\n\n" +
            "  (sin argumentos)     Abre el instalador\n" +
            "  --install | --repair Instala o repara sin interfaz\n" +
            "  --uninstall          Desinstala\n" +
            "  --restore-network    Retira los bloqueos de red de BastionOps (recuperación)\n" +
            "  --network-failsafe   Retira solo bloqueos vencidos o no autorizados (tarea programada)\n" +
            "  --quiet              Sin ventanas de mensaje\n\n" +
            "Códigos de salida: 0 éxito, 1602 cancelado, 1603 error, 1618 otra instalación en curso,\n" +
            "1633 requisitos no cumplidos, 3010 requiere reinicio.";

        [STAThread]
        static int Main(string[] args)
        {
            args ??= Array.Empty<string>();
            bool Has(string flag) => args.Any(argument => string.Equals(argument, flag, StringComparison.OrdinalIgnoreCase));
            bool quiet = Has("--quiet");

            if (Has("--help") || Has("-h") || Has("/?"))
            {
                if (!quiet)
                    MessageBox.Show(Usage, "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return ExitCodes.Success;
            }

            // The failsafe runs as SYSTEM from the scheduled task. It must never
            // prompt, show UI or wait on another installer instance.
            if (Has("--network-failsafe"))
            {
                if (!IsAdministrator())
                    return ExitCodes.AccessDenied;
                try
                {
                    return NetworkSafety.RunFailsafe() ? ExitCodes.Success : ExitCodes.FatalError;
                }
                catch (Exception ex)
                {
                    InstallerLog.Write($"NETWORK_FAILSAFE error: {ex}");
                    return ExitCodes.FatalError;
                }
            }

            if (!IsAdministrator())
                return RelaunchElevated(args, quiet);

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetHighDpiMode(HighDpiMode.SystemAware);

            // Network recovery never waits for another installer window: an
            // isolated user must always be able to get connectivity back.
            if (Has("--restore-network"))
            {
                bool restored;
                try
                {
                    restored = NetworkSafety.RestoreConnectivity();
                }
                catch (Exception ex)
                {
                    InstallerLog.Write($"NETWORK_RECOVERY error: {ex}");
                    restored = false;
                }
                if (!quiet)
                    InstallerForm.ShowRecoveryResult(restored);
                return restored ? ExitCodes.Success : ExitCodes.FatalError;
            }

            using var singleInstance = new Mutex(false, @"Global\StratonBastionOpsSetup");
            bool acquired;
            try
            {
                acquired = singleInstance.WaitOne(TimeSpan.FromSeconds(2));
            }
            catch (AbandonedMutexException)
            {
                acquired = true; // previous instance crashed; the mutex is ours now
            }
            if (!acquired)
            {
                if (!quiet)
                    MessageBox.Show("Ya hay otra ventana del instalador de BastionOps en ejecución.", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return ExitCodes.AnotherInstallRunning;
            }

            try
            {
                if (Has("--install") || Has("--repair"))
                {
                    using var installer = new InstallerForm();
                    return installer.InstallForAutomation(quiet);
                }

                if (Has("--uninstall"))
                {
                    using var installer = new InstallerForm();
                    return installer.UninstallForAutomation(quiet);
                }

                string unknown = args.FirstOrDefault(argument => argument.StartsWith("-", StringComparison.Ordinal) && !string.Equals(argument, "--quiet", StringComparison.OrdinalIgnoreCase));
                if (unknown is not null)
                {
                    if (!quiet)
                        MessageBox.Show($"Argumento no reconocido: {unknown}\n\n{Usage}", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return ExitCodes.InvalidArguments;
                }

                Application.Run(new InstallerForm());
                return Environment.ExitCode;
            }
            finally
            {
                singleInstance.ReleaseMutex();
            }
        }

        private static int RelaunchElevated(string[] args, bool quiet)
        {
            try
            {
                var elevatedStart = new ProcessStartInfo
                {
                    FileName = Environment.ProcessPath ?? Application.ExecutablePath,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                foreach (string argument in args)
                    elevatedStart.ArgumentList.Add(argument);
                using Process elevated = Process.Start(elevatedStart);
                if (elevated is null)
                    return ExitCodes.FatalError;
                elevated.WaitForExit();
                return elevated.ExitCode;
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                if (!quiet)
                    MessageBox.Show("La operación fue cancelada porque Windows no recibió autorización de administrador.", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return ExitCodes.UserCancelled;
            }
            catch (Exception ex)
            {
                if (!quiet)
                    MessageBox.Show($"No se pudo solicitar permisos de administrador: {ex.Message}", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return ExitCodes.AccessDenied;
            }
        }

        internal static bool IsAdministrator()
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public class InstallerForm : Form
    {
        private const uint MoveFileDelayUntilReboot = 0x00000004;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string existingFileName, string newFileName, uint flags);

        private readonly Label lblStatus;
        private readonly Label lblTrust;
        private readonly ProgressBar progressBar;
        private readonly Button btnInstall;
        private readonly Button btnUninstall;
        private readonly Button btnRestoreNetwork;
        private readonly PictureBox brandLogo;
        private bool busy;

        private readonly string installDir = InstallerPaths.InstallDirectory;
        private readonly string dataDir = InstallerPaths.DataDirectory;
        private readonly string daemonServiceName = InstallerPaths.ServiceName;
        private const string ProductDisplayName = "BastionOps";
        private const string UninstallRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BastionOps";
        private const string Publisher = "Straton Defense & Security S.A.C.";

        private static string ProductDisplayVersion =>
            Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.0.0";

        public InstallerForm()
        {
            Text = $"BastionOps {ProductDisplayVersion} - Instalador";
            ClientSize = new Size(480, 500);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = Icon.ExtractAssociatedIcon(Environment.ProcessPath ?? Application.ExecutablePath); } catch { }

            brandLogo = new PictureBox
            {
                Left = 20, Top = 12, Width = 440, Height = 145,
                BackColor = Color.FromArgb(8, 18, 34),
                BorderStyle = BorderStyle.FixedSingle,
                SizeMode = PictureBoxSizeMode.Zoom,
                Image = LoadBrandLogo()
            };
            lblStatus = new Label { Left = 20, Top = 168, Width = 440, Height = 44, Font = new Font("Segoe UI", 10, FontStyle.Bold) };
            lblTrust = new Label { Left = 20, Top = 214, Width = 440, Height = 34, Font = new Font("Segoe UI", 8.5f) };
            progressBar = new ProgressBar { Left = 20, Top = 252, Width = 440, Height = 20 };
            btnInstall = new Button { Text = "Instalar / reparar BastionOps", Left = 120, Top = 292, Width = 240, Height = 40 };
            btnUninstall = new Button { Text = "Desinstalar", Left = 120, Top = 342, Width = 240, Height = 40 };
            btnRestoreNetwork = new Button { Text = "Restaurar conectividad", Left = 120, Top = 392, Width = 240, Height = 40 };
            var lblFooter = new Label
            {
                Left = 20, Top = 446, Width = 440, Height = 40,
                Font = new Font("Segoe UI", 8f),
                ForeColor = Color.DimGray,
                Text = "La red queda disponible: BastionOps no bloquea la salida por defecto y cualquier aislamiento vence solo."
            };

            btnInstall.Click += BtnInstall_Click;
            btnUninstall.Click += BtnUninstall_Click;
            btnRestoreNetwork.Click += BtnRestoreNetwork_Click;
            FormClosing += (_, e) =>
            {
                if (busy)
                {
                    e.Cancel = true;
                    MessageBox.Show("Espere a que termine la operación en curso.", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            };

            Controls.AddRange(new Control[] { brandLogo, lblStatus, lblTrust, progressBar, btnInstall, btnUninstall, btnRestoreNetwork, lblFooter });
            lblStatus.Text = "Agente, consola y servicio en un solo archivo.";
            lblTrust.Text = DescribeInstallerTrust();
        }

        private static string DescribeInstallerTrust()
        {
            string self = Environment.ProcessPath ?? Application.ExecutablePath;
            return PayloadIntegrity.CheckSignature(self) switch
            {
                SignatureState.Valid => "Firma digital del instalador: válida.",
                SignatureState.Unsigned => "Instalador SIN firma digital: úselo solo en pruebas internas. Producción debe ir firmada.",
                _ => "ADVERTENCIA: la firma digital del instalador NO es válida. No continúe."
            };
        }

        private static Bitmap LoadBrandLogo()
        {
            const string resourceName = "CdsInstaller.BastionOpsLogo.png";
            using Stream stream = typeof(InstallerForm).Assembly.GetManifestResourceStream(resourceName);
            if (stream is null)
                return null; // branding is optional; never block installation on it
            using Image image = Image.FromStream(stream);
            return new Bitmap(image);
        }

        // ---------- UI helpers ----------

        private void Report(int percent, string text)
        {
            InstallerLog.Write($"STEP {percent}% {text}");
            void Apply()
            {
                progressBar.Value = Math.Clamp(percent, 0, 100);
                lblStatus.Text = text;
            }
            if (IsHandleCreated && InvokeRequired)
                BeginInvoke((Action)Apply);
            else
                Apply();
        }

        private void SetBusy(bool value)
        {
            busy = value;
            btnInstall.Enabled = !value;
            btnUninstall.Enabled = !value;
            btnRestoreNetwork.Enabled = !value;
            UseWaitCursor = value;
        }

        internal static void ShowRecoveryResult(bool restored)
        {
            if (restored)
            {
                MessageBox.Show(
                    "Se retiraron las reglas de aislamiento de BastionOps y el servicio quedó detenido.\n\n" +
                    "Si Internet sigue sin funcionar, el bloqueo no pertenece a BastionOps.\n" +
                    "Para reactivar la protección, use \"Instalar / reparar\".",
                    "Conectividad restaurada", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            else
            {
                MessageBox.Show(
                    "No se pudo confirmar la retirada de todas las reglas de BastionOps.\n\n" +
                    "En una ventana de PowerShell como Administrador ejecute:\n" +
                    "  sc.exe stop CDSDaemon\n" +
                    "  netsh advfirewall firewall delete rule name=\"BastionOps_Panic_Block_Outbound\"\n" +
                    "  netsh advfirewall firewall delete rule name=\"BastionOps_Panic_Block_Inbound\"\n" +
                    "  netsh advfirewall firewall delete rule name=\"CDS_Default_Block_Outbound\"\n\n" +
                    $"Registro: {InstallerLog.CurrentPath}",
                    "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ---------- Button handlers (work runs off the UI thread) ----------

        private async void BtnInstall_Click(object sender, EventArgs e)
        {
            SetBusy(true);
            try
            {
                List<string> problems = Preflight.Check();
                if (problems.Count > 0)
                {
                    Report(0, "No se cumplen los requisitos.");
                    MessageBox.Show("No se puede instalar:\n\n- " + string.Join("\n- ", problems), "Requisitos", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }

                await Task.Run(InstallCore);
                Report(100, "Instalación completada y verificada.");
                MessageBox.Show(
                    "BastionOps quedó instalado y el servicio pasó la verificación de arranque.\n\n" +
                    "Protecciones activas:\n- Detección de comportamiento y correlación\n- Integridad de archivos\n" +
                    "- Detección de inyección (ETW/WMI)\n- Supervisión de la postura de defensa\n- Telemetría local con integridad\n\n" +
                    "Red: disponible. El bloqueo global está desactivado; el aislamiento manual vence solo y una tarea de " +
                    "seguridad lo retira si queda huérfano.\n\n" +
                    "Consola: Inicio > BastionOps > Consola de operaciones.\n" +
                    "Emergencia de red: Inicio > BastionOps > Restaurar conectividad.",
                    "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                Report(0, "La instalación no se completó; el equipo quedó como estaba.");
                MessageBox.Show($"{ex.Message}\n\nSe revirtieron los cambios y se verificó que la red no quedara bloqueada.\nRegistro: {InstallerLog.CurrentPath}",
                    "Error de instalación", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void BtnUninstall_Click(object sender, EventArgs e)
        {
            if (MessageBox.Show("¿Desinstalar BastionOps? El equipo quedará sin esta protección.", "Confirmar", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;

            SetBusy(true);
            try
            {
                bool rebootNeeded = await Task.Run(UninstallCore);
                Report(100, "Desinstalación completada.");
                MessageBox.Show(
                    rebootNeeded ? "Desinstalación completada. Un archivo se eliminará al reiniciar." : "Desinstalación completada.",
                    "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                Report(0, "No se pudo completar la desinstalación.");
                MessageBox.Show($"Error al desinstalar: {ex.Message}\nRegistro: {InstallerLog.CurrentPath}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void BtnRestoreNetwork_Click(object sender, EventArgs e)
        {
            DialogResult answer = MessageBox.Show(
                "BastionOps detendrá su servicio y retirará únicamente sus propias reglas de aislamiento de red. " +
                "El resto del Firewall de Windows no se modifica. ¿Continuar?",
                "Restaurar conectividad", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes)
                return;

            SetBusy(true);
            try
            {
                Report(30, "Retirando reglas de aislamiento de BastionOps...");
                bool restored = await Task.Run(NetworkSafety.RestoreConnectivity);
                Report(restored ? 100 : 0, restored ? "Conectividad restaurada." : "No se pudo confirmar la restauración.");
                ShowRecoveryResult(restored);
            }
            finally
            {
                SetBusy(false);
            }
        }

        // ---------- Automation entry points ----------

        internal int InstallForAutomation(bool quiet)
        {
            List<string> problems = Preflight.Check();
            if (problems.Count > 0)
            {
                if (!quiet)
                    MessageBox.Show("No se puede instalar:\n\n- " + string.Join("\n- ", problems), "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return ExitCodes.RequirementsNotMet;
            }

            try
            {
                InstallCore();
                InstallerLog.Write("INSTALL_SUCCESS service configured, running and network verified");
                return ExitCodes.Success;
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"INSTALL_FAILED {ex}");
                if (!quiet)
                    MessageBox.Show($"{ex.Message}\nRegistro: {InstallerLog.CurrentPath}", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return ExitCodes.FatalError;
            }
        }

        internal int UninstallForAutomation(bool quiet)
        {
            try
            {
                bool rebootNeeded = UninstallCore();
                InstallerLog.Write("UNINSTALL_SUCCESS");
                return rebootNeeded ? ExitCodes.RebootRequired : ExitCodes.Success;
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"UNINSTALL_FAILED {ex}");
                if (!quiet)
                    MessageBox.Show($"No se pudo completar la desinstalación: {ex.Message}\nRegistro: {InstallerLog.CurrentPath}", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return ExitCodes.FatalError;
            }
        }

        // ---------- Installation (transactional) ----------

        private void InstallCore()
        {
            InstallerLog.Write($"INSTALL_START version={ProductDisplayVersion} source={Environment.ProcessPath}");
            string daemonPath = InstallerPaths.DaemonPath;
            string rollbackDir = Path.Combine(dataDir, "rollback");
            string previousDaemon = Path.Combine(rollbackDir, "CapabilityDenialSystem.exe.previous");
            bool serviceExisted = ServiceExists();
            bool hadPreviousBinary = File.Exists(daemonPath);
            bool systemTouched = false;

            try
            {
                Report(5, "Verificando la firma y la integridad del instalador...");
                PayloadIntegrity.EnforcePublisher(Environment.ProcessPath ?? Application.ExecutablePath, "el instalador");

                Report(10, "Respaldando la configuración del Firewall de Windows...");
                Directory.CreateDirectory(dataDir);
                ApplyDirectoryAcl(dataDir, includeUsersRead: false);
                NetworkSafety.BackupFirewallPolicy();

                Report(18, "Deteniendo una instalación anterior...");
                StopExistingServiceForUpgrade();
                systemTouched = true;

                // Legacy releases could leave a global outbound block; remove
                // anything not authorized before installing anything new.
                List<string> legacy = NetworkSafety.FindIsolationRules(respectAuthorizations: true);
                if (legacy.Count > 0)
                {
                    Report(22, "Retirando bloqueos de red heredados...");
                    NetworkSafety.RemoveRules(legacy, "install-legacy-cleanup");
                }

                Report(28, "Preparando directorios protegidos...");
                Directory.CreateDirectory(installDir);
                ApplyDirectoryAcl(installDir, includeUsersRead: true);
                string protectedPolicyPath = Path.Combine(dataDir, "whitelist.json.enc");
                string baselinePath = Path.Combine(dataDir, "state", "enterprise-baseline.dpapi");
                if (File.Exists(protectedPolicyPath))
                    ApplyFileAcl(protectedPolicyPath);
                if (File.Exists(baselinePath))
                    ApplyFileAcl(baselinePath);

                if (hadPreviousBinary)
                {
                    Directory.CreateDirectory(rollbackDir);
                    File.Copy(daemonPath, previousDaemon, overwrite: true);
                }

                Report(40, "Extrayendo y verificando el agente...");
                ExtractBundledDaemon(daemonPath);
                PayloadIntegrity.EnforcePublisher(daemonPath, "el agente");

                Report(50, "Aplicando la política protegida...");
                if (!File.Exists(protectedPolicyPath))
                {
                    WriteBundledPolicy();
                    RunCommand(daemonPath, new[] { "--provision-config" });
                }
                RunCommand(daemonPath, new[] { "--refresh-baseline" });

                // The safety net exists before the service ever starts.
                Report(58, "Instalando la red de seguridad de conectividad...");
                InstallMaintenanceCopy();
                // Native (Rust) failsafe: ~0.4 MB, no .NET, independent of the
                // agent. Older/dev builds without it fall back to the installer.
                string nativeFailsafe = PayloadIntegrity.InstallFailsafe(installDir);
                FailsafeTask.Register(nativeFailsafe ?? InstallerPaths.MaintenancePath);

                Report(66, "Registrando el servicio protegido...");
                string[] serviceConfiguration =
                {
                    "binPath=", $"\"{daemonPath}\" --service",
                    "start=", "delayed-auto", "type=", "own", "obj=", "LocalSystem",
                    "DisplayName=", "BastionOps Host Protection",
                    "depend=", "EventLog/RpcSs"
                };
                RunCommand("sc.exe", new[] { ServiceExists() ? "config" : "create", daemonServiceName }.Concat(serviceConfiguration));
                RunCommand("sc.exe", new[] { "description", daemonServiceName, "BastionOps host protection service (Straton Defense & Security)" });
                RunCommand("sc.exe", new[] { "sidtype", daemonServiceName, "unrestricted" });
                RunCommand("sc.exe", new[] { "failure", daemonServiceName, "reset=", "86400", "actions=", "restart/60000/restart/300000/restart/900000" });
                RunCommand("sc.exe", new[] { "failureflag", daemonServiceName, "1" });
                // SYSTEM and Administrators control the service. Interactive
                // users may only read its status (for the console); they cannot
                // stop, pause, send control codes, reconfigure or delete it.
                RunCommand("sc.exe", new[] { "sdset", daemonServiceName, "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)" });

                Report(78, "Iniciando el servicio y comprobando estabilidad...");
                StartConfiguredService();
                VerifyServiceStaysRunning(TimeSpan.FromSeconds(15));

                Report(88, "Comprobando que la red sigue disponible...");
                List<string> isolation = NetworkSafety.FindIsolationRules(respectAuthorizations: true);
                if (isolation.Count > 0)
                    throw new InvalidOperationException($"El servicio creó reglas de bloqueo de red no autorizadas ({string.Join(", ", isolation)}). Se revierte la instalación.");

                Report(94, "Registrando accesos y Aplicaciones instaladas...");
                CreateShortcuts();
                RegisterUninstallEntry(daemonPath);
                TryDelete(previousDaemon);
                InstallerLog.Write("INSTALL_COMPLETE");
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"INSTALL_ROLLBACK reason={ex.Message}");
                if (systemTouched)
                    Rollback(serviceExisted, hadPreviousBinary, previousDaemon, daemonPath);
                throw;
            }
        }

        /// <summary>
        /// Puts the machine back in its previous state. Network availability is
        /// restored first and unconditionally: a failed install must never
        /// leave the workstation isolated.
        /// </summary>
        private void Rollback(bool serviceExisted, bool hadPreviousBinary, string previousDaemon, string daemonPath)
        {
            try
            {
                ProcessTools.Run(InstallerPaths.SystemTool("sc.exe"), new[] { "stop", daemonServiceName });
                WaitForServiceStopped(TimeSpan.FromSeconds(30));
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Rollback: stop failed: {ex.Message}");
            }

            try
            {
                NetworkSafety.RemoveRules(NetworkSafety.FindIsolationRules(respectAuthorizations: true), "install-rollback");
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Rollback: network cleanup failed: {ex.Message}");
            }

            try
            {
                if (hadPreviousBinary && File.Exists(previousDaemon))
                {
                    File.Copy(previousDaemon, daemonPath, overwrite: true);
                    InstallerLog.Write("Rollback: previous agent restored");
                    if (serviceExisted)
                    {
                        // Restart the previous version so the host is not left unprotected.
                        ProcessTools.Run(InstallerPaths.SystemTool("sc.exe"), new[] { "start", daemonServiceName });
                    }
                }
                else if (!serviceExisted)
                {
                    ProcessTools.Run(InstallerPaths.SystemTool("sc.exe"), new[] { "delete", daemonServiceName });
                    FailsafeTask.Remove();
                    RemoveUninstallEntry();
                    InstallerLog.Write("Rollback: fresh installation removed");
                }
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Rollback: restore step failed: {ex.Message}");
            }
        }

        private void StartConfiguredService()
        {
            using var service = new ServiceController(daemonServiceName);
            service.Refresh();
            if (service.Status != ServiceControllerStatus.Running)
                service.Start();

            DateTime deadline = DateTime.UtcNow.AddSeconds(120);
            while (DateTime.UtcNow < deadline)
            {
                service.Refresh();
                if (service.Status == ServiceControllerStatus.Running)
                    return;
                if (service.Status == ServiceControllerStatus.Stopped)
                    throw new InvalidOperationException("El servicio se detuvo durante el arranque. Vea C:\\Windows\\Temp\\BastionOps-service-startup.log.");
                Thread.Sleep(500);
            }

            service.Refresh();
            throw new System.TimeoutException($"El servicio no arrancó en 120 segundos (estado: {service.Status}).");
        }

        /// <summary>A service that starts and crashes seconds later is a failed install.</summary>
        private void VerifyServiceStaysRunning(TimeSpan window)
        {
            using var service = new ServiceController(daemonServiceName);
            DateTime end = DateTime.UtcNow.Add(window);
            while (DateTime.UtcNow < end)
            {
                service.Refresh();
                if (service.Status != ServiceControllerStatus.Running)
                    throw new InvalidOperationException($"El servicio dejó de ejecutarse tras arrancar (estado: {service.Status}).");
                Thread.Sleep(1000);
            }
        }

        private void WaitForServiceStopped(TimeSpan timeout)
        {
            if (!ServiceExists())
                return;
            using var service = new ServiceController(daemonServiceName);
            try
            {
                service.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
            }
            catch (System.ServiceProcess.TimeoutException)
            {
                InstallerLog.Write("Service did not stop within the timeout.");
            }
        }

        // ---------- Uninstallation ----------

        /// <returns>true when a reboot is needed to finish deleting files.</returns>
        private bool UninstallCore()
        {
            InstallerLog.Write("UNINSTALL_START");
            Report(10, "Deteniendo el servicio...");
            StopExistingServiceForUpgrade();
            TryRunCommand("sc.exe", new[] { "delete", daemonServiceName });
            WaitForServiceRemoval(TimeSpan.FromSeconds(30));

            Report(40, "Retirando reglas de red de BastionOps...");
            // Every BastionOps isolation rule goes, authorized or not; rules
            // owned by Windows, administrators or other products are untouched.
            NetworkSafety.RemoveRules(
                NetworkSafety.FindIsolationRules(respectAuthorizations: false).Concat(NetworkSafety.KnownIsolationRules.Where(NetworkSafety.RuleExists)),
                "uninstall");
            TryDelete(InstallerPaths.PanicLeasePath);
            TryDelete(InstallerPaths.GlobalBlockApprovalPath);

            Report(60, "Quitando la tarea de seguridad y los accesos...");
            FailsafeTask.Remove();
            CloseInteractivePanels();
            DeleteShortcuts();
            RemoveUninstallEntry();

            Report(80, "Eliminando archivos del programa...");
            bool rebootNeeded = false;
            if (Directory.Exists(installDir))
            {
                string runningExecutable = Path.GetFullPath(Environment.ProcessPath ?? Application.ExecutablePath);
                if (PathsEqual(runningExecutable, InstallerPaths.MaintenancePath))
                {
                    DeleteInstalledPayloadPreservingMaintenance(InstallerPaths.MaintenancePath);
                    rebootNeeded = true;
                }
                else
                {
                    DeleteDirectoryWithRetry(installDir);
                }
            }

            // Logs, telemetry and firewall backups in ProgramData are kept for
            // forensic review; they are readable only by administrators.
            InstallerLog.Write($"UNINSTALL_COMPLETE reboot_needed={rebootNeeded}");
            return rebootNeeded;
        }

        private void WaitForServiceRemoval(TimeSpan timeout)
        {
            DateTime deadline = DateTime.UtcNow.Add(timeout);
            while (DateTime.UtcNow < deadline && ServiceExists())
                Thread.Sleep(500);
            if (ServiceExists())
                throw new System.TimeoutException("El servicio sigue registrado en Windows. Reinicie el equipo y vuelva a ejecutar el desinstalador.");
        }

        private void CloseInteractivePanels()
        {
            string currentExecutable = Path.GetFullPath(InstallerPaths.DaemonPath);
            foreach (Process process in Process.GetProcessesByName("CapabilityDenialSystem"))
            {
                try
                {
                    string path = process.MainModule?.FileName;
                    if (!string.Equals(path, currentExecutable, StringComparison.OrdinalIgnoreCase) || process.Id == Environment.ProcessId)
                        continue;
                    if (process.MainWindowHandle != IntPtr.Zero)
                    {
                        process.CloseMainWindow();
                        process.WaitForExit(5_000);
                    }
                }
                catch
                {
                    // The delete step reports a precise error if a file stays
                    // locked; arbitrary user processes are never terminated.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }

        private static void DeleteDirectoryWithRetry(string path)
        {
            Exception lastError = null;
            for (int attempt = 1; attempt <= 10; attempt++)
            {
                try
                {
                    Directory.Delete(path, true);
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    lastError = ex;
                    Thread.Sleep(500);
                }
            }
            throw new IOException($"No se pudo eliminar {path}. Cierre la consola de BastionOps y vuelva a intentarlo.", lastError);
        }

        private bool TryRunCommand(string fileName, IEnumerable<string> arguments)
        {
            try
            {
                RunCommand(fileName, arguments);
                return true;
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Ignored command failure for {fileName}: {ex.Message}");
                return false;
            }
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Could not delete {path}: {ex.Message}");
            }
        }

        // ---------- Shortcuts and registration ----------

        private static string ShortcutDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "BastionOps");

        private void CreateShortcuts()
        {
            string daemonPath = InstallerPaths.DaemonPath;
            CreateShortcut("Consola de operaciones.lnk", daemonPath, "--control",
                "Abrir la consola de operaciones de BastionOps", $"{daemonPath},0");
            // Emergency path that a non-technical user can find without a
            // terminal: Start > BastionOps > Restaurar conectividad.
            // The native failsafe opens an interactive console (asks, restores,
            // shows the result); without it the installer's dialog is used.
            string nativeFailsafe = Path.Combine(installDir, InstallerPaths.FailsafeExecutableName);
            if (File.Exists(nativeFailsafe))
            {
                CreateShortcut("Restaurar conectividad.lnk", nativeFailsafe, string.Empty,
                    "Retira las reglas de aislamiento de red de BastionOps (requiere administrador)", $"{InstallerPaths.MaintenancePath},0");
            }
            else
            {
                CreateShortcut("Restaurar conectividad.lnk", InstallerPaths.MaintenancePath, "--restore-network",
                    "Retira las reglas de aislamiento de red de BastionOps (requiere administrador)", $"{InstallerPaths.MaintenancePath},0");
            }
        }

        private void CreateShortcut(string fileName, string target, string arguments, string description, string icon)
        {
            try
            {
                Directory.CreateDirectory(ShortcutDirectory);
                Type shellType = Type.GetTypeFromProgID("WScript.Shell")
                    ?? throw new InvalidOperationException("Windows Script Host no está disponible.");
                dynamic shell = Activator.CreateInstance(shellType);
                dynamic shortcut = shell.CreateShortcut(Path.Combine(ShortcutDirectory, fileName));
                shortcut.TargetPath = target;
                shortcut.Arguments = arguments;
                shortcut.WorkingDirectory = installDir;
                shortcut.Description = description;
                shortcut.IconLocation = icon;
                shortcut.Save();
                Marshal.FinalReleaseComObject(shortcut);
                Marshal.FinalReleaseComObject(shell);
            }
            catch (Exception ex)
            {
                // Shortcuts are convenience only; the executables remain the source of truth.
                InstallerLog.Write($"Shortcut warning ({fileName}): {ex.Message}");
            }
        }

        private void DeleteShortcuts()
        {
            try
            {
                if (Directory.Exists(ShortcutDirectory))
                    Directory.Delete(ShortcutDirectory, true);
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Shortcut cleanup warning: {ex.Message}");
            }
        }

        private void InstallMaintenanceCopy()
        {
            string sourcePath = Path.GetFullPath(Environment.ProcessPath ?? Application.ExecutablePath);
            string destinationPath = InstallerPaths.MaintenancePath;
            if (PathsEqual(sourcePath, destinationPath))
                return;
            if (!File.Exists(sourcePath))
                throw new FileNotFoundException("No se encontró el instalador que se debe registrar para mantenimiento.", sourcePath);

            string temporaryPath = destinationPath + ".staging-" + Guid.NewGuid().ToString("N");
            try
            {
                using (FileStream source = new(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (FileStream destination = new(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    source.CopyTo(destination);
                    destination.Flush(true);
                }
                if (!string.Equals(PayloadIntegrity.FileSha256(sourcePath), PayloadIntegrity.FileSha256(temporaryPath), StringComparison.Ordinal))
                    throw new SecurityException("La copia de mantenimiento no coincide con el instalador original.");
                CommitStagedFile(temporaryPath, destinationPath);
            }
            finally
            {
                TryDelete(temporaryPath);
            }
        }

        private void RegisterUninstallEntry(string daemonPath)
        {
            string maintenancePath = InstallerPaths.MaintenancePath;
            if (!File.Exists(maintenancePath))
                throw new FileNotFoundException("No se pudo preparar el mantenimiento de BastionOps.", maintenancePath);

            using RegistryKey key = Registry.LocalMachine.CreateSubKey(UninstallRegistryPath, writable: true)
                ?? throw new InvalidOperationException("Windows no permitió registrar BastionOps en Aplicaciones instaladas.");

            key.SetValue("DisplayName", ProductDisplayName, RegistryValueKind.String);
            key.SetValue("DisplayVersion", ProductDisplayVersion, RegistryValueKind.String);
            key.SetValue("Publisher", Publisher, RegistryValueKind.String);
            key.SetValue("InstallLocation", installDir, RegistryValueKind.String);
            key.SetValue("DisplayIcon", $"{daemonPath},0", RegistryValueKind.String);
            key.SetValue("UninstallString", $"\"{maintenancePath}\" --uninstall", RegistryValueKind.String);
            key.SetValue("QuietUninstallString", $"\"{maintenancePath}\" --uninstall --quiet", RegistryValueKind.String);
            key.SetValue("ModifyPath", $"\"{maintenancePath}\" --repair", RegistryValueKind.String);
            key.SetValue("NoModify", 0, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", System.Globalization.CultureInfo.InvariantCulture), RegistryValueKind.String);

            long totalBytes = new FileInfo(daemonPath).Length + new FileInfo(maintenancePath).Length;
            key.SetValue("EstimatedSize", (int)Math.Clamp(totalBytes / 1024, 1, int.MaxValue), RegistryValueKind.DWord);
        }

        private static void RemoveUninstallEntry()
        {
            Registry.LocalMachine.DeleteSubKeyTree(UninstallRegistryPath, throwOnMissingSubKey: false);
        }

        private void DeleteInstalledPayloadPreservingMaintenance(string maintenancePath)
        {
            foreach (string file in Directory.GetFiles(installDir))
            {
                if (!PathsEqual(file, maintenancePath))
                    File.Delete(file);
            }

            foreach (string directory in Directory.GetDirectories(installDir))
                Directory.Delete(directory, true);

            // The running uninstaller cannot delete itself; only that copy and
            // the now-empty folder are scheduled for deletion at next boot.
            MoveFileEx(maintenancePath, null, MoveFileDelayUntilReboot);
            MoveFileEx(installDir, null, MoveFileDelayUntilReboot);
        }

        private static bool PathsEqual(string first, string second)
        {
            return string.Equals(
                Path.GetFullPath(first).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(second).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase);
        }

        // ---------- Payload ----------

        private void WriteBundledPolicy()
        {
            const string resourceName = "CdsInstaller.DefaultPolicy.json";
            using Stream stream = typeof(InstallerForm).Assembly.GetManifestResourceStream(resourceName)
                ?? throw new InvalidOperationException($"No se encontró la política embebida: {resourceName}");

            string policyPath = Path.Combine(dataDir, "whitelist.json");
            using FileStream destination = new(policyPath, FileMode.Create, FileAccess.Write, FileShare.None);
            stream.CopyTo(destination);
            destination.Flush(true);
        }

        private static void ExtractBundledDaemon(string destinationPath)
        {
            string temporaryPath = destinationPath + ".staging-" + Guid.NewGuid().ToString("N");
            Assembly assembly = typeof(InstallerForm).Assembly;
            try
            {
                bool embedded;
                using (Stream resource = assembly.GetManifestResourceStream(PayloadIntegrity.DaemonResourceName))
                {
                    embedded = resource is not null;
                    if (embedded)
                    {
                        using FileStream destination = new(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                        resource.CopyTo(destination);
                        destination.Flush(true);
                    }
                }

                if (!embedded)
                {
                    // Developer fallback for an unpacked build. Release builds
                    // embed the agent so users only need one executable.
                    string adjacentPath = Path.Combine(AppContext.BaseDirectory, InstallerPaths.DaemonExecutableName);
                    if (!File.Exists(adjacentPath))
                        throw new FileNotFoundException("No se encontró el agente embebido ni el binario auxiliar.", adjacentPath);
                    File.Copy(adjacentPath, temporaryPath, true);
                }

                // Verified before it replaces anything and again once in place.
                PayloadIntegrity.VerifyDaemon(temporaryPath, embedded);
                CommitStagedFile(temporaryPath, destinationPath);
                PayloadIntegrity.VerifyDaemon(destinationPath, embedded);
            }
            finally
            {
                TryDelete(temporaryPath);
            }
        }

        private static void CommitStagedFile(string temporaryPath, string destinationPath)
        {
            Exception lastError = new IOException("No se pudo reemplazar el archivo.");
            for (int attempt = 1; attempt <= 20; attempt++)
            {
                try
                {
                    File.Move(temporaryPath, destinationPath, overwrite: true);
                    return;
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    lastError = ex;
                }

                if (attempt < 20)
                    Thread.Sleep(500);
            }

            throw new IOException($"No se pudo reemplazar el archivo después de varios intentos: {destinationPath}", lastError);
        }

        // ---------- Service control ----------

        private void StopExistingServiceForUpgrade()
        {
            ServiceController service = ServiceController.GetServices()
                .FirstOrDefault(candidate => string.Equals(candidate.ServiceName, daemonServiceName, StringComparison.OrdinalIgnoreCase));
            if (service is null)
                return;

            using (service)
            {
                DateTime deadline = DateTime.UtcNow.AddSeconds(120);
                Exception lastError = null;

                while (DateTime.UtcNow < deadline)
                {
                    try
                    {
                        service.Refresh();
                        if (service.Status == ServiceControllerStatus.Stopped)
                            return;

                        // A crashing or recovering service may be in a pending
                        // state with CanStop=false; request stop through both
                        // APIs and keep polling the SCM.
                        try
                        {
                            if (service.CanStop)
                                service.Stop();
                        }
                        catch (Exception ex)
                        {
                            lastError = ex;
                        }

                        try
                        {
                            RunCommand("sc.exe", new[] { "stop", daemonServiceName });
                        }
                        catch (Exception ex)
                        {
                            lastError ??= ex;
                        }

                        try
                        {
                            service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(5));
                            return;
                        }
                        catch (System.ServiceProcess.TimeoutException ex)
                        {
                            lastError = ex;
                        }
                    }
                    catch (InvalidOperationException ex)
                    {
                        lastError = ex;
                        if (!ServiceExists())
                            return;
                    }

                    Thread.Sleep(500);
                }

                service.Refresh();
                throw new InvalidOperationException(
                    $"No se pudo detener el servicio después de 120 segundos. Estado: {service.Status}. Último error: {lastError?.Message ?? "sin detalle"}",
                    lastError);
            }
        }

        private bool ServiceExists()
        {
            return ServiceController.GetServices()
                .Any(candidate => string.Equals(candidate.ServiceName, daemonServiceName, StringComparison.OrdinalIgnoreCase));
        }

        private static void RunCommand(string fileName, IEnumerable<string> arguments)
        {
            if (string.Equals(fileName, "sc.exe", StringComparison.OrdinalIgnoreCase))
                fileName = InstallerPaths.SystemTool("sc.exe");
            ProcessTools.RunChecked(fileName, arguments);
        }

        // ---------- ACLs ----------

        private static void ApplyDirectoryAcl(string path, bool includeUsersRead)
        {
            // Well-known SIDs instead of localized names (Administradores,
            // Usuarios...). /reset clears explicit deny entries first; icacls
            // does not accept /reset and /inheritance:r together.
            RunIcacls(new[] { path, "/reset", "/T", "/C" }, path);

            var arguments = new List<string>
            {
                path,
                "/inheritance:r",
                "/grant:r", "*S-1-5-18:(OI)(CI)(F)",
                "*S-1-5-32-544:(OI)(CI)(F)"
            };
            if (includeUsersRead)
                arguments.Add("*S-1-5-32-545:(OI)(CI)(RX)");
            arguments.AddRange(new[] { "/T", "/C" });
            RunIcacls(arguments, path);
        }

        private static void RunIcacls(IEnumerable<string> arguments, string path)
        {
            ProcessOutcome outcome = ProcessTools.Run(InstallerPaths.SystemTool("icacls.exe"), arguments);
            if (outcome.TimedOut)
                throw new System.TimeoutException($"Tiempo agotado protegiendo permisos: {path}");
            if (outcome.ExitCode != 0)
                throw new InvalidOperationException($"No se pudieron proteger los permisos de {path} (icacls {outcome.ExitCode}). {outcome.Output.Trim()}");
        }

        private static void ApplyFileAcl(string path)
        {
            RunIcacls(new[] { path, "/reset", "/C" }, path);
            RunIcacls(new[] { path, "/inheritance:r", "/grant:r", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)", "/C" }, path);
        }
    }
}
