using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace CapabilityDenialSystem
{
    /// <summary>
    /// Non-privileged operator console. It is deliberately not part of the
    /// protection lifetime: closing this window never stops BastionOps.
    /// Privileged actions are allow-listed and executed in a short-lived UAC
    /// helper process (ControlPanelActions).
    /// </summary>
    public sealed class CdsTrayApp : ApplicationContext
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        private readonly NotifyIcon _trayIcon;
        private readonly CdsDashboardForm _dashboard;

        public CdsTrayApp()
        {
            _dashboard = new CdsDashboardForm();
            _trayIcon = new NotifyIcon
            {
                Text = "BastionOps - abrir consola",
                Icon = CreateShieldIcon(),
                Visible = true,
                ContextMenuStrip = BuildMenu()
            };
            _trayIcon.DoubleClick += (_, _) => ShowDashboard();
            _dashboard.Show();
        }

        private ContextMenuStrip BuildMenu()
        {
            var menu = new ContextMenuStrip();
            var open = new ToolStripMenuItem("Abrir consola de operaciones");
            open.Click += (_, _) => ShowDashboard();
            var refresh = new ToolStripMenuItem("Actualizar estado");
            refresh.Click += async (_, _) => await _dashboard.RefreshAsync();
            var exit = new ToolStripMenuItem("Cerrar interfaz (no detiene protección)");
            exit.Click += (_, _) => ExitApplication();
            menu.Items.Add(open);
            menu.Items.Add(refresh);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(exit);
            return menu;
        }

        private void ShowDashboard()
        {
            if (!_dashboard.Visible)
                _dashboard.Show();
            _dashboard.WindowState = FormWindowState.Normal;
            _dashboard.BringToFront();
            _dashboard.Activate();
        }

        private void ExitApplication()
        {
            _dashboard.AllowClose = true;
            _dashboard.Close();
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            ExitThread();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _dashboard.AllowClose = true;
                _dashboard.Dispose();
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
            }
            base.Dispose(disposing);
        }

        private static Icon CreateShieldIcon()
        {
            try
            {
                string executablePath = Environment.ProcessPath ?? string.Empty;
                if (File.Exists(executablePath))
                {
                    using Icon executableIcon = Icon.ExtractAssociatedIcon(executablePath);
                    if (executableIcon != null)
                        return (Icon)executableIcon.Clone();
                }
            }
            catch
            {
                // Fall back to the deterministic vector shield below if the
                // published executable icon cannot be extracted.
            }

            using var bitmap = new Bitmap(32, 32);
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                graphics.Clear(Color.Transparent);
                using var shield = new SolidBrush(Color.FromArgb(18, 92, 82));
                using var border = new Pen(Color.FromArgb(104, 232, 191), 2);
                using var check = new Pen(Color.White, 3);
                Point[] polygon =
                {
                    new(16, 2), new(29, 7), new(27, 20), new(16, 30),
                    new(5, 20), new(3, 7)
                };
                graphics.FillPolygon(shield, polygon);
                graphics.DrawPolygon(border, polygon);
                graphics.DrawLines(check, new[] { new Point(10, 16), new Point(14, 21), new Point(23, 11) });
            }

            IntPtr handle = bitmap.GetHicon();
            try
            {
                using Icon temporary = Icon.FromHandle(handle);
                return (Icon)temporary.Clone();
            }
            finally
            {
                DestroyIcon(handle);
            }
        }
    }

    internal sealed class CdsDashboardForm : Form
    {
        private readonly Label _serviceValue = CreateValueLabel();
        private readonly Label _sensorValue = CreateValueLabel();
        private readonly Label _integrityValue = CreateValueLabel();
        private readonly Label _incidentValue = CreateValueLabel();
        private readonly Label _lastRefreshValue = new();
        private readonly Label _postureLabel = new();
        private readonly Label _accessLabel = new();
        private readonly DataGridView _incidentGrid = CreateIncidentGrid();
        private readonly DataGridView _sensorGrid = CreateSensorGrid();
        private readonly RichTextBox _telemetryDetails = CreateDetailsBox();
        private readonly RichTextBox _auditDetails = CreateDetailsBox();
        private readonly Button _refreshButton = new();
        private readonly Button _startButton = new();
        private readonly Button _stopButton = new();
        private readonly Button _restartButton = new();
        private readonly Button _panicButton = new();
        private readonly Button _clearPanicButton = new();
        private readonly System.Windows.Forms.Timer _refreshTimer = new() { Interval = 10_000 };
        private int _refreshInProgress;
        private bool _allowClose;

        public bool AllowClose
        {
            get => _allowClose;
            set => _allowClose = value;
        }

        public CdsDashboardForm()
        {
            Text = "BastionOps | Consola de operaciones";
            StartPosition = FormStartPosition.CenterScreen;
            MinimumSize = new Size(1_000, 650);
            Size = new Size(1_280, 820);
            BackColor = Color.FromArgb(15, 23, 32);
            ForeColor = Color.FromArgb(229, 238, 245);
            Font = new Font("Segoe UI", 9F);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormClosing += OnFormClosing;
            _refreshTimer.Tick += async (_, _) => await RefreshAsync();
            BuildLayout();
            Shown += async (_, _) => await RefreshAsync();
        }

        private void BuildLayout()
        {
            var root = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 1,
                RowCount = 3,
                BackColor = BackColor,
                Padding = new Padding(18)
            };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 72));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 116));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            Controls.Add(root);
            root.Controls.Add(BuildHeader(), 0, 0);
            root.Controls.Add(BuildCards(), 0, 1);
            root.Controls.Add(BuildTabs(), 0, 2);
        }

        private Control BuildHeader()
        {
            var header = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 3,
                BackColor = Color.FromArgb(21, 35, 47),
                Padding = new Padding(18, 10, 12, 10)
            };
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 230));
            header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 115));

            var title = new Label
            {
                Text = "BASTIONOPS  /  CONSOLA DE OPERACIONES",
                AutoSize = true,
                Font = new Font("Segoe UI Semibold", 15F),
                ForeColor = Color.FromArgb(126, 245, 203),
                Anchor = AnchorStyles.Left
            };
            var subtitle = new Label
            {
                Text = "Visibilidad local · respuesta controlada · protección independiente de la UI",
                AutoSize = true,
                ForeColor = Color.FromArgb(168, 189, 204),
                Anchor = AnchorStyles.Left
            };
            var titleBox = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
            titleBox.Controls.Add(title);
            titleBox.Controls.Add(subtitle);
            header.Controls.Add(titleBox, 0, 0);

            _lastRefreshValue.Text = "Sin actualizar";
            _lastRefreshValue.TextAlign = ContentAlignment.MiddleRight;
            _lastRefreshValue.ForeColor = Color.FromArgb(168, 189, 204);
            _lastRefreshValue.Dock = DockStyle.Fill;
            header.Controls.Add(_lastRefreshValue, 1, 0);

            _refreshButton.Text = "Actualizar";
            StyleButton(_refreshButton, false);
            _refreshButton.Click += async (_, _) => await RefreshAsync();
            header.Controls.Add(_refreshButton, 2, 0);
            return header;
        }

        private Control BuildCards()
        {
            var cards = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 4,
                RowCount = 1,
                Padding = new Padding(0, 12, 0, 0)
            };
            for (int i = 0; i < cards.ColumnCount; i++)
                cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25));
            cards.Controls.Add(CreateCard("SERVICIO", _serviceValue, Color.FromArgb(91, 188, 228)), 0, 0);
            cards.Controls.Add(CreateCard("SENSORES", _sensorValue, Color.FromArgb(126, 245, 203)), 1, 0);
            cards.Controls.Add(CreateCard("INTEGRIDAD", _integrityValue, Color.FromArgb(231, 194, 91)), 2, 0);
            cards.Controls.Add(CreateCard("INCIDENTES · 24 H", _incidentValue, Color.FromArgb(236, 126, 126)), 3, 0);
            return cards;
        }

        private Control BuildTabs()
        {
            var tabs = new TabControl { Dock = DockStyle.Fill };
            tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            tabs.ItemSize = new Size(150, 32);
            tabs.SizeMode = TabSizeMode.Fixed;
            tabs.DrawItem += (_, e) =>
            {
                using var brush = new SolidBrush(e.Index == tabs.SelectedIndex ? Color.FromArgb(126, 245, 203) : Color.FromArgb(168, 189, 204));
                e.Graphics.DrawString(tabs.TabPages[e.Index].Text, Font, brush, e.Bounds.Left + 14, e.Bounds.Top + 8);
            };

            var overview = new TabPage("Resumen") { BackColor = BackColor, ForeColor = ForeColor, Padding = new Padding(12) };
            overview.Controls.Add(BuildOverview());
            var incidents = new TabPage("Incidentes") { BackColor = BackColor, ForeColor = ForeColor, Padding = new Padding(12) };
            incidents.Controls.Add(BuildIncidents());
            var telemetry = new TabPage("Telemetría e integridad") { BackColor = BackColor, ForeColor = ForeColor, Padding = new Padding(12) };
            telemetry.Controls.Add(_telemetryDetails);
            var audit = new TabPage("Auditoría") { BackColor = BackColor, ForeColor = ForeColor, Padding = new Padding(12) };
            audit.Controls.Add(BuildAudit());
            tabs.TabPages.AddRange(new[] { overview, incidents, telemetry, audit });
            return tabs;
        }

        private Control BuildOverview()
        {
            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Vertical, SplitterDistance = 690, BackColor = BackColor };
            var left = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1, Padding = new Padding(0, 0, 12, 0) };
            left.RowStyles.Add(new RowStyle(SizeType.Absolute, 60));
            left.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            left.RowStyles.Add(new RowStyle(SizeType.Absolute, 72));
            _postureLabel.Text = "Postura: esperando lectura del servicio";
            _postureLabel.Font = new Font("Segoe UI Semibold", 12F);
            _postureLabel.ForeColor = Color.FromArgb(231, 194, 91);
            _postureLabel.Dock = DockStyle.Fill;
            _postureLabel.Padding = new Padding(8);
            left.Controls.Add(_postureLabel, 0, 0);
            left.Controls.Add(_sensorGrid, 0, 1);
            _accessLabel.Text = "La protección no depende de esta consola. Las acciones administrativas muestran UAC.";
            _accessLabel.ForeColor = Color.FromArgb(168, 189, 204);
            _accessLabel.Dock = DockStyle.Fill;
            _accessLabel.Padding = new Padding(8, 14, 8, 0);
            left.Controls.Add(_accessLabel, 0, 2);
            split.Panel1.Controls.Add(left);
            split.Panel2.Controls.Add(BuildActions());
            return split;
        }

        private Control BuildActions()
        {
            var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 9, Padding = new Padding(12, 0, 0, 0) };
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
            for (int i = 1; i < panel.RowCount; i++) panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            var heading = new Label { Text = "ACCIONES CONTROLADAS", AutoSize = true, Font = new Font("Segoe UI Semibold", 11F), ForeColor = Color.FromArgb(126, 245, 203), Dock = DockStyle.Fill };
            panel.Controls.Add(heading, 0, 0);

            ConfigureActionButton(_startButton, "Iniciar servicio", "start-service", false);
            ConfigureActionButton(_stopButton, "Detener servicio", "stop-service", true);
            ConfigureActionButton(_restartButton, "Reiniciar servicio", "restart-service", false);
            ConfigureActionButton(_panicButton, "Aislar equipo 2 h (modo pánico, se retira solo)", "panic", true);
            ConfigureActionButton(_clearPanicButton, "Retirar reglas de pánico", "clear-panic", true);
            var logButton = new Button { Text = "Abrir auditoría en Bloc de notas" };
            StyleButton(logButton, false);
            logButton.Click += (_, _) => OpenAuditLog();
            var verifyButton = new Button { Text = "Verificar integridad ahora" };
            StyleButton(verifyButton, false);
            verifyButton.Click += async (_, _) => await RefreshAsync();

            panel.Controls.Add(_startButton, 0, 1);
            panel.Controls.Add(_stopButton, 0, 2);
            panel.Controls.Add(_restartButton, 0, 3);
            panel.Controls.Add(_panicButton, 0, 4);
            panel.Controls.Add(_clearPanicButton, 0, 5);
            panel.Controls.Add(logButton, 0, 6);
            panel.Controls.Add(verifyButton, 0, 7);
            var note = new Label { Text = "Las operaciones privilegiadas se ejecutan en un proceso separado con UAC y solo aceptan acciones allow-listed.", AutoSize = false, Dock = DockStyle.Fill, ForeColor = Color.FromArgb(168, 189, 204), Padding = new Padding(4, 8, 4, 0) };
            panel.Controls.Add(note, 0, 8);
            return panel;
        }

        private Control BuildIncidents()
        {
            _incidentGrid.SelectionChanged += (_, _) => ShowSelectedIncident();
            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 72));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 28));
            layout.Controls.Add(_incidentGrid, 0, 0);
            var detail = CreateDetailsBox();
            layout.Controls.Add(detail, 0, 1);
            _incidentGrid.Tag = detail;
            return layout;
        }

        private Control BuildAudit()
        {
            var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
            panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            var label = new Label { Text = "Últimas entradas de audit.log (lectura local y acotada)", Dock = DockStyle.Fill, Padding = new Padding(4, 10, 4, 0), ForeColor = Color.FromArgb(168, 189, 204) };
            panel.Controls.Add(label, 0, 0);
            panel.Controls.Add(_auditDetails, 0, 1);
            return panel;
        }

        public async Task RefreshAsync()
        {
            if (Interlocked.Exchange(ref _refreshInProgress, 1) == 1)
                return;
            try
            {
                SetBusy(true);
                CdsControlPanelSnapshot snapshot = await Task.Run(CdsControlPanelData.Read);
                ApplySnapshot(snapshot);
            }
            catch (Exception ex)
            {
                _accessLabel.Text = $"No se pudo actualizar la consola: {Clean(ex.Message, 220)}";
                _accessLabel.ForeColor = Color.FromArgb(236, 126, 126);
            }
            finally
            {
                SetBusy(false);
                Interlocked.Exchange(ref _refreshInProgress, 0);
            }
        }

        private void ApplySnapshot(CdsControlPanelSnapshot snapshot)
        {
            _serviceValue.Text = snapshot.ServiceStatus;
            _serviceValue.ForeColor = snapshot.ServiceStatus == "RUNNING" ? Color.FromArgb(126, 245, 203) : Color.FromArgb(236, 126, 126);
            _sensorValue.Text = snapshot.HealthState;
            _sensorValue.ForeColor = snapshot.HealthState == "HEALTHY" ? Color.FromArgb(126, 245, 203) : Color.FromArgb(231, 194, 91);
            _integrityValue.Text = snapshot.IntegrityState;
            _integrityValue.ForeColor = snapshot.IntegrityState.StartsWith("HEALTHY", StringComparison.OrdinalIgnoreCase) ? Color.FromArgb(126, 245, 203) : Color.FromArgb(236, 126, 126);
            _incidentValue.Text = snapshot.IncidentCount.ToString();
            _incidentValue.ForeColor = snapshot.IncidentCount == 0 ? Color.FromArgb(126, 245, 203) : Color.FromArgb(236, 126, 126);
            _lastRefreshValue.Text = $"Actualizado {snapshot.CapturedUtc.ToLocalTime():HH:mm:ss}";
            _postureLabel.Text = $"Postura: {snapshot.Posture}";
            _postureLabel.ForeColor = snapshot.Posture == "PROTEGIDO" ? Color.FromArgb(126, 245, 203) : Color.FromArgb(231, 194, 91);
            _accessLabel.Text = snapshot.AccessMessage;
            _accessLabel.ForeColor = snapshot.AccessRestricted ? Color.FromArgb(231, 194, 91) : Color.FromArgb(168, 189, 204);

            _sensorGrid.Rows.Clear();
            foreach (SensorHealthRecord sensor in snapshot.Health.Sensors.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
                _sensorGrid.Rows.Add(sensor.Name, sensor.State, sensor.LastHeartbeatUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), sensor.ErrorCount, Clean(sensor.LastError, 120));

            _incidentGrid.Rows.Clear();
            foreach (IncidentRecord incident in snapshot.Incidents)
                _incidentGrid.Rows.Add(incident.incident_id, incident.status, incident.max_score.ToString("0.00"), incident.max_confidence.ToString("0.00"), incident.event_count, incident.last_seen_utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), string.Join(", ", incident.tactics));

            _telemetryDetails.Text = snapshot.TelemetryDetails;
            _auditDetails.Text = snapshot.AuditDetails;
            if (_incidentGrid.Rows.Count > 0)
                _incidentGrid.Rows[0].Selected = true;
        }

        private void ShowSelectedIncident()
        {
            if (_incidentGrid.Tag is not RichTextBox details || _incidentGrid.CurrentRow == null)
                return;
            details.Text = string.Join(Environment.NewLine, new[]
            {
                $"Incident: {_incidentGrid.CurrentRow.Cells[0].Value}",
                $"Estado: {_incidentGrid.CurrentRow.Cells[1].Value}",
                $"Score / confianza: {_incidentGrid.CurrentRow.Cells[2].Value} / {_incidentGrid.CurrentRow.Cells[3].Value}",
                $"Eventos correlacionados: {_incidentGrid.CurrentRow.Cells[4].Value}",
                $"Última actividad: {_incidentGrid.CurrentRow.Cells[5].Value}",
                $"Tácticas: {_incidentGrid.CurrentRow.Cells[6].Value}",
                "Seleccione un incidente y consulte la telemetría íntegra en el panel de análisis para investigación detallada."
            });
        }

        private void ConfigureActionButton(Button button, string text, string action, bool warning)
        {
            button.Text = text;
            StyleButton(button, warning);
            button.Click += async (_, _) => await RunActionAsync(action, warning);
        }

        private async Task RunActionAsync(string action, bool warning)
        {
            if (warning)
            {
                DialogResult answer = MessageBox.Show(
                    $"La acción '{action}' requiere privilegios de Administrador y puede afectar la disponibilidad del equipo. ¿Continuar?",
                    "Confirmación de operación sensible", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (answer != DialogResult.Yes)
                    return;
            }

            SetBusy(true);
            try
            {
                int exitCode = await Task.Run(() => ControlPanelActions.RunElevated(action));
                if (exitCode != 0)
                    MessageBox.Show($"La operación no terminó correctamente (código {exitCode}). Revise audit.log.", "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Error);
                await RefreshAsync();
            }
            catch (OperationCanceledException)
            {
                _accessLabel.Text = "La operación fue cancelada por el usuario en UAC.";
            }
            catch (Exception ex)
            {
                MessageBox.Show(Clean(ex.Message, 500), "BastionOps", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void OpenAuditLog()
        {
            string path = Path.Combine(ConfigurationPaths.LogDirectory, "audit.log");
            if (!File.Exists(path))
            {
                MessageBox.Show("No existe audit.log o el panel no tiene permiso para leerlo.", "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "notepad.exe"),
                Arguments = $"\"{path.Replace("\"", "") }\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
        }

        private void SetBusy(bool busy)
        {
            _refreshButton.Enabled = !busy;
            _startButton.Enabled = !busy;
            _stopButton.Enabled = !busy;
            _restartButton.Enabled = !busy;
            _panicButton.Enabled = !busy;
            _clearPanicButton.Enabled = !busy;
            if (busy) _refreshTimer.Stop(); else _refreshTimer.Start();
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (!_allowClose && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
            }
        }

        private static Panel CreateCard(string title, Label value, Color accent)
        {
            var card = new Panel { Dock = DockStyle.Fill, BackColor = Color.FromArgb(25, 40, 53), Margin = new Padding(5, 5, 5, 0), Padding = new Padding(14, 10, 14, 8) };
            var label = new Label { Text = title, Dock = DockStyle.Top, Height = 22, ForeColor = Color.FromArgb(168, 189, 204), Font = new Font("Segoe UI Semibold", 8.5F) };
            value.Dock = DockStyle.Fill;
            value.Font = new Font("Segoe UI Semibold", 13F);
            value.ForeColor = accent;
            value.Text = "—";
            card.Controls.Add(value);
            card.Controls.Add(label);
            return card;
        }

        private static Label CreateValueLabel() => new() { AutoSize = false, TextAlign = ContentAlignment.MiddleLeft };

        private static void StyleButton(Button button, bool warning)
        {
            button.Dock = DockStyle.Fill;
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderColor = warning ? Color.FromArgb(166, 88, 88) : Color.FromArgb(68, 106, 124);
            button.FlatAppearance.BorderSize = 1;
            button.BackColor = warning ? Color.FromArgb(67, 35, 42) : Color.FromArgb(28, 58, 72);
            button.ForeColor = warning ? Color.FromArgb(255, 195, 195) : Color.FromArgb(218, 241, 248);
            button.Font = new Font("Segoe UI Semibold", 9F);
        }

        private static DataGridView CreateIncidentGrid()
        {
            var grid = CreateGrid();
            grid.Columns.Add("id", "ID");
            grid.Columns.Add("status", "Estado");
            grid.Columns.Add("score", "Score");
            grid.Columns.Add("confidence", "Confianza");
            grid.Columns.Add("events", "Eventos");
            grid.Columns.Add("last", "Última actividad");
            grid.Columns.Add("tactics", "Tácticas");
            return grid;
        }

        private static DataGridView CreateSensorGrid()
        {
            var grid = CreateGrid();
            grid.Columns.Add("name", "Sensor");
            grid.Columns.Add("state", "Estado");
            grid.Columns.Add("heartbeat", "Último heartbeat");
            grid.Columns.Add("errors", "Errores");
            grid.Columns.Add("lastError", "Último error");
            return grid;
        }

        private static DataGridView CreateGrid() => new()
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Color.FromArgb(19, 30, 40),
            BorderStyle = BorderStyle.None,
            GridColor = Color.FromArgb(43, 66, 80),
            RowHeadersVisible = false,
            EnableHeadersVisualStyles = false,
            ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle { BackColor = Color.FromArgb(30, 52, 66), ForeColor = Color.FromArgb(209, 228, 236), SelectionBackColor = Color.FromArgb(30, 52, 66) },
            DefaultCellStyle = new DataGridViewCellStyle { BackColor = Color.FromArgb(19, 30, 40), ForeColor = Color.FromArgb(220, 231, 237), SelectionBackColor = Color.FromArgb(35, 78, 88), SelectionForeColor = Color.White, WrapMode = DataGridViewTriState.False }
        };

        private static RichTextBox CreateDetailsBox() => new()
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = Color.FromArgb(19, 30, 40),
            ForeColor = Color.FromArgb(220, 231, 237),
            BorderStyle = BorderStyle.None,
            Font = new Font("Cascadia Mono", 9F),
            DetectUrls = false,
            ScrollBars = RichTextBoxScrollBars.Both
        };

        private static string Clean(string value, int maxLength)
        {
            string clean = new(value?.Where(c => !char.IsControl(c) || c is '\r' or '\n' or '\t').ToArray() ?? Array.Empty<char>());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }

    internal sealed class CdsControlPanelSnapshot
    {
        public string ServiceStatus { get; init; } = "UNKNOWN";
        public string HealthState { get; init; } = "UNKNOWN";
        public string IntegrityState { get; init; } = "UNKNOWN";
        public string Posture { get; init; } = "DEGRADED";
        public string AccessMessage { get; init; } = string.Empty;
        public bool AccessRestricted { get; init; }
        public int IncidentCount { get; init; }
        public DateTime CapturedUtc { get; init; }
        public SensorHealthReport Health { get; init; } = new();
        public IReadOnlyList<IncidentRecord> Incidents { get; init; } = Array.Empty<IncidentRecord>();
        public string TelemetryDetails { get; init; } = string.Empty;
        public string AuditDetails { get; init; } = string.Empty;
    }

    internal static class CdsControlPanelData
    {
        public static CdsControlPanelSnapshot Read()
        {
            string serviceStatus = ReadServiceStatus(out string serviceError);
            SensorHealthReport health = new();
            TelemetryIntegrityReport integrity = new();
            TelemetrySummary summary = new() { since_utc = DateTime.UtcNow.Subtract(TimeSpan.FromDays(1)) };
            IReadOnlyList<IncidentRecord> incidents = Array.Empty<IncidentRecord>();
            bool restricted = false;
            string accessMessage = "Lectura local disponible; el servicio permanece independiente de la consola.";

            try
            {
                SensorHealthRegistry.EnablePersistence();
                health = SensorHealthRegistry.Snapshot();
                TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, true, 25, 14);
                integrity = TelemetryStore.VerifyIntegrity(TimeSpan.FromDays(14));
                summary = TelemetryStore.Summarize(TimeSpan.FromDays(1));
                incidents = TelemetryStore.ReadRecentIncidents(TimeSpan.FromDays(1));
            }
            catch (UnauthorizedAccessException)
            {
                restricted = true;
                accessMessage = "Lectura de telemetría restringida por ACL. Ejecute la consola con una cuenta autorizada (no se relajan los permisos del almacén).";
            }
            catch (IOException ex)
            {
                restricted = true;
                accessMessage = $"Almacén no disponible: {Clean(ex.Message, 180)}";
            }

            string telemetryDetails = BuildTelemetryDetails(summary, integrity, serviceError);
            string auditDetails = ReadAuditTail(out string auditError);
            if (!string.IsNullOrWhiteSpace(auditError))
                accessMessage += " " + auditError;

            string healthState = health.Sensors.Count == 0 ? "NO_ACTIVE_SENSORS" : health.IsHealthy ? "HEALTHY" : "DEGRADED";
            string integrityState = integrity.IsHealthy
                ? integrity.LegacyRecords > 0 ? "HEALTHY + LEGACY" : "HEALTHY"
                : "COMPROMISED";
            string posture = serviceStatus == "RUNNING" && health.IsHealthy && integrity.IsHealthy ? "PROTEGIDO" : "REVISAR";
            return new CdsControlPanelSnapshot
            {
                ServiceStatus = serviceStatus,
                HealthState = healthState,
                IntegrityState = integrityState,
                Posture = posture,
                AccessMessage = accessMessage,
                AccessRestricted = restricted,
                IncidentCount = incidents.Count,
                CapturedUtc = DateTime.UtcNow,
                Health = health,
                Incidents = incidents,
                TelemetryDetails = telemetryDetails,
                AuditDetails = auditDetails
            };
        }

        private static string ReadServiceStatus(out string error)
        {
            error = string.Empty;
            try
            {
                using var controller = new ServiceController("CDSDaemon");
                controller.Refresh();
                return controller.Status.ToString().ToUpperInvariant();
            }
            catch (InvalidOperationException ex)
            {
                error = $"Servicio: {Clean(ex.Message, 180)}";
                return "NOT_INSTALLED";
            }
            catch (System.ComponentModel.Win32Exception ex)
            {
                error = $"Servicio: {Clean(ex.Message, 180)}";
                return "ACCESS_ERROR";
            }
        }

        private static string BuildTelemetryDetails(TelemetrySummary summary, TelemetryIntegrityReport integrity, string serviceError)
        {
            var lines = new List<string>
            {
                "BASTIONOPS TELEMETRY / INTEGRITY",
                $"Ventana: {summary.since_utc:O}",
                $"Eventos: {summary.total_events}",
                $"Integridad: {(integrity.IsHealthy ? "HEALTHY" : "COMPROMISED_OR_INCOMPLETE")}",
                $"Archivos escaneados: {integrity.FilesScanned}",
                $"Registros escaneados: {integrity.EventsScanned}",
                $"Registros inválidos: {integrity.InvalidRecords}",
                $"Rupturas de cadena: {integrity.ChainBreaks}",
                $"Registros legacy: {integrity.LegacyRecords}",
                string.Empty,
                "SEVERIDAD"
            };
            lines.AddRange(summary.by_severity.OrderByDescending(x => x.Value).Select(x => $"  {x.Key}: {x.Value}"));
            lines.Add(string.Empty);
            lines.Add("FUENTES");
            lines.AddRange(summary.by_source.OrderByDescending(x => x.Value).Take(30).Select(x => $"  {x.Key}: {x.Value}"));
            if (integrity.Issues.Count > 0)
            {
                lines.Add(string.Empty);
                lines.Add("HALLAZGOS DE INTEGRIDAD");
                lines.AddRange(integrity.Issues.Take(10).Select(x => "  " + x));
            }
            if (!string.IsNullOrWhiteSpace(serviceError))
            {
                lines.Add(string.Empty);
                lines.Add(serviceError);
            }
            return string.Join(Environment.NewLine, lines);
        }

        private static string ReadAuditTail(out string error)
        {
            error = string.Empty;
            string path = Path.Combine(ConfigurationPaths.LogDirectory, "audit.log");
            try
            {
                if (!File.Exists(path))
                    return "No existe audit.log.";
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 64 * 1024, FileOptions.SequentialScan);
                long start = Math.Max(0, stream.Length - 128 * 1024);
                stream.Seek(start, SeekOrigin.Begin);
                using var reader = new StreamReader(stream);
                string text = reader.ReadToEnd();
                return string.Join(Environment.NewLine, text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries).TakeLast(200));
            }
            catch (UnauthorizedAccessException)
            {
                error = "La auditoría está protegida por ACL.";
                return "Acceso restringido.";
            }
            catch (IOException ex)
            {
                error = $"No se pudo leer auditoría: {Clean(ex.Message, 160)}";
                return "Auditoría no disponible.";
            }
        }

        private static string Clean(string value, int maxLength)
        {
            string clean = new(value?.Where(c => !char.IsControl(c) || c is '\r' or '\n' or '\t').ToArray() ?? Array.Empty<char>());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }

    internal static class ControlPanelActions
    {
        private static readonly HashSet<string> AllowedActions = new(StringComparer.OrdinalIgnoreCase)
        {
            "start-service", "stop-service", "restart-service", "panic", "clear-panic"
        };

        public static int RunElevated(string action)
        {
            if (!AllowedActions.Contains(action))
                throw new ArgumentException("Acción no permitida.", nameof(action));
            string executable = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName
                ?? throw new InvalidOperationException("No se pudo determinar el ejecutable de BastionOps.");
            var startInfo = new ProcessStartInfo
            {
                FileName = executable,
                Arguments = $"--control-action {action}",
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory
            };
            using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException("No se pudo solicitar elevación UAC.");
            if (!process.WaitForExit(35_000))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                throw new System.TimeoutException("La acción administrativa excedió el tiempo límite.");
            }
            return process.ExitCode;
        }

        public static int ExecuteElevatedAction(string action)
        {
            if (!AllowedActions.Contains(action))
                return 2;
            try
            {
                CdsLogger.Initialize(Path.Combine(ConfigurationPaths.LogDirectory, "audit.log"));
                TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, true, 25, 14);
                CdsLogger.Audit($"CONTROL_PANEL_ACTION_REQUESTED action={action}", "ControlPanel");
                int result = action switch
                {
                    "panic" => ExecutePanic(),
                    "clear-panic" => ExecuteClearPanic(),
                    "start-service" => ExecuteService(ServiceAction.Start),
                    "stop-service" => ExecuteService(ServiceAction.Stop),
                    "restart-service" => ExecuteService(ServiceAction.Restart),
                    _ => 2
                };
                CdsLogger.Audit($"CONTROL_PANEL_ACTION_COMPLETED action={action} exit={result}", "ControlPanel");
                return result;
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"CONTROL_PANEL_ACTION_FAILED action={action} error={Clean(ex.Message, 300)}", "ControlPanel");
                return 1;
            }
        }

        private static int ExecutePanic()
        {
            return FirewallController.TriggerPanicRules() ? 0 : 1;
        }

        private static int ExecuteClearPanic()
        {
            return FirewallController.ClearPanicRules() ? 0 : 1;
        }

        private enum ServiceAction { Start, Stop, Restart }

        private static int ExecuteService(ServiceAction action)
        {
            using var controller = new ServiceController("CDSDaemon");
            controller.Refresh();
            if (action == ServiceAction.Start && controller.Status != ServiceControllerStatus.Running)
            {
                controller.Start();
                controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            }
            else if (action == ServiceAction.Stop && controller.Status != ServiceControllerStatus.Stopped)
            {
                controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
            }
            else if (action == ServiceAction.Restart)
            {
                if (controller.Status != ServiceControllerStatus.Stopped)
                {
                    controller.Stop();
                    controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                }
                controller.Start();
                controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            }
            return 0;
        }

        private static string Clean(string value, int maxLength)
        {
            string clean = new(value?.Where(c => !char.IsControl(c) || c is '\r' or '\n' or '\t').ToArray() ?? Array.Empty<char>());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }
}
