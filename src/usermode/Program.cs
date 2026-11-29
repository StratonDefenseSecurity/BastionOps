using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using System.ServiceProcess;
using ThreadingTimer = System.Threading.Timer;
using Microsoft.Win32;

namespace CapabilityDenialSystem
{
    #region Win32 API Declarations

    public static class Win32Api
    {
        // User32.dll - Screen Capture & Input APIs
        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetWindowDC(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetDesktopWindow();

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool PrintWindow(IntPtr hwnd, IntPtr hDC, uint nFlags);

        [DllImport("gdi32.dll", SetLastError = true)]
        public static extern bool BitBlt(IntPtr hdcDest, int nXDest, int nYDest, int nWidth, int nHeight,
            IntPtr hdcSrc, int nXSrc, int nYSrc, uint dwRop);

        [DllImport("gdi32.dll", SetLastError = true)]
        public static extern bool StretchBlt(IntPtr hdcDest, int nXOriginDest, int nYOriginDest,
            int nWidthDest, int nHeightDest, IntPtr hdcSrc, int nXOriginSrc, int nYOriginSrc,
            int nWidthSrc, int nHeightSrc, uint dwRop);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr SetWindowsHookExW(int idHook, HookProc lpfn, IntPtr hMod, uint dwThreadId);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool UnhookWindowsHookEx(IntPtr hhk);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", SetLastError = true)]
        public static extern int GetClassName(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

        // Kernel32.dll - Process & Memory APIs
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress,
            [Out] byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress,
            out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint GetLastError();

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern uint GetModuleFileName(IntPtr hModule, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder lpFilename, uint nSize);

        // Advapi32.dll - Security & Registry APIs
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern uint GetSecurityInfo(IntPtr handle, SE_OBJECT_TYPE ObjectType,
            uint SecurityInfo, IntPtr psidOwner, IntPtr psidGroup,
            out IntPtr pDACL, IntPtr pSACL, out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern uint SetSecurityInfo(IntPtr handle, SE_OBJECT_TYPE ObjectType,
            uint SecurityInfo, IntPtr psidOwner, IntPtr psidGroup,
            IntPtr pDACL, IntPtr pSACL);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
            string StringSecurityDescriptor, uint StringSDRevision,
            out IntPtr SecurityDescriptor, out uint SecurityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool InitializeSecurityDescriptor(
            IntPtr pSecurityDescriptor, uint dwRevision);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool SetSecurityDescriptorDacl(
            IntPtr pSecurityDescriptor, bool bDaclPresent, IntPtr pDacl, bool bDaclDefaulted);

        // Constants
        public const uint WDA_EXCLUDEFROMCAPTURE = 0x11;
        public const uint WDA_MONITOR = 0x12;
        
        public const int WH_KEYBOARD = 2;
        public const int WH_KEYBOARD_LL = 13;
        public const int WH_GETMESSAGE = 3;
        
        public const uint PROCESS_ALL_ACCESS = 0x001F0FFF;
        public const uint PROCESS_VM_WRITE = 0x0020;
        public const uint PROCESS_VM_OPERATION = 0x0008;
        public const uint PROCESS_VM_READ = 0x0010;
        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        
        public const uint PAGE_EXECUTE_READWRITE = 0x40;
        public const uint PAGE_READWRITE = 0x04;
        public const uint PAGE_EXECUTE = 0x10;
        
        public const uint DACL_SECURITY_INFORMATION = 0x00000004;
        public const uint OWNER_SECURITY_INFORMATION = 0x00000001;
        
        public const int ERROR_SUCCESS = 0;
        
        public const int SRCCOPY = 0x00CC0020;

        // Delegates
        public delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

        // Enums
        public enum SE_OBJECT_TYPE : uint
        {
            SE_KERNEL_OBJECT = 7,
            SE_WINDOW_OBJECT = 8,
            SE_SERVICE = 5,
            SE_PRINTER = 3,
            SE_FILE_OBJECT = 1,
            SE_REGISTRY_KEY = 4,
            SE_LMSHARE = 4,
            SE_DS = 11
        }

        // Structures
        [StructLayout(LayoutKind.Sequential)]
        public struct MEMORY_BASIC_INFORMATION
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            public IntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct KBDLLHOOKSTRUCT
        {
            public uint vkCode;
            public uint scanCode;
            public uint flags;
            public uint time;
            public IntPtr dwExtraInfo;
        }
    }

    #endregion

    #region Configuration Classes

    public class NetworkRules
    {
        public bool block_all_outbound_by_default { get; set; }
        // A global outbound block is intentionally opt-in. The old policy
        // enabled it by default and could disconnect a normal workstation
        // before the operator had a chance to review the console.
        public bool allow_global_outbound_block { get; set; }
        public List<string> allowed_dns_resolvers { get; set; }
    }

    public class LoggingConfig
    {
        public bool enabled { get; set; }
        public string log_path { get; set; }
    }

    public class ProtectionSettings
    {
        public bool enable_screen_protection { get; set; }
        public bool enable_keylog_protection { get; set; }
        public bool enable_process_injection_protection { get; set; }
        public bool enable_network_protection { get; set; }
        public bool enable_persistence_monitor { get; set; }
        public int scan_interval_ms { get; set; }
        public bool auto_terminate_threats { get; set; }
    }

    public class CdsConfiguration
    {
        public string system_version { get; set; }
        public string security_level { get; set; }
        public LoggingConfig logging { get; set; }
        public TelemetryConfig telemetry { get; set; }
        public BehavioralDetectionConfig behavioral_detection { get; set; }
        public ProcessTelemetryConfig process_telemetry { get; set; }
        public WindowsEventTelemetryConfig windows_event_telemetry { get; set; }
        public EnterpriseSecurityConfig enterprise_security { get; set; }
        public List<WhitelistEntry> whitelisted_processes { get; set; }
        public NetworkRules network_rules { get; set; }
        public List<string> registry_monitor_paths { get; set; }
        public ProtectionSettings protection_settings { get; set; }
    }

    #endregion


    #region Module 1: Anti-Screen-Capture Engine

    public class AntiScreenCaptureEngine
    {
        private CdsConfiguration _config;
        private HashSet<uint> _monitoredProcesses = new HashSet<uint>();
        private ThreadingTimer _monitorTimer;

        public AntiScreenCaptureEngine(CdsConfiguration config)
        {
            _config = config;
        }

        public void Start()
        {
            if (!_config.protection_settings.enable_screen_protection)
            {
                CdsLogger.Info("Screen capture protection is disabled in configuration", "AntiScreenCapture");
                return;
            }

            CdsLogger.Info("Starting Anti-Screen-Capture Engine", "AntiScreenCapture");
            
            int interval = _config.protection_settings.scan_interval_ms;
            _monitorTimer = new ThreadingTimer(MonitorScreenCaptureAttempts, null, interval, interval);
        }

        public void Stop()
        {
            _monitorTimer?.Dispose();
            CdsLogger.Info("Anti-Screen-Capture Engine stopped", "AntiScreenCapture");
        }

        private void MonitorScreenCaptureAttempts(object state)
        {
            try
            {
                Process[] processes = Process.GetProcesses();
                
                foreach (Process proc in processes)
                {
                    try
                    {
                        uint processId = (uint)proc.Id;
                        
                        if (IsWhitelisted(proc))
                            continue;

                        IntPtr desktopHandle = Win32Api.GetDesktopWindow();
                        IntPtr dc = Win32Api.GetDC(desktopHandle);
                        
                        if (dc != IntPtr.Zero)
                        {
                            Win32Api.ReleaseDC(desktopHandle, dc);
                            
                            if (HasSuspiciousScreenCaptureBehavior(proc))
                            {
                                CdsLogger.Threat($"Process {proc.ProcessName} (PID: {processId}) detected attempting screen capture", "AntiScreenCapture");
                                
                                if (_config.protection_settings.auto_terminate_threats)
                                {
                                    TerminateProcess(proc, "Unauthorized screen capture attempt");
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        CdsLogger.Warning($"Error monitoring process {proc.ProcessName}: {ex.Message}", "AntiScreenCapture");
                    }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Screen capture monitor error: {ex.Message}", "AntiScreenCapture");
            }
        }

        private bool IsWhitelisted(Process proc)
        {
            return ProcessBehaviorPolicy.Allows(
                proc,
                _config.whitelisted_processes,
                entry => entry.allow_screen_capture);
        }

        private bool HasSuspiciousScreenCaptureBehavior(Process proc)
        {
            try
            {
                var modules = proc.Modules;
                foreach (ProcessModule module in modules)
                {
                    string moduleName = module.ModuleName.ToLower();
                    if (moduleName.Contains("screen") || moduleName.Contains("capture") || 
                        moduleName.Contains("screenshot") || moduleName.Contains("record"))
                    {
                        return true;
                    }
                }

                string[] suspiciousNames = { "snipping", "grabber", "spy", "keylog", "rat", "remote" };
                foreach (string name in suspiciousNames)
                {
                    if (proc.ProcessName.ToLower().Contains(name))
                        return true;
                }
            }
            catch { }
            
            return false;
        }

        private void TerminateProcess(Process proc, string reason)
        {
            try
            {
                CdsLogger.Audit($"Terminating process {proc.ProcessName} (PID: {proc.Id}): {reason}", "AntiScreenCapture");
                proc.Kill();
                proc.WaitForExit(5000);
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to terminate process {proc.ProcessName}: {ex.Message}", "AntiScreenCapture");
            }
        }

        public void ApplyDisplayAffinity(IntPtr hWnd)
        {
            try
            {
                Win32Api.SetWindowDisplayAffinity(hWnd, Win32Api.WDA_EXCLUDEFROMCAPTURE);
                CdsLogger.Info($"Applied display affinity to window handle {hWnd}", "AntiScreenCapture");
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to apply display affinity: {ex.Message}", "AntiScreenCapture");
            }
        }
    }

    #endregion

    #region Module 2: Anti-Keylogging Engine

    public class AntiKeyloggingEngine
    {
        private CdsConfiguration _config;
        private List<IntPtr> _authorizedHooks = new List<IntPtr>();
        private ThreadingTimer _hookMonitorTimer;
        private IntPtr _ownHook = IntPtr.Zero;

        public AntiKeyloggingEngine(CdsConfiguration config)
        {
            _config = config;
        }

        public void Start()
        {
            if (!_config.protection_settings.enable_keylog_protection)
            {
                CdsLogger.Info("Keylogging protection is disabled in configuration", "AntiKeylog");
                return;
            }

            CdsLogger.Info("Starting Anti-Keylogging Engine", "AntiKeylog");
            
            int interval = _config.protection_settings.scan_interval_ms;
            _hookMonitorTimer = new ThreadingTimer(MonitorKeyboardHooks, null, interval, interval);
        }

        public void Stop()
        {
            if (_ownHook != IntPtr.Zero)
            {
                Win32Api.UnhookWindowsHookEx(_ownHook);
                _ownHook = IntPtr.Zero;
            }
            _hookMonitorTimer?.Dispose();
            CdsLogger.Info("Anti-Keylogging Engine stopped", "AntiKeylog");
        }

        private void MonitorKeyboardHooks(object state)
        {
            try
            {
                Process[] processes = Process.GetProcesses();
                
                foreach (Process proc in processes)
                {
                    try
                    {
                        if (IsWhitelisted(proc))
                            continue;

                        if (HasUnauthorizedHooks(proc))
                        {
                            CdsLogger.Threat($"Process {proc.ProcessName} (PID: {proc.Id}) has unauthorized keyboard hooks", "AntiKeylog");
                            
                            if (_config.protection_settings.auto_terminate_threats)
                            {
                                TerminateProcess(proc, "Unauthorized keyboard hook detected");
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        CdsLogger.Warning($"Error checking process {proc.ProcessName}: {ex.Message}", "AntiKeylog");
                    }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Hook monitor error: {ex.Message}", "AntiKeylog");
            }
        }

        private bool IsWhitelisted(Process proc)
        {
            return ProcessBehaviorPolicy.Allows(
                proc,
                _config.whitelisted_processes,
                entry => entry.allow_keyboard_hooks);
        }

        private bool HasUnauthorizedHooks(Process proc)
        {
            try
            {
                string procName = proc.ProcessName.ToLower();
                
                string[] knownKeyloggers = { "keylog", "spy", "logger", "capture", "input", "hook" };
                foreach (string name in knownKeyloggers)
                {
                    if (procName.Contains(name))
                        return true;
                }

                var threads = proc.Threads;
                foreach (System.Diagnostics.ProcessThread thread in threads)
                {
                    if (thread.ThreadState == System.Diagnostics.ThreadState.Wait &&
                        thread.WaitReason == System.Diagnostics.ThreadWaitReason.Executive)
                    {
                        if (IsSuspiciousThread(proc, thread))
                            return true;
                    }
                }
            }
            catch { }
            
            return false;
        }

        private bool IsSuspiciousThread(Process proc, System.Diagnostics.ProcessThread thread)
        {
            try
            {
                string[] suspiciousModules = { "user32", "gdi32", "rawinput" };
                
                foreach (ProcessModule module in proc.Modules)
                {
                    string modName = module.ModuleName.ToLower();
                    if (suspiciousModules.Any(s => modName.Contains(s)))
                    {
                        if (proc.ProcessName.ToLower().Contains("spy") ||
                            proc.ProcessName.ToLower().Contains("keylog") ||
                            proc.ProcessName.ToLower().Contains("rat"))
                        {
                            return true;
                        }
                    }
                }
            }
            catch { }
            
            return false;
        }

        private void TerminateProcess(Process proc, string reason)
        {
            try
            {
                CdsLogger.Audit($"Terminating process {proc.ProcessName} (PID: {proc.Id}): {reason}", "AntiKeylog");
                proc.Kill();
                proc.WaitForExit(5000);
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to terminate process {proc.ProcessName}: {ex.Message}", "AntiKeylog");
            }
        }
    }

    #endregion

    #region Module 3: Process Injection Monitor

    public class ProcessInjectionMonitor
    {
        private CdsConfiguration _config;
        private ThreadingTimer _injectionMonitorTimer;
        private Dictionary<int, ProcessSnapshot> _processSnapshots = new Dictionary<int, ProcessSnapshot>();
        private readonly object _reportLock = new object();
        private readonly Dictionary<int, DateTime> _lastInjectionReports = new Dictionary<int, DateTime>();
        private static readonly TimeSpan InjectionReportCooldown = TimeSpan.FromMinutes(1);

        public ProcessInjectionMonitor(CdsConfiguration config)
        {
            _config = config ?? throw new ArgumentNullException(nameof(config));
        }

        public void Start()
        {
            if (!_config.protection_settings.enable_process_injection_protection)
            {
                CdsLogger.Info("Process injection protection is disabled in configuration", "ProcessInjection");
                return;
            }

            CdsLogger.Info("Starting Process Injection Monitor", "ProcessInjection");
            
            int interval = _config.protection_settings.scan_interval_ms;
            _injectionMonitorTimer = new ThreadingTimer(MonitorProcessInjection, null, interval, interval);
        }

        public void Stop()
        {
            _injectionMonitorTimer?.Dispose();
            CdsLogger.Info("Process Injection Monitor stopped", "ProcessInjection");
        }

        private void MonitorProcessInjection(object state)
        {
            try
            {
                Process[] processes = Process.GetProcesses();
                var currentPids = new HashSet<int>();

                foreach (Process proc in processes)
                {
                    try
                    {
                        int pid = proc.Id;
                        currentPids.Add(pid);

                        if (IsSystemProcess(proc))
                            continue;

                        bool injectionDetected = CheckForInjectionIndicators(proc);
                        if (injectionDetected && ShouldReportInjection(pid, DateTime.UtcNow))
                        {
                            CdsLogger.Threat($"Process {proc.ProcessName} (PID: {pid}) shows injection indicators", "ProcessInjection");
                        }

                        if (injectionDetected && _config.protection_settings.auto_terminate_threats)
                        {
                            TerminateProcess(proc, "Process injection detected");
                        }

                        UpdateSnapshot(proc);
                    }
                    catch (Exception ex)
                    {
                        CdsLogger.Warning($"Error monitoring process: {ex.Message}", "ProcessInjection");
                    }
                    finally
                    {
                        try { proc.Dispose(); } catch { }
                    }
                }

                RemoveStaleSnapshots(currentPids);
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Injection monitor error: {ex.Message}", "ProcessInjection");
            }
        }

        private bool IsSystemProcess(Process proc)
        {
            string[] systemProcesses = { "system", "idle", "smss", "csrss", "wininit", "services", "lsass", "lsm" };
            return systemProcesses.Any(s => proc.ProcessName.ToLower().Equals(s));
        }

        private bool CheckForInjectionIndicators(Process proc)
        {
            try
            {
                // First check using advanced unbacked executable memory detection
                if (DetectUnbackedExecutableMemory(proc))
                {
                    return true;
                }

                IntPtr hProcess = Win32Api.OpenProcess(
                    Win32Api.PROCESS_VM_READ | Win32Api.PROCESS_QUERY_INFORMATION,
                    false, (uint)proc.Id);

                if (hProcess == IntPtr.Zero)
                    return false;

                try
                {
                    IntPtr baseAddr = IntPtr.Zero;
                    Win32Api.MEMORY_BASIC_INFORMATION mbi;

                    while (Win32Api.VirtualQueryEx(hProcess, baseAddr, out mbi, (uint)Marshal.SizeOf<Win32Api.MEMORY_BASIC_INFORMATION>()))
                    {
                        if (mbi.Protect == Win32Api.PAGE_EXECUTE_READWRITE && mbi.RegionSize.ToInt64() > 0)
                        {
                            if (mbi.Type == 0x00020000) 
                            {
                                return true;
                            }
                        }

                        long nextAddress = mbi.BaseAddress.ToInt64() + mbi.RegionSize.ToInt64();
                        if (mbi.RegionSize.ToInt64() <= 0 || nextAddress <= mbi.BaseAddress.ToInt64())
                            break;
                        baseAddr = new IntPtr(nextAddress);
                    }
                }
                finally
                {
                    Win32Api.CloseHandle(hProcess);
                }

                if (HasSuspiciousHandles(proc))
                    return true;
            }
            catch { }
            
            return false;
        }

        /// <summary>
        /// Advanced heuristic: Detects unbacked executable memory regions (shellcode injection indicator)
        /// </summary>
        private bool DetectUnbackedExecutableMemory(Process proc)
        {
            try
            {
                IntPtr hProcess = Win32Api.OpenProcess(
                    Win32Api.PROCESS_QUERY_INFORMATION | Win32Api.PROCESS_VM_READ, 
                    false, 
                    (uint)proc.Id);

                if (hProcess == IntPtr.Zero) return false;

                try
                {
                    IntPtr baseAddress = IntPtr.Zero;
                    Win32Api.MEMORY_BASIC_INFORMATION mbi = new Win32Api.MEMORY_BASIC_INFORMATION();
                    int suspiciousRegionCount = 0;

                    while (Win32Api.VirtualQueryEx(hProcess, baseAddress, out mbi, (uint)Marshal.SizeOf<Win32Api.MEMORY_BASIC_INFORMATION>()))
                    {
                        // Private RX memory is common in modern runtimes and is
                        // only a low-confidence signal. Treat private RWX as a
                        // higher-confidence injection indicator.
                        bool isPrivate = (mbi.Type == 0x20000); // MEM_PRIVATE
                        bool isWritableExecutable = (mbi.Protect & (0x40 | 0x80)) != 0; // PAGE_EXECUTE_READWRITE/WRITECOPY

                        if (isPrivate && isWritableExecutable && mbi.RegionSize.ToInt64() >= 4096)
                        {
                            suspiciousRegionCount++;
                        }

                        long nextAddress = mbi.BaseAddress.ToInt64() + mbi.RegionSize.ToInt64();
                        if (mbi.RegionSize.ToInt64() <= 0 || nextAddress <= mbi.BaseAddress.ToInt64())
                            break;
                        baseAddress = new IntPtr(nextAddress);
                    }

                    return suspiciousRegionCount > 0;
                }
                finally
                {
                    Win32Api.CloseHandle(hProcess);
                }
            }
            catch
            {
                return false;
            }
        }
        private bool HasSuspiciousHandles(Process proc)
        {
            try
            {
                string procName = proc.ProcessName.ToLower();
                string[] suspiciousPatterns = { "inject", "hollow", "shellcode", "payload", "dropper" };
                
                foreach (string pattern in suspiciousPatterns)
                {
                    if (procName.Contains(pattern))
                        return true;
                }

                // Do not invoke an optional Sysinternals binary from PATH. A
                // missing or replaced helper would create a supply-chain and
                // false-positive source.
            }
            catch { }
            
            return false;
        }

        private void UpdateSnapshot(Process proc)
        {
            int pid = proc.Id;
            try
            {
                var snapshot = new ProcessSnapshot
                {
                    Pid = pid,
                    Name = proc.ProcessName,
                    HandleCount = proc.HandleCount,
                    ThreadCount = proc.Threads.Count,
                    Timestamp = DateTime.Now
                };

                if (_processSnapshots.ContainsKey(pid))
                {
                    var prev = _processSnapshots[pid];
                    if (snapshot.HandleCount > prev.HandleCount * 2 ||
                        snapshot.ThreadCount > prev.ThreadCount * 2)
                    {
                        if (ShouldReportInjection(pid, DateTime.UtcNow))
                        {
                            CdsLogger.Warning($"Rapid resource growth in {proc.ProcessName}: Handles {prev.HandleCount}->{snapshot.HandleCount}, Threads {prev.ThreadCount}->{snapshot.ThreadCount}", "ProcessInjection");
                        }
                    }
                }

                _processSnapshots[pid] = snapshot;
            }
            catch { }
        }

        private void RemoveStaleSnapshots(HashSet<int> currentPids)
        {
            var staleKeys = _processSnapshots.Keys.Where(k => !currentPids.Contains(k)).ToList();
            foreach (int key in staleKeys)
            {
                _processSnapshots.Remove(key);
            }

            lock (_reportLock)
            {
                foreach (int key in _lastInjectionReports.Keys.Where(k => !currentPids.Contains(k)).ToList())
                    _lastInjectionReports.Remove(key);
            }
        }

        private bool ShouldReportInjection(int pid, DateTime nowUtc)
        {
            lock (_reportLock)
            {
                if (_lastInjectionReports.TryGetValue(pid, out DateTime lastReport) &&
                    nowUtc - lastReport < InjectionReportCooldown)
                    return false;

                _lastInjectionReports[pid] = nowUtc;
                return true;
            }
        }

        private void TerminateProcess(Process proc, string reason)
        {
            try
            {
                CdsLogger.Audit($"Terminating process {proc.ProcessName} (PID: {proc.Id}): {reason}", "ProcessInjection");
                proc.Kill();
                proc.WaitForExit(5000);
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to terminate process {proc.ProcessName}: {ex.Message}", "ProcessInjection");
            }
        }

        private class ProcessSnapshot
        {
            public int Pid { get; set; }
            public string Name { get; set; }
            public int HandleCount { get; set; }
            public int ThreadCount { get; set; }
            public DateTime Timestamp { get; set; }
        }
    }

    #endregion

    #region Module 4: Network Protection Engine

    public class NetworkProtectionEngine
    {
        private CdsConfiguration _config;
        private ThreadingTimer _networkMonitorTimer;

        public NetworkProtectionEngine(CdsConfiguration config)
        {
            _config = config;
        }

        public void Start()
        {
            if (!_config.protection_settings.enable_network_protection)
            {
                CdsLogger.Info("Network protection is disabled in configuration", "NetworkProtection");
                return;
            }

            CdsLogger.Info("Starting Network Protection Engine", "NetworkProtection");

            // An isolation from a previous boot (or an older release without
            // leases) must not survive a service restart past its lease.
            FirewallController.EnforcePanicLease(assumeRulesMayExist: true);
            ApplyFirewallRules();
            
            int interval = _config.protection_settings.scan_interval_ms * 5;
            _networkMonitorTimer = new ThreadingTimer(MonitorNetworkActivity, null, interval, interval);
        }

        public void Stop()
        {
            _networkMonitorTimer?.Dispose();
            CdsLogger.Info("Network Protection Engine stopped", "NetworkProtection");
        }

        /// <summary>
        /// EMERGENCY: Adds BastionOps-owned block rules without changing other
        /// firewall policy objects.
        /// </summary>
        public static void TriggerPanicMode()
        {
            try
            {
                CdsLogger.Audit(
                    $"CRITICAL_PANIC_MODE_ACTIVATED - Adding BastionOps-owned inbound and outbound block rules for {FirewallController.DefaultPanicDuration.TotalHours:0.#} h (automatic expiry).",
                    "NetworkProtectionEngine");
                if (!FirewallController.TriggerPanicRules())
                {
                    CdsLogger.Error("PANIC_MODE_RULES_PARTIALLY_APPLIED - One or more firewall rules failed.", "NetworkProtectionEngine");
                    return;
                }
                CdsLogger.Audit(
                    "PANIC_MODE_RULES_APPLIED - Existing third-party and administrator firewall rules were preserved.",
                    "NetworkProtectionEngine");
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to execute panic mode: {ex.Message}", "NetworkProtectionEngine");
            }
        }

        public void ApplyFirewallRules()
        {
            try
            {
                  const string managedOutboundBlockRule = "CDS_Default_Block_Outbound";
                  NetworkRules rules = _config.network_rules ?? new NetworkRules();

                  // Never inherit the legacy global block from an older
                  // encrypted policy. It is only allowed when both flags are
                  // explicitly present and enabled by an operator. The first
                  // branch also removes a stale rule left by older versions.
                  if (!rules.block_all_outbound_by_default || !rules.allow_global_outbound_block)
                {
                      FirewallController.SetGlobalBlockApproval(false);
                      FirewallController.RemoveRule(managedOutboundBlockRule);
                       ReconcileWhitelistedProcesses(false);
                      if (rules.block_all_outbound_by_default && !rules.allow_global_outbound_block)
                      {
                          CdsLogger.Warning(
                              "Global outbound blocking was requested by a legacy or incomplete policy; safety gate kept network monitoring enabled without changing connectivity.",
                              "NetworkProtection");
                      }
                      else
                      {
                          CdsLogger.Info("Outbound blocking is disabled; network protection is monitoring-only", "NetworkProtection");
                      }
                    return;
                }

                  CdsLogger.Warning("Explicit global outbound block policy enabled by operator configuration", "NetworkProtection");
                // The failsafe task removes this rule unless the marker exists,
                // so it must be written before the rule.
                FirewallController.SetGlobalBlockApproval(true);
                FirewallController.AddRule(
                      $"name={managedOutboundBlockRule}",
                    "dir=out", "action=block", "profile=any", "enable=yes",
                    "description=BastionOps default outbound policy");

                foreach (string dnsResolver in _config.network_rules.allowed_dns_resolvers ?? new List<string>())
                {
                    AllowDnsResolver(dnsResolver);
                }

                ReconcileWhitelistedProcesses(true);
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to apply firewall rules: {ex.Message}", "NetworkProtection");
            }
        }

        private void AllowDnsResolver(string resolver)
        {
            try
            {
                if (!System.Net.IPAddress.TryParse(resolver, out _))
                {
                    CdsLogger.Warning($"Ignoring invalid DNS resolver address: {resolver}", "NetworkProtection");
                    return;
                }

                string ruleName = $"CDS_Allow_DNS_{resolver.Replace('.', '_')}";
                if (FirewallController.AddRule(
                    $"name={ruleName}", "dir=out", "action=allow", "protocol=UDP",
                    "remoteport=53", $"remoteip={resolver}", "profile=any", "enable=yes",
                    $"description=BastionOps DNS allow rule for {resolver}"))
                {
                    CdsLogger.Info($"Created firewall rule to allow DNS resolver {resolver}", "NetworkProtection");
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to create DNS allow rule for {resolver}: {ex.Message}", "NetworkProtection");
            }
        }

        private void ReconcileWhitelistedProcesses(bool createRules)
        {
            foreach (WhitelistEntry entry in _config.whitelisted_processes ?? new List<WhitelistEntry>())
            {
                if (entry == null || string.IsNullOrWhiteSpace(entry.path))
                    continue;

                string normalizedPath = FirewallController.NormalizeProgramPath(entry.path);
                if (string.IsNullOrEmpty(normalizedPath))
                    continue;

                string ruleName = BuildNetworkAllowRuleName(normalizedPath);
                bool identityMatches = ProcessBehaviorPolicy.IsValidSha256(entry.sha256) &&
                    ProcessBehaviorPolicy.IsConfiguredExecutablePath(normalizedPath, new[] { entry });

                if (!createRules || !entry.allow_network_outbound || !identityMatches)
                {
                    FirewallController.RemoveRule(ruleName);
                    if (createRules && entry.allow_network_outbound && !identityMatches)
                    {
                        CdsLogger.Warning(
                            $"Ignoring network allow rule for {entry.path}: an exact path and matching SHA-256 are required.",
                            "NetworkProtection");
                    }
                    continue;
                }

                try
                {
                    // Windows Firewall program rules are path-based. The
                    // service therefore rechecks content identity on each
                    // monitoring cycle and removes this rule if the file is
                    // replaced or the protected policy no longer matches.
                    string safeName = string.IsNullOrWhiteSpace(entry.name) ? "unnamed" : entry.name;
                    if (FirewallController.AddRule(
                        $"name={ruleName}", "dir=out", "action=allow", $"program={normalizedPath}",
                        "profile=any", "enable=yes", $"description=BastionOps hash-bound allow rule for {safeName}"))
                    {
                        CdsLogger.Info($"Created hash-bound network allow rule for {safeName}", "NetworkProtection");
                    }
                }
                catch (Exception ex)
                {
                    CdsLogger.Error($"Failed to create allow rule for {entry.name}: {ex.Message}", "NetworkProtection");
                }
            }
        }

        private static string BuildNetworkAllowRuleName(string normalizedPath)
        {
            using SHA256 sha256 = SHA256.Create();
            string pathId = Convert.ToHexString(sha256.ComputeHash(Encoding.UTF8.GetBytes(normalizedPath))).ToLowerInvariant();
            return $"CDS_Allow_{pathId}";
        }

        private void MonitorNetworkActivity(object state)
        {
            try
            {
                FirewallController.EnforcePanicLease(assumeRulesMayExist: false);
                NetworkRules rules = _config.network_rules ?? new NetworkRules();
                ReconcileWhitelistedProcesses(rules.block_all_outbound_by_default && rules.allow_global_outbound_block);
                var activeConnections = GetActiveConnections();
                
                foreach (var conn in activeConnections)
                {
                    if (IsSuspiciousConnection(conn))
                    {
                        CdsLogger.Threat($"Suspicious network connection detected: {conn}", "NetworkProtection");
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Network monitor error: {ex.Message}", "NetworkProtection");
            }
        }

        private List<string> GetActiveConnections()
        {
            var connections = new List<string>();
            try
            {
                ProcessExecutionResult result = SafeProcessRunner.Run(
                    Path.Combine(Environment.SystemDirectory, "netstat.exe"),
                    new[] { "-ano" },
                    TimeSpan.FromSeconds(10));
                if (!result.TimedOut && result.ExitCode == 0)
                {
                    string[] lines = result.StandardOutput.Split('\n');
                    foreach (string line in lines)
                    {
                        if (line.Contains("ESTABLISHED") || line.Contains("SYN_SENT"))
                        {
                            connections.Add(line.Trim());
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Unable to enumerate active connections: {ex.Message}", "NetworkProtection");
            }
            
            return connections;
        }

        private bool IsSuspiciousConnection(string connection)
        {
            string lowerConn = connection.ToLower();
            
            string[] suspiciousPorts = { ":4444", ":5555", ":6666", ":31337", ":12345", ":54321" };
            foreach (string port in suspiciousPorts)
            {
                if (lowerConn.Contains(port))
                    return true;
            }

            if (lowerConn.Contains("tor") || lowerConn.Contains("onion"))
                return true;

            return false;
        }

    }

    #endregion

    #region Module 5: Persistence Monitor

    public class PersistenceMonitor
    {
        private CdsConfiguration _config;
        private ThreadingTimer _persistenceMonitorTimer;
        private Dictionary<string, string> _registrySnapshot = new Dictionary<string, string>();
        private HashSet<string> _taskSnapshot = new HashSet<string>();

        public PersistenceMonitor(CdsConfiguration config)
        {
            _config = config;
        }

        public void Start()
        {
            if (!_config.protection_settings.enable_persistence_monitor)
            {
                CdsLogger.Info("Persistence monitoring is disabled in configuration", "PersistenceMonitor");
                return;
            }

            CdsLogger.Info("Starting Persistence Monitor", "PersistenceMonitor");
            
            InitializeSnapshots();
            
            int interval = _config.protection_settings.scan_interval_ms * 2;
            _persistenceMonitorTimer = new ThreadingTimer(MonitorPersistence, null, interval, interval);
        }

        public void Stop()
        {
            _persistenceMonitorTimer?.Dispose();
            CdsLogger.Info("Persistence Monitor stopped", "PersistenceMonitor");
        }

        private void InitializeSnapshots()
        {
            try
            {
                _registrySnapshot.Clear();
                _taskSnapshot.Clear();

                string[] runKeys = {
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    @"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    @"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
                };

                foreach (string keyPath in runKeys)
                {
                    try
                    {
                        var values = Microsoft.Win32.Registry.GetValue(keyPath, null, null);
                        if (values != null)
                        {
                            _registrySnapshot[keyPath] = values.ToString();
                        }
                    }
                    catch (Exception ex)
                    {
                        CdsLogger.Warning($"Failed to read registry key {keyPath}: {ex.Message}", "PersistenceMonitor");
                    }
                }

                CaptureScheduledTasks();
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to initialize persistence snapshots: {ex.Message}", "PersistenceMonitor");
            }
        }

        private void CaptureScheduledTasks()
        {
            try
            {
                foreach (string task in QueryScheduledTasks())
                {
                    _taskSnapshot.Add(task);
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Failed to capture scheduled tasks: {ex.Message}", "PersistenceMonitor");
            }
        }

        private void MonitorPersistence(object state)
        {
            try
            {
                MonitorRegistryChanges();
                MonitorScheduledTaskChanges();
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Persistence monitor error: {ex.Message}", "PersistenceMonitor");
            }
        }

        private void MonitorRegistryChanges()
        {
            string[] runKeys = {
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
            };

            foreach (string keyPath in runKeys)
            {
                try
                {
                    var currentValue = Microsoft.Win32.Registry.GetValue(keyPath, null, null);
                    string currentValueStr = currentValue?.ToString() ?? string.Empty;

                    if (_registrySnapshot.ContainsKey(keyPath))
                    {
                        string prevValue = _registrySnapshot[keyPath];
                        if (currentValueStr != prevValue)
                        {
                            CdsLogger.Threat($"Registry change detected in {keyPath}", "PersistenceMonitor");
                            AnalyzeAndRemediateRegistryChange(keyPath, currentValueStr);
                            _registrySnapshot[keyPath] = currentValueStr;
                        }
                    }
                    else
                    {
                        _registrySnapshot[keyPath] = currentValueStr;
                    }
                }
                catch (Exception ex)
                {
                    CdsLogger.Warning($"Failed to monitor registry key {keyPath}: {ex.Message}", "PersistenceMonitor");
                }
            }
        }

        private void AnalyzeAndRemediateRegistryChange(string keyPath, string currentValue)
        {
            try
            {
                string[] entries = currentValue.Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
                
                foreach (string entry in entries)
                {
                    if (string.IsNullOrWhiteSpace(entry))
                        continue;

                    string executablePath = ExtractExecutablePath(entry);
                    if (!string.IsNullOrEmpty(executablePath) && File.Exists(executablePath))
                    {
                        if (!ProcessBehaviorPolicy.IsConfiguredExecutablePath(executablePath, _config.whitelisted_processes))
                        {
                            CdsLogger.Threat($"Executable in registry is not behavior-allowlisted: {executablePath}", "PersistenceMonitor");
                            
                            if (_config.protection_settings.auto_terminate_threats)
                            {
                                RemoveRegistryEntry(keyPath, entry);
                                CdsLogger.Audit($"Removed malicious registry entry: {entry}", "PersistenceMonitor");
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to analyze registry change: {ex.Message}", "PersistenceMonitor");
            }
        }

        private string ExtractExecutablePath(string registryValue)
        {
            try
            {
                registryValue = registryValue.Trim();
                
                if (registryValue.StartsWith("\""))
                {
                    int endQuote = registryValue.IndexOf('"', 1);
                    if (endQuote > 0)
                    {
                        return registryValue.Substring(1, endQuote - 1);
                    }
                }
                
                string[] parts = registryValue.Split(' ');
                if (parts.Length > 0)
                {
                    string path = parts[0].Trim('"');
                    if (File.Exists(path))
                        return path;
                    
                    if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        return path;
                }
            }
            catch { }
            
            return string.Empty;
        }

        private void RemoveRegistryEntry(string keyPath, string valueName)
        {
            try
            {
                string[] parts = keyPath.Split('\\');
                string hive = parts[0];
                string subKey = string.Join("\\", parts.Skip(1));

                RegistryKey rootKey = GetRootKey(hive);
                if (rootKey != null)
                {
                    using (RegistryKey key = rootKey.OpenSubKey(subKey, true))
                    {
                        if (key != null)
                        {
                            string[] valueNames = key.GetValueNames();
                            foreach (string name in valueNames)
                            {
                                string value = key.GetValue(name)?.ToString();
                                if (value != null && value.Contains(valueName))
                                {
                                    key.DeleteValue(name, false);
                                    CdsLogger.Info($"Deleted registry value: {name}", "PersistenceMonitor");
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to remove registry entry: {ex.Message}", "PersistenceMonitor");
            }
        }

        private RegistryKey GetRootKey(string hive)
        {
            switch (hive.ToUpper())
            {
                case "HKEY_LOCAL_MACHINE":
                case "HKLM":
                    return Registry.LocalMachine;
                case "HKEY_CURRENT_USER":
                case "HKCU":
                    return Registry.CurrentUser;
                case "HKEY_CLASSES_ROOT":
                case "HKCR":
                    return Registry.ClassesRoot;
                default:
                    return null;
            }
        }

        private void MonitorScheduledTaskChanges()
        {
            try
            {
                var currentTasks = new HashSet<string>();
                foreach (string task in QueryScheduledTasks())
                {
                    currentTasks.Add(task);
                }

                var newTasks = currentTasks.Except(_taskSnapshot).ToList();
                foreach (string newTask in newTasks)
                {
                    CdsLogger.Threat($"New scheduled task detected: {newTask}", "PersistenceMonitor");
                    AnalyzeAndRemediateTask(newTask);
                }

                _taskSnapshot = currentTasks;
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to monitor scheduled tasks: {ex.Message}", "PersistenceMonitor");
            }
        }

        private HashSet<string> QueryScheduledTasks()
        {
            var tasks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ProcessExecutionResult result = SafeProcessRunner.Run(
                SafeProcessRunner.SchtasksPath,
                new[] { "/Query", "/FO", "CSV", "/NH" },
                TimeSpan.FromSeconds(30));

            if (result.TimedOut || result.ExitCode != 0)
            {
                CdsLogger.Warning($"Scheduled task query failed with exit code {result.ExitCode}: {result.StandardError}", "PersistenceMonitor");
                return tasks;
            }

            foreach (string line in result.StandardOutput.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = line.Trim();
                if (trimmed.Length >= 2 && trimmed[0] == '"')
                {
                    int endQuote = trimmed.IndexOf('"', 1);
                    if (endQuote > 1)
                        tasks.Add(trimmed.Substring(1, endQuote - 1));
                }
                else
                {
                    string task = trimmed.Split(',')[0].Trim();
                    if (!string.IsNullOrWhiteSpace(task))
                        tasks.Add(task);
                }
            }

            return tasks;
        }

        private void AnalyzeAndRemediateTask(string taskName)
        {
            try
            {
                ProcessExecutionResult result = SafeProcessRunner.Run(
                    SafeProcessRunner.SchtasksPath,
                    new[] { "/Query", "/TN", taskName, "/FO", "LIST", "/V" },
                    TimeSpan.FromSeconds(15));
                string executablePath = string.Empty;
                foreach (string line in result.StandardOutput.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    const string prefix = "Task To Run:";
                    if (line.TrimStart().StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        executablePath = line[(line.IndexOf(':') + 1)..].Trim();
                        break;
                    }
                }

                executablePath = ExtractExecutablePath(executablePath);
                if (string.IsNullOrEmpty(executablePath) || !File.Exists(executablePath))
                    return;

                if (!ProcessBehaviorPolicy.IsConfiguredExecutablePath(executablePath, _config.whitelisted_processes))
                {
                    CdsLogger.Threat($"Executable in scheduled task is not behavior-allowlisted: {executablePath}", "PersistenceMonitor");
                    if (_config.protection_settings.auto_terminate_threats)
                    {
                        RemoveScheduledTask(taskName);
                        CdsLogger.Audit($"Removed malicious scheduled task: {taskName}", "PersistenceMonitor");
                    }
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to analyze scheduled task: {ex.Message}", "PersistenceMonitor");
            }
        }

        private void RemoveScheduledTask(string taskName)
        {
            try
            {
                ProcessExecutionResult result = SafeProcessRunner.Run(
                    SafeProcessRunner.SchtasksPath,
                    new[] { "/Delete", "/TN", taskName, "/F" },
                    TimeSpan.FromSeconds(15));
                if (result.TimedOut || result.ExitCode != 0)
                    CdsLogger.Error($"Scheduled task deletion failed: {result.StandardError}", "PersistenceMonitor");
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to remove scheduled task {taskName}: {ex.Message}", "PersistenceMonitor");
            }
        }

    }

    #endregion

    #region Main CDS Daemon

    public class CdsDaemon
    {
        private readonly string _configOverride;
        private CdsConfiguration _config;
        private AntiScreenCaptureEngine _screenEngine;
        private AntiKeyloggingEngine _keylogEngine;
        private ProcessInjectionMonitor _injectionMonitor;
        private NetworkProtectionEngine _networkEngine;
        private PersistenceMonitor _persistenceMonitor;
        private WindowsProcessTelemetryCollector _processTelemetry;
        private WindowsEventTelemetryCollector _windowsEventTelemetry;
        private EnterpriseSecurityMonitor _enterpriseSecurity;
        private SensorHealthHeartbeat _daemonHeartbeat;
        private readonly ManualResetEventSlim _stopSignal = new(false);
        private bool _running = false;

        public CdsDaemon(string configPath = null)
        {
            _configOverride = configPath;
            LoadConfiguration();
            InitializeEngines();
        }

        private void LoadConfiguration()
        {
            string currentDirectoryConfig = Path.Combine(Environment.CurrentDirectory, "whitelist.json");
            string bundledConfig = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "whitelist.json");
            string configPath = _configOverride ?? (File.Exists(currentDirectoryConfig) ? currentDirectoryConfig : bundledConfig);

            try
            {
                // Installed/service deployments only trust the DPAPI-protected
                // machine configuration. An unprotected file is accepted only
                // for an explicit test override or an interactive portable run.
                string jsonContent;
                if (!string.IsNullOrWhiteSpace(_configOverride))
                {
                    jsonContent = ReadBoundedConfiguration(configPath);
                }
                else
                {
                    jsonContent = ConfigurationProtector.LoadProtectedConfiguration();
                    if (string.IsNullOrWhiteSpace(jsonContent) && Environment.UserInteractive)
                    {
                        string portablePath = File.Exists(currentDirectoryConfig)
                            ? currentDirectoryConfig
                            : bundledConfig;
                        jsonContent = ReadBoundedConfiguration(portablePath);
                    }
                }
                if (string.IsNullOrWhiteSpace(jsonContent))
                {
                    throw new FileNotFoundException("No BastionOps configuration was found", configPath);
                }

                _config = System.Text.Json.JsonSerializer.Deserialize<CdsConfiguration>(jsonContent)
                    ?? throw new InvalidOperationException("Failed to deserialize configuration");
                
                // Defensive null initialization for missing config sections
                _config.logging ??= new LoggingConfig { enabled = false, log_path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs", "audit.log") };
                _config.telemetry ??= new TelemetryConfig();
                _config.behavioral_detection ??= new BehavioralDetectionConfig();
                _config.process_telemetry ??= new ProcessTelemetryConfig();
                _config.windows_event_telemetry ??= new WindowsEventTelemetryConfig();
                _config.enterprise_security ??= new EnterpriseSecurityConfig();
                _config.protection_settings ??= new ProtectionSettings
                {
                    enable_screen_protection = true,
                    enable_keylog_protection = true,
                    enable_process_injection_protection = true,
                    enable_network_protection = true,
                    enable_persistence_monitor = true,
                    scan_interval_ms = 1000,
                    auto_terminate_threats = false
                };
                _config.whitelisted_processes ??= new List<WhitelistEntry>();
                  _config.network_rules ??= new NetworkRules
                {
                      block_all_outbound_by_default = false,
                      allow_global_outbound_block = false,
                    allowed_dns_resolvers = new List<string> { "1.1.1.1", "8.8.8.8" }
                };
                
                _config.protection_settings.scan_interval_ms = Math.Clamp(
                    _config.protection_settings.scan_interval_ms, 1000, 3600000);

                CdsLogger.Initialize(_config.logging.log_path, _config.logging.enabled);
                TelemetryStore.Initialize(
                    ConfigurationPaths.TelemetryDirectory,
                    _config.telemetry.enabled,
                    _config.telemetry.max_file_size_mb,
                    _config.telemetry.retention_days,
                    _config.telemetry.durable_critical_writes);
                RemoteTelemetryForwarder.Configure(_config.telemetry.remote);
                if (string.IsNullOrWhiteSpace(_configOverride))
                    SensorHealthRegistry.EnablePersistence();
                else
                    SensorHealthRegistry.DisablePersistence();
                CdsLogger.ConfigureBehavioralDetection(_config.behavioral_detection);
                
                CdsLogger.Info($"CDS Configuration loaded successfully. Version: {_config.system_version}", "CDS");
                CdsLogger.Info($"Security Level: {_config.security_level}", "CDS");
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to load configuration: {ex.Message}", "CDS");
                throw;
            }
        }

        private static string ReadBoundedConfiguration(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return null;
            FileInfo info = new(path);
            if (info.Length > 1024 * 1024)
                throw new InvalidDataException("Configuration exceeds the 1 MiB safety limit");
            return File.ReadAllText(path);
        }

        private void InitializeEngines()
        {
            _screenEngine = new AntiScreenCaptureEngine(_config);
            _keylogEngine = new AntiKeyloggingEngine(_config);
            _injectionMonitor = new ProcessInjectionMonitor(_config);
            _networkEngine = new NetworkProtectionEngine(_config);
            _persistenceMonitor = new PersistenceMonitor(_config);
            _processTelemetry = new WindowsProcessTelemetryCollector(_config.process_telemetry);
            _windowsEventTelemetry = new WindowsEventTelemetryCollector(_config.windows_event_telemetry);
            _enterpriseSecurity = new EnterpriseSecurityMonitor(_config.enterprise_security);
        }

        public void Start()
        {
            if (_running)
            {
                CdsLogger.Warning("CDS is already running", "CDS");
                return;
            }

            CdsLogger.Info("=========================================", "CDS");
            CdsLogger.Info("Capability Denial System Starting...", "CDS");
            CdsLogger.Info($"Version: {_config.system_version}", "CDS");
            CdsLogger.Info($"Security Level: {_config.security_level}", "CDS");
            CdsLogger.Info("=========================================", "CDS");

            _running = true;
            _stopSignal.Reset();
            _daemonHeartbeat = new SensorHealthHeartbeat("daemon-lifecycle");

            try
            {
                  bool serviceSession = !Environment.UserInteractive ||
                      System.Diagnostics.Process.GetCurrentProcess().SessionId == 0;
                  if (serviceSession)
                  {
                      // Windows services run in Session 0. UI-bound capture and
                      // keyboard hooks are not valid there and can terminate the
                      // service during boot; the interactive console owns those
                      // sensors when a user session is available.
                      CdsLogger.Info("Service session detected; deferring screen and keyboard hooks to the interactive sensor host.", "CDS");
                  }
                  else
                  {
                      _screenEngine.Start();
                      _keylogEngine.Start();
                  }
                _injectionMonitor.Start();
                _networkEngine.Start();
                _persistenceMonitor.Start();
                _processTelemetry.Start();
                _windowsEventTelemetry.Start();
                _enterpriseSecurity.Start();
                AdvancedInjectionMonitor.StartMonitoring();

                CdsLogger.Info("All protection engines started successfully", "CDS");
                CdsLogger.Info("CDS is now actively protecting the system", "CDS");
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to start CDS engines: {ex.Message}", "CDS");
                Stop();
                throw;
            }
        }

        public void Stop()
        {
            CdsLogger.Info("Stopping CDS...", "CDS");

            _running = false;
            _stopSignal.Set();
            _daemonHeartbeat?.Dispose();
            _daemonHeartbeat = null;

            _screenEngine?.Stop();
            _keylogEngine?.Stop();
            _injectionMonitor?.Stop();
            _networkEngine?.Stop();
            _persistenceMonitor?.Stop();
            _processTelemetry?.Stop();
            _windowsEventTelemetry?.Stop();
            _enterpriseSecurity?.Stop();
            AdvancedInjectionMonitor.StopMonitoring();

            CdsLogger.Info("CDS stopped gracefully", "CDS");
            CdsLogger.Info("=========================================", "CDS");
        }

        public void RunInteractive()
        {
            Start();
            
            CdsLogger.Info("Press any key to stop CDS...", "CDS");
            Console.ReadKey(true);
            
            Stop();
        }

        public void RunAsService()
        {
            Start();
            
            while (_running)
            {
                _stopSignal.Wait(TimeSpan.FromSeconds(1));
            }
        }
    }

    #endregion

    #region Security Enforcer - Process Mitigations & Anti-Debugging

    public static class SecurityEnforcer
    {
        [DllImport("kernel32.dll")]
        private static extern bool IsDebuggerPresent();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CheckRemoteDebuggerPresent(IntPtr hProcess, ref bool isDebuggerPresent);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetProcessMitigationPolicy(int mitigationPolicy, ref PROCESS_MITIGATION_DYNAMIC_CODE_POLICY policy, int size);

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_MITIGATION_DYNAMIC_CODE_POLICY 
        {
            public uint Flags;
        }

        public static void EnforceSecurity()
        {
            try
            {
                // 1. Anti-Debug: Native API Check
                if (IsDebuggerPresent())
                    CdsLogger.Audit("Debugger present; continuing in observable monitor mode.", "SecurityEnforcer");

                bool isRemoteDebugged = false;
                CheckRemoteDebuggerPresent(Process.GetCurrentProcess().Handle, ref isRemoteDebugged);
                if (isRemoteDebugged)
                    CdsLogger.Audit("Remote debugger present; continuing in observable monitor mode.", "SecurityEnforcer");

                // 2. Record analysis tooling for telemetry. A defensive agent
                // must not kill debuggers, packet captures, or administrator tools.
                string[] badProcesses = {
                    "x64dbg", "ollydbg", "cheatengine", "cheatengine-x86_64", 
                    "procmon", "procmon64", "wireshark", "fiddler", 
                    "processhacker", "procdump", "procdump64", "mimikatz", "dumpcap", "autoruns"
                };
                var runningProcesses = Process.GetProcesses();
                foreach (var p in runningProcesses)
                {
                    try
                    {
                        if (badProcesses.Contains(p.ProcessName, StringComparer.OrdinalIgnoreCase))
                            CdsLogger.Info($"Analysis tool observed: {p.ProcessName}", "SecurityEnforcer");
                    }
                    catch { /* Ignore access denied on system processes */ }
                    finally { p.Dispose(); }
                }

                // 3. Process Hardening: Block Dynamic Code Generation (Mitigates some shellcode injection)
                // Flag 1 = ProhibitDynamicCode
                bool mitigationApplied = false;
                bool serviceSession = !Environment.UserInteractive || Process.GetCurrentProcess().SessionId == 0;
                if (serviceSession)
                {
                    // WMI and Event Log providers used by the service may JIT
                    // managed callbacks after OnStart. Applying ProhibitDynamicCode
                    // before those providers are fully initialized can terminate
                    // the process from an asynchronous callback. Keep service
                    // availability deterministic and record the deferred policy;
                    // the kernel boundary and the remaining process hardening stay
                    // active.
                    CdsLogger.Info("Service session detected; dynamic-code mitigation deferred for WMI/Event Log compatibility.", "SecurityEnforcer");
                }
                else if (string.Equals(Process.GetCurrentProcess().ProcessName, "CapabilityDenialSystem", StringComparison.OrdinalIgnoreCase))
                {
                    var policy = new PROCESS_MITIGATION_DYNAMIC_CODE_POLICY { Flags = 1 };
                    mitigationApplied = SetProcessMitigationPolicy(2, ref policy, Marshal.SizeOf(policy)); // 2 = ProcessDynamicCodePolicy
                }
                else
                {
                    CdsLogger.Info("Process mitigation skipped outside the BastionOps executable.", "SecurityEnforcer");
                }

                CdsLogger.Audit($"Process mitigation policy applied: {mitigationApplied}.", "SecurityEnforcer");
            }
            catch (Exception ex)
            {
                CdsLogger.Audit($"Warning: Security enforcement partially failed: {ex.Message}", "SecurityEnforcer");
                StartupDiagnostics.Record("Security enforcement failed", ex);
            }
        }
    }

    #endregion

    #region Configuration Protection (DPAPI)

    public static class ConfigurationProtector
    {
        private static readonly string ConfigPath = ConfigurationPaths.ProtectedConfigPath;
        private const int MaxConfigurationBytes = 1024 * 1024;

        public static void ProtectConfiguration()
        {
            try
            {
                if (!File.Exists(ConfigPath))
                    return;

                if (File.Exists(ConfigPath + ".enc"))
                {
                    // Never silently replace an existing protected policy from a
                    // plaintext file during service startup. Remove a leftover
                    // plaintext copy and require explicit provisioning for edits.
                    File.Delete(ConfigPath);
                    CdsLogger.Warning("Removed unexpected plaintext configuration; protected policy was retained.", "ConfigurationProtector");
                    return;
                }

                ProvisionConfiguration();
            }
            catch (Exception ex)
            {
                CdsLogger.Audit($"Warning: Configuration protection failed: {ex.Message}", "ConfigurationProtector");
            }
        }

        public static bool ProvisionConfiguration()
        {
            string encryptedPath = ConfigPath + ".enc";
            string temporaryPath = encryptedPath + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                if (!File.Exists(ConfigPath))
                    return false;

                FileInfo info = new(ConfigPath);
                if (info.Length <= 0 || info.Length > MaxConfigurationBytes)
                    throw new InvalidDataException("Configuration size is outside the permitted range");

                byte[] plaintext = File.ReadAllBytes(ConfigPath);
                using (System.Text.Json.JsonDocument.Parse(plaintext))
                {
                    // Parse-only validation rejects malformed or non-JSON policy
                    // before it can replace the active encrypted configuration.
                }

                byte[] encrypted = System.Security.Cryptography.ProtectedData.Protect(
                    plaintext,
                    null,
                    System.Security.Cryptography.DataProtectionScope.LocalMachine);

                Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath));
                using (var stream = new FileStream(
                    temporaryPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    64 * 1024,
                    FileOptions.WriteThrough))
                {
                    stream.Write(encrypted, 0, encrypted.Length);
                    stream.Flush(true);
                }

                if (File.Exists(encryptedPath))
                    File.Replace(temporaryPath, encryptedPath, null, true);
                else
                    File.Move(temporaryPath, encryptedPath);

                File.Delete(ConfigPath);
                CdsLogger.Audit("Configuration provisioned and protected via machine-scope DPAPI.", "ConfigurationProtector");
                return true;
            }
            catch (Exception ex)
            {
                try
                {
                    if (File.Exists(temporaryPath))
                        File.Delete(temporaryPath);
                }
                catch
                {
                    // Do not mask the provisioning failure.
                }
                CdsLogger.Error($"Configuration provisioning failed: {ex.Message}", "ConfigurationProtector");
                return false;
            }
        }

        public static string LoadProtectedConfiguration()
        {
            try
            {
                string encPath = ConfigPath + ".enc";
                if (File.Exists(encPath))
                {
                    FileInfo info = new(encPath);
                    if (info.Length <= 0 || info.Length > MaxConfigurationBytes * 2)
                        return null;

                    byte[] encrypted = File.ReadAllBytes(encPath);
                    byte[] plaintext = System.Security.Cryptography.ProtectedData.Unprotect(
                        encrypted, 
                        null, 
                        System.Security.Cryptography.DataProtectionScope.LocalMachine);
                    if (plaintext.Length <= 0 || plaintext.Length > MaxConfigurationBytes)
                        return null;
                    return Encoding.UTF8.GetString(plaintext);
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Audit($"CRITICAL: Failed to load protected config: {ex.Message}", "ConfigurationProtector");
            }
            return null;
        }
    }

    #endregion

    #region File Integrity Monitoring (FIM)

    public static class FileIntegrityMonitor
    {
        private static FileSystemWatcher _watcher;

        public static void StartMonitoring()
        {
            try
            {
                if (_watcher != null)
                    return;

                string cdsDir = ConfigurationPaths.RootDirectory;
                if (!Directory.Exists(cdsDir)) Directory.CreateDirectory(cdsDir);

                _watcher = new FileSystemWatcher(cdsDir)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    IncludeSubdirectories = true,
                    EnableRaisingEvents = true
                };

                _watcher.Changed += OnFileSystemChanged;
                _watcher.Created += OnFileSystemChanged;
                _watcher.Deleted += OnFileSystemChanged;
                _watcher.Renamed += OnFileSystemChanged;

                CdsLogger.Audit("File Integrity Monitoring started on CDS directory.", "FileIntegrityMonitor");
            }
            catch (Exception ex)
            {
                CdsLogger.Audit($"Warning: FIM failed to start: {ex.Message}", "FileIntegrityMonitor");
            }
        }

        public static void StopMonitoring()
        {
            try
            {
                if (_watcher == null)
                    return;

                _watcher.EnableRaisingEvents = false;
                _watcher.Changed -= OnFileSystemChanged;
                _watcher.Created -= OnFileSystemChanged;
                _watcher.Deleted -= OnFileSystemChanged;
                _watcher.Renamed -= OnFileSystemChanged;
                _watcher.Dispose();
                _watcher = null;
                CdsLogger.Audit("File Integrity Monitoring stopped.", "FileIntegrityMonitor");
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Warning: FIM failed to stop: {ex.Message}", "FileIntegrityMonitor");
            }
        }

        private static void OnFileSystemChanged(object sender, FileSystemEventArgs e)
        {
            // Ignore our own log/telemetry files to prevent event loops.
            if (e.FullPath.Contains("audit.log", StringComparison.OrdinalIgnoreCase) ||
                e.FullPath.Contains("events-", StringComparison.OrdinalIgnoreCase) ||
                e.FullPath.Contains("setup.log", StringComparison.OrdinalIgnoreCase))
                return;

            CdsLogger.Threat(
                $"File system change detected in BastionOps directory. File: {e.Name}, ChangeType: {e.ChangeType}",
                "FileIntegrityMonitor");
        }
    }

    #endregion

    #region Advanced ETW/WMI Injection Monitoring

    public static class AdvancedInjectionMonitor
    {
        private static ManagementEventWatcher _moduleLoadWatcher;

        public static void StartMonitoring()
        {
            try
            {
                // Listen to Kernel ETW Module Load events via WMI
                var query = new WqlEventQuery("SELECT * FROM Win32_ModuleLoadTrace");
                _moduleLoadWatcher = new ManagementEventWatcher(query);
                _moduleLoadWatcher.EventArrived += OnModuleLoaded;
                _moduleLoadWatcher.Start();

                CdsLogger.Audit("Kernel-level Module Load monitoring (ETW/WMI) started.", "AdvancedInjectionMonitor");
            }
            catch (Exception ex)
            {
                CdsLogger.Audit($"Warning: ETW Module monitoring failed to start: {ex.Message}", "AdvancedInjectionMonitor");
            }
        }

        public static void StopMonitoring()
        {
            try
            {
                if (_moduleLoadWatcher != null)
                {
                    _moduleLoadWatcher.EventArrived -= OnModuleLoaded;
                    _moduleLoadWatcher.Stop();
                    _moduleLoadWatcher.Dispose();
                    _moduleLoadWatcher = null;
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Failed to stop module-load monitoring: {ex.Message}", "AdvancedInjectionMonitor");
            }
        }

        private static void OnModuleLoaded(object sender, EventArrivedEventArgs e)
        {
            try
            {
                // Extract event data
                string processName = e.NewEvent["ProcessName"]?.ToString()?.ToLower() ?? "";
                string fileName = e.NewEvent["FileName"]?.ToString()?.ToLower() ?? "";

                if (string.IsNullOrEmpty(processName) || string.IsNullOrEmpty(fileName)) return;

                // Define critical system processes we want to protect from injection
                string[] criticalProcesses = { "svchost.exe", "lsass.exe", "explorer.exe", "winlogon.exe", "services.exe" };
                
                if (criticalProcesses.Contains(processName))
                {
                    // Define trusted system directories
                    bool isTrustedPath = fileName.StartsWith(@"c:\windows\system32") || 
                                         fileName.StartsWith(@"c:\windows\syswow64") ||
                                         fileName.StartsWith(@"c:\windows\winsxs");

                    // Define highly suspicious directories (common malware drop zones)
                    bool isSuspiciousPath = fileName.Contains(@"\appdata\") || 
                                            fileName.Contains(@"\temp\") || 
                                            fileName.Contains(@"\downloads\");

                    if (!isTrustedPath && isSuspiciousPath)
                    {
                        CdsLogger.Threat($"Suspicious module load detected. Process: {processName}, Module: {fileName}", "AdvancedInjectionMonitor");
                    }
                    else if (!isTrustedPath)
                    {
                        // Medium confidence: Log it for forensic analysis
                        CdsLogger.Warning($"Untrusted module loaded in critical process. Process: {processName}, Module: {fileName}", "AdvancedInjectionMonitor");
                    }
                }
            }
            catch 
            { 
                // Silently ignore parsing errors to prevent crashing the monitor
            }
        }
    }

    #endregion

    #region Program Entry Point

    class Program
    {
        static void Main(string[] args)
        {
            StartupDiagnostics.InstallGlobalHandlers();
            try
            {
                if (args.Contains("--provision-config"))
                {
                      if (!IsAdministrator())
                      {
                          Console.Error.WriteLine("Provisioning the protected policy requires Administrator privileges.");
                          Environment.ExitCode = 5;
                          return;
                      }
                    bool provisioned = ConfigurationProtector.ProvisionConfiguration();
                    Console.WriteLine(provisioned ? "Configuration provisioned and protected." : "Configuration was not provisioned.");
                    Environment.ExitCode = provisioned ? 0 : 1;
                    return;
                }

                if (args.Contains("--refresh-baseline"))
                {
                    if (!IsAdministrator())
                    {
                        Console.Error.WriteLine("Refreshing the enterprise baseline requires Administrator privileges.");
                        Environment.ExitCode = 5;
                        return;
                    }
                    Environment.ExitCode = EnterpriseSecurityMonitor.RefreshBaseline();
                    return;
                }

                if (args.Contains("--scan-file"))
                {
                    string path = ReadArgumentValue(args, "--scan-file");
                    AmsiScanResult result = AmsiScanner.ScanFile(path);
                    Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(result));
                    Environment.ExitCode = !result.Supported ? 2 : result.Detected ? 10 : string.IsNullOrWhiteSpace(result.Error) ? 0 : 3;
                    return;
                }

                if (args.Contains("--quarantine-file"))
                {
                    if (!IsAdministrator())
                    {
                        Console.Error.WriteLine("La cuarentena requiere privilegios de Administrador.");
                        Environment.ExitCode = 5;
                        return;
                    }
                    string path = ReadArgumentValue(args, "--quarantine-file");
                    string reason = ReadArgumentValue(args, "--reason");
                    QuarantineResult result = new QuarantineManager().QuarantineFile(path, reason, "operator-cli");
                    Console.WriteLine(result.Message);
                    if (result.Success)
                        Console.WriteLine($"Quarantine ID: {result.QuarantineId}");
                    Environment.ExitCode = result.Success ? 0 : 1;
                    return;
                }

                if (args.Contains("--restore-quarantine"))
                {
                    if (!IsAdministrator())
                    {
                        Console.Error.WriteLine("La restauración requiere privilegios de Administrador.");
                        Environment.ExitCode = 5;
                        return;
                    }
                    QuarantineResult result = new QuarantineManager().RestoreFile(ReadArgumentValue(args, "--restore-quarantine"));
                    Console.WriteLine(result.Message);
                    Environment.ExitCode = result.Success ? 0 : 1;
                    return;
                }

                if (args.Contains("--quarantine-list"))
                {
                    foreach (QuarantineItem item in new QuarantineManager().List())
                        Console.WriteLine($"{item.quarantine_id} | {item.quarantined_utc:O} | {item.sha256} | {item.original_path}");
                    return;
                }

                if (args.Contains("--update-verify") || args.Contains("--update-prepare"))
                {
                    string manifestPath = ReadArgumentValue(args, "--update-manifest");
                    string packagePath = ReadArgumentValue(args, "--update-package");
                    string publicKeyPath = ReadArgumentValue(args, "--update-public-key");
                    SignedUpdateManifest manifest = LoadUpdateManifest(manifestPath);
                    string publicKey = File.ReadAllText(publicKeyPath);
                    SignedUpdateVerification verification = SignedUpdateManager.Verify(manifest, packagePath, publicKey);
                    Console.WriteLine(verification.Reason);
                    if (!verification.Valid)
                    {
                        Environment.ExitCode = 1;
                        return;
                    }
                    if (args.Contains("--update-prepare"))
                    {
                        if (!IsAdministrator())
                        {
                            Console.Error.WriteLine("Preparar una actualización requiere privilegios de Administrador.");
                            Environment.ExitCode = 5;
                            return;
                        }
                        string installDirectory = ReadArgumentValue(args, "--install-directory");
                        if (string.IsNullOrWhiteSpace(installDirectory))
                            installDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BastionOps");
                        SignedUpdateTransaction transaction = SignedUpdateManager.Prepare(manifest, packagePath, publicKey, installDirectory);
                        Console.WriteLine($"Update journal: {transaction.JournalPath}");
                    }
                    return;
                }

                if (args.Contains("--update-apply") || args.Contains("--update-rollback"))
                {
                    if (!IsAdministrator())
                    {
                        Console.Error.WriteLine("Aplicar o revertir una actualización requiere privilegios de Administrador.");
                        Environment.ExitCode = 5;
                        return;
                    }
                    SignedUpdateTransaction transaction = SignedUpdateManager.ReadTransaction(ReadArgumentValue(args, "--update-journal"));
                    string installDirectory = ReadArgumentValue(args, "--install-directory");
                    if (string.IsNullOrWhiteSpace(installDirectory))
                        installDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BastionOps");
                    if (args.Contains("--update-apply"))
                        SignedUpdateManager.Apply(transaction, installDirectory);
                    else
                        SignedUpdateManager.Rollback(transaction, installDirectory);
                    Console.WriteLine("Update operation completed.");
                    return;
                }

                if (args.Contains("--control-action"))
                {
                    string action = ReadArgumentValue(args, "--control-action");
                    Environment.ExitCode = ControlPanelActions.ExecuteElevatedAction(action);
                    return;
                }

                if (args.Contains("--analyze") || args.Contains("-a"))
                {
                    TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, true, 25, 14);
                    Console.WriteLine(TelemetryStore.Summarize(TimeSpan.FromDays(1)).ToDisplayString());
                    IReadOnlyList<IncidentRecord> incidents = TelemetryStore.ReadRecentIncidents(TimeSpan.FromDays(1));
                    Console.WriteLine($"Recent incidents: {incidents.Count}");
                    foreach (IncidentRecord incident in incidents.Take(20))
                        Console.WriteLine($"  {incident.ToDisplayString()}");
                    return;
                }

                if (args.Contains("--incidents"))
                {
                    TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, true, 25, 14);
                    IReadOnlyList<IncidentRecord> incidents = TelemetryStore.ReadRecentIncidents(TimeSpan.FromDays(7));
                    if (incidents.Count == 0)
                    {
                        Console.WriteLine("No incidents found in the last 7 days.");
                        return;
                    }

                    foreach (IncidentRecord incident in incidents.Take(100))
                        Console.WriteLine(incident.ToDisplayString());
                    return;
                }

                if (args.Contains("--integrity"))
                {
                    TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, true, 25, 14);
                    Console.WriteLine(TelemetryStore.VerifyIntegrity(TimeSpan.FromDays(14)).ToDisplayString());
                    return;
                }

                if (args.Contains("--health"))
                {
                    SensorHealthRegistry.EnablePersistence();
                    Console.WriteLine(SensorHealthRegistry.Snapshot().ToDisplayString());
                    return;
                }

                if (args.Contains("--service") || args.Contains("-s"))
                {
                    // ServiceBase performs the SCM handshake. A plain while-loop
                    // is not a Windows service and can time out during boot.
                    ServiceBase.Run(new BastionOpsWindowsService());
                    return;
                }

              if (args.Contains("--control") || args.Contains("--open-control") || args.Contains("--tray") || args.Contains("-t") ||
                  (args.Length == 0 && Environment.UserInteractive))
                {
                    // The control panel is intentionally independent from the
                    // protection lifetime. It observes and controls the service;
                    // it must never host a second daemon in the user session.
                    Application.EnableVisualStyles();
                    Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
                    Application.SetCompatibleTextRenderingDefault(false);
                    using var controlPanel = new CdsTrayApp();
                    Application.Run(controlPanel);
                    return;
                }

              if (!Environment.UserInteractive)
              {
                  // A non-interactive launch without an explicit mode is most
                  // likely SCM or a scheduled host. Keep it service-shaped
                  // instead of starting a console loop that cannot be seen.
                  ServiceBase.Run(new BastionOpsWindowsService());
                  return;
              }

              Console.WriteLine("[1] Starting BastionOps interactive daemon...");
                BastionOpsBootstrap.Initialize();
                Console.WriteLine("[2] Bootstrap completed.");

                Console.WriteLine("[6] All modules initialized successfully!");
                Console.OutputEncoding = Encoding.UTF8;

                Console.WriteLine("==============================================");
                Console.WriteLine("   CAPABILITY DENIAL SYSTEM (CDS) v2.1");
                Console.WriteLine("   Advanced Host-Based Protection");
                Console.WriteLine("==============================================");
                Console.WriteLine();

                CdsDaemon daemon = new CdsDaemon();
                daemon.RunInteractive();
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Fatal startup failure: {ex.Message}", "Program");
                if (Environment.UserInteractive)
                    Console.WriteLine($"[FATAL ERROR] {ex.Message}");
                Environment.Exit(1);
            }
        }

        private static string ReadArgumentValue(string[] args, string argumentName)
        {
            if (args == null || string.IsNullOrWhiteSpace(argumentName))
                return string.Empty;
            for (int index = 0; index < args.Length - 1; index++)
            {
                if (string.Equals(args[index], argumentName, StringComparison.OrdinalIgnoreCase))
                    return args[index + 1] ?? string.Empty;
            }
            return string.Empty;
        }

        private static SignedUpdateManifest LoadUpdateManifest(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                throw new FileNotFoundException("No se encontró el manifiesto de actualización.", path);
            return System.Text.Json.JsonSerializer.Deserialize<SignedUpdateManifest>(File.ReadAllText(path))
                ?? throw new InvalidDataException("El manifiesto de actualización no es válido.");
        }

        private static bool IsAdministrator()
        {
            if (!OperatingSystem.IsWindows())
                return false;
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    #endregion
}
