using System;
using System.IO;
using System.Runtime.InteropServices;

namespace CapabilityDenialSystem
{
    public sealed class AmsiScanResult
    {
        public bool Supported { get; init; }
        public bool Detected { get; init; }
        public int ResultCode { get; init; }
        public long ScannedBytes { get; init; }
        public string Error { get; init; } = string.Empty;
    }

    public static class AmsiScanner
    {
        private const int AmsiResultDetected = 0x8000;
        private const int BufferSize = 1024 * 1024;
        private const long MaxScanBytes = 64L * 1024 * 1024;

        public static AmsiScanResult ScanFile(string path)
        {
            if (!OperatingSystem.IsWindows())
                return Unsupported("AMSI solo está disponible en Windows.");
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return Unsupported("El archivo no existe.");

            try
            {
                using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (stream.Length <= 0 || stream.Length > MaxScanBytes)
                    return Unsupported("El archivo está fuera del límite de escaneo AMSI de 64 MiB.");

                int resultCode = 0;
                long scanned = 0;
                byte[] buffer = new byte[BufferSize];
                int hr = AmsiInitialize("BastionOps", out IntPtr context);
                if (hr < 0)
                    return Unsupported($"AmsiInitialize HRESULT=0x{hr:X8}");
                try
                {
                    hr = AmsiOpenSession(context, out IntPtr session);
                    if (hr < 0)
                        return Unsupported($"AmsiOpenSession HRESULT=0x{hr:X8}");
                    try
                    {
                        int read;
                        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                        {
                            scanned += read;
                            hr = ScanBuffer(context, session, buffer, read, path, out resultCode);
                            if (hr < 0)
                                return new AmsiScanResult { Supported = true, ResultCode = hr, ScannedBytes = scanned, Error = $"AmsiScanBuffer HRESULT=0x{hr:X8}" };
                            if (resultCode >= AmsiResultDetected)
                                return new AmsiScanResult { Supported = true, Detected = true, ResultCode = resultCode, ScannedBytes = scanned };
                        }
                        return new AmsiScanResult { Supported = true, Detected = resultCode >= AmsiResultDetected, ResultCode = resultCode, ScannedBytes = scanned };
                    }
                    finally
                    {
                        AmsiCloseSession(context, session);
                    }
                }
                finally
                {
                    AmsiUninitialize(context);
                }
            }
            catch (Exception ex)
            {
                return new AmsiScanResult { Supported = true, Error = ex.Message };
            }
        }

        private static int ScanBuffer(IntPtr context, IntPtr session, byte[] buffer, int count, string contentName, out int resultCode)
        {
            GCHandle handle = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            try
            {
                return AmsiScanBuffer(context, handle.AddrOfPinnedObject(), (uint)count, contentName, session, out resultCode);
            }
            finally
            {
                handle.Free();
            }
        }

        private static AmsiScanResult Unsupported(string error) => new() { Supported = false, Error = error };

        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        private static extern int AmsiInitialize(string appName, out IntPtr amsiContext);

        [DllImport("amsi.dll")]
        private static extern void AmsiUninitialize(IntPtr amsiContext);

        [DllImport("amsi.dll")]
        private static extern int AmsiOpenSession(IntPtr amsiContext, out IntPtr session);

        [DllImport("amsi.dll")]
        private static extern void AmsiCloseSession(IntPtr amsiContext, IntPtr session);

        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        private static extern int AmsiScanBuffer(
            IntPtr amsiContext,
            IntPtr buffer,
            uint length,
            string contentName,
            IntPtr session,
            out int result);
    }
}
