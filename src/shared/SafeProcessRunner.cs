using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace CapabilityDenialSystem
{
    public sealed record ProcessExecutionResult(
        int ExitCode,
        string StandardOutput,
        string StandardError,
        bool TimedOut);

    /// <summary>
    /// Runs fixed Windows utilities without invoking a shell or concatenating
    /// untrusted values into a command line. Arguments are passed through
    /// ProcessStartInfo.ArgumentList.
    /// </summary>
    public static class SafeProcessRunner
    {
        public static ProcessExecutionResult Run(
            string fileName,
            IEnumerable<string> arguments,
            TimeSpan timeout)
        {
            return RunAsync(fileName, arguments, timeout).GetAwaiter().GetResult();
        }

        public static async Task<ProcessExecutionResult> RunAsync(
            string fileName,
            IEnumerable<string> arguments,
            TimeSpan timeout)
        {
            if (string.IsNullOrWhiteSpace(fileName))
                throw new ArgumentException("Executable path is required.", nameof(fileName));

            if (timeout <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(timeout));

            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WorkingDirectory = Environment.SystemDirectory
                }
            };

            foreach (string argument in arguments ?? Enumerable.Empty<string>())
                process.StartInfo.ArgumentList.Add(argument ?? string.Empty);

            if (!process.Start())
                throw new InvalidOperationException($"Unable to start '{fileName}'.");

            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            using var timeoutCts = new CancellationTokenSource(timeout);
            bool exited = false;

            try
            {
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                exited = true;
            }
            catch (OperationCanceledException)
            {
                try
                {
                    if (!process.HasExited)
                        process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // The timeout is still reported; cleanup is best effort.
                }
            }

            string stdout = await stdoutTask.ConfigureAwait(false);
            string stderr = await stderrTask.ConfigureAwait(false);
            return new ProcessExecutionResult(
                exited && process.HasExited ? process.ExitCode : -1,
                stdout,
                stderr,
                !exited);
        }

        public static string NetshPath => Path.Combine(Environment.SystemDirectory, "netsh.exe");

        public static string SchtasksPath => Path.Combine(Environment.SystemDirectory, "schtasks.exe");
    }
}
