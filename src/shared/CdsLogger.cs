using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace CapabilityDenialSystem
{
    #region Logger

    public static class CdsLogger
    {
        private static string _logPath = Path.Combine(ConfigurationPaths.LogDirectory, "audit.log");
        private static readonly object _lockObj = new object();
        private static bool _enabled = true;
        private static BehavioralRiskEngine _riskEngine = new();
        private static IncidentManager _incidentManager = new();

        public static void ConfigureBehavioralDetection(BehavioralDetectionConfig config)
        {
            _riskEngine.Configure(config ?? new BehavioralDetectionConfig());
            _riskEngine.AdaptiveMemory.TryLoadProtected(ConfigurationPaths.AdaptiveMemoryPath);
            _incidentManager = new IncidentManager();
        }

        public static AdaptiveLearningResult LearnFromFeedback(
            SecurityObservation observation,
            RiskAssessment assessment,
            bool malicious,
            string feedbackId,
            bool telemetryIntegrityHealthy = true,
            bool sensorHealthHealthy = true)
        {
            AdaptiveLearningResult result = _riskEngine.LearnFromFeedback(
                observation, assessment, malicious, feedbackId,
                telemetryIntegrityHealthy, sensorHealthHealthy);
            if (result.Accepted)
                _riskEngine.AdaptiveMemory.SaveProtected(ConfigurationPaths.AdaptiveMemoryPath);
            return result;
        }

        public static void Initialize(string logPath, bool enabled = true)
        {
            _logPath = ConfigurationPaths.SafeLogPath(logPath);
            _enabled = enabled;
            try
            {
                string dir = Path.GetDirectoryName(_logPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ERROR] Failed to create log directory: {ex.Message}");
            }
        }

        public static void Log(string level, string message, string source = "CDS")
        {
            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff");
            string safeLevel = Sanitize(level, 32);
            string safeSource = Sanitize(source, 96);
            string safeMessage = Sanitize(message, 4096);
            string logEntry = $"[{timestamp}] [{safeLevel}] [{safeSource}] {safeMessage}";
            
            lock (_lockObj)
            {
                try
                {
                    if (_enabled)
                    {
                        using var stream = new FileStream(
                            _logPath,
                            FileMode.Append,
                            FileAccess.Write,
                            FileShare.ReadWrite);
                        using var writer = new StreamWriter(stream, Encoding.UTF8);
                        writer.WriteLine(logEntry);
                    }
                    Console.WriteLine(logEntry);
                    RiskAssessment assessment = _riskEngine.Observe(new SecurityObservation(
                        DateTime.UtcNow,
                        safeLevel,
                        safeSource,
                        safeMessage));
                    IncidentRecord incident = _incidentManager.Observe(
                        new SecurityObservation(DateTime.UtcNow, safeLevel, safeSource, safeMessage),
                        assessment);
                    TelemetryStore.Publish(safeLevel, safeSource, safeMessage, assessment, incident?.incident_id);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[{timestamp}] [ERROR] [Logger] Failed to write log: {ex.Message}");
                }
            }
        }

        public static void Info(string message, string source = "CDS") => Log("INFO", message, source);
        public static void Warning(string message, string source = "CDS") => Log("WARNING", message, source);
        public static void Error(string message, string source = "CDS") => Log("ERROR", message, source);
        public static void Audit(string message, string source = "AUDIT") => Log("AUDIT", message, source);
        public static void Threat(string message, string source = "THREAT") => Log("THREAT", message, source);

        private static string Sanitize(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            string clean = new string(value.Where(c => !char.IsControl(c) || c is '\t').ToArray());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }

    #endregion

    #region Hash Utility

    public static class HashUtility
    {
        public static string ComputeSha256(string filePath)
        {
            try
            {
                using (SHA256 sha256 = SHA256.Create())
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    byte[] hashBytes = sha256.ComputeHash(fs);
                    return BitConverter.ToString(hashBytes).Replace("-", "").ToLowerInvariant();
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to compute hash for {filePath}: {ex.Message}", "HashUtility");
                return string.Empty;
            }
        }

        public static bool VerifyFileHash(string filePath, string expectedHash)
        {
            if (string.IsNullOrEmpty(filePath) || string.IsNullOrEmpty(expectedHash))
                return false;

            string actualHash = ComputeSha256(filePath);
            return actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase);
        }
    }

    #endregion
}
