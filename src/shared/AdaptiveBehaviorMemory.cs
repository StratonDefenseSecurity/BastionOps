using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CapabilityDenialSystem
{
    /// <summary>
    /// Small, bounded online model for behavior context. It is intentionally
    /// not a free-running learner: raw events never change the model. Only an
    /// explicit, deduplicated operator label may update it.
    /// </summary>
    public sealed class AdaptiveFeatureVector
    {
        public const string TacticDiversity = "tactic_diversity";
        public const string ElevatedSeverity = "elevated_severity";
        public const string Execution = "execution";
        public const string CredentialAccess = "credential_access";
        public const string Persistence = "persistence";
        public const string Injection = "injection";
        public const string DefenseEvasion = "defense_evasion";
        public const string CommandControl = "command_control";
        public const string Collection = "collection";
        public const string IndependentSources = "independent_sources";
        public const string Duplicate = "duplicate";

        private static readonly string[] KnownNames =
        {
            TacticDiversity, ElevatedSeverity, Execution, CredentialAccess,
            Persistence, Injection, DefenseEvasion, CommandControl, Collection,
            IndependentSources, Duplicate
        };

        private readonly IReadOnlyDictionary<string, double> _values;

        public AdaptiveFeatureVector(IReadOnlyDictionary<string, double> values)
        {
            var normalized = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (string name in KnownNames)
            {
                double value = values != null && values.TryGetValue(name, out double candidate)
                    ? candidate
                    : 0;
                normalized[name] = double.IsFinite(value) ? Math.Clamp(value, 0, 1) : 0;
            }
            _values = new ReadOnlyDictionary<string, double>(normalized);
        }

        public IReadOnlyDictionary<string, double> Values => _values;
        public static IReadOnlyList<string> KnownFeatures => KnownNames;

        public static AdaptiveFeatureVector From(SecurityObservation observation, RiskAssessment assessment)
        {
            string severity = observation?.Severity ?? string.Empty;
            var tactics = new HashSet<string>(assessment?.Tactics ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            var factors = new HashSet<string>(assessment?.Factors ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            return new AdaptiveFeatureVector(new Dictionary<string, double>(StringComparer.Ordinal)
            {
                [TacticDiversity] = Math.Min(1, tactics.Count / 5.0),
                [ElevatedSeverity] = severity.Equals("WARNING", StringComparison.OrdinalIgnoreCase) ||
                                     severity.Equals("THREAT", StringComparison.OrdinalIgnoreCase) ||
                                     severity.Equals("ERROR", StringComparison.OrdinalIgnoreCase) ? 1 : 0,
                [Execution] = tactics.Contains("EXECUTION") ? 1 : 0,
                [CredentialAccess] = tactics.Contains("CREDENTIAL_ACCESS") ? 1 : 0,
                [Persistence] = tactics.Contains("PERSISTENCE") ? 1 : 0,
                [Injection] = tactics.Contains("INJECTION") ? 1 : 0,
                [DefenseEvasion] = tactics.Contains("DEFENSE_EVASION") ? 1 : 0,
                [CommandControl] = tactics.Contains("COMMAND_CONTROL") ? 1 : 0,
                [Collection] = tactics.Contains("COLLECTION") ? 1 : 0,
                [IndependentSources] = factors.Contains("independent-source-corroboration") ? 1 : 0,
                [Duplicate] = assessment?.IsDuplicate == true ? 1 : 0
            });
        }
    }

    public sealed class AdaptivePrediction
    {
        public double Score { get; init; }
        public double Confidence { get; init; }
        public bool LearningFrozen { get; init; }
        public int ModelUpdates { get; init; }
        public string FreezeReason { get; init; } = string.Empty;
    }

    public sealed class AdaptiveLearningResult
    {
        public bool Accepted { get; init; }
        public string Reason { get; init; } = string.Empty;
        public int ModelUpdates { get; init; }
    }

    public sealed class AdaptiveMemorySnapshot
    {
        public int version { get; init; } = 1;
        public double bias { get; init; }
        public Dictionary<string, double> weights { get; init; } = new(StringComparer.Ordinal);
        public int updates { get; init; }
    }

    public sealed class AdaptiveBehaviorMemory
    {
        private const double MaxWeight = 3.0;
        private const double MaxBias = 2.5;
        private const int MaxFeedbackPerHour = 16;
        private readonly object _sync = new();
        private readonly Dictionary<string, double> _weights = new(StringComparer.Ordinal);
        private readonly Queue<DateTime> _feedbackTimes = new();
        private readonly HashSet<string> _feedbackIds = new(StringComparer.OrdinalIgnoreCase);
        private readonly double _learningRate;
        private double _bias;
        private int _updates;
        private string _freezeReason = string.Empty;

        public AdaptiveBehaviorMemory(double learningRate = 0.08)
        {
            _learningRate = Math.Clamp(learningRate, 0.01, 0.25);
            foreach (string name in AdaptiveFeatureVector.KnownFeatures)
                _weights[name] = 0;
        }

        public bool HasLearned
        {
            get { lock (_sync) return _updates > 0; }
        }

        public AdaptivePrediction Predict(AdaptiveFeatureVector vector)
        {
            if (vector == null)
                throw new ArgumentNullException(nameof(vector));

            lock (_sync)
            {
                double linear = _bias;
                foreach ((string name, double value) in vector.Values)
                    linear += _weights[name] * value;
                double score = Sigmoid(linear);
                return new AdaptivePrediction
                {
                    Score = Math.Round(score, 4),
                    Confidence = Math.Round(Math.Clamp(Math.Abs(score - 0.5) * 2, 0, 1), 4),
                    LearningFrozen = !string.IsNullOrEmpty(_freezeReason),
                    FreezeReason = _freezeReason,
                    ModelUpdates = _updates
                };
            }
        }

        public AdaptiveLearningResult Learn(
            AdaptiveFeatureVector vector,
            bool malicious,
            string feedbackId,
            bool telemetryIntegrityHealthy,
            bool sensorHealthHealthy)
        {
            if (vector == null)
                return Reject("feature-vector-missing");
            if (string.IsNullOrWhiteSpace(feedbackId) || feedbackId.Length > 128)
                return Reject("explicit-feedback-id-required");
            if (!telemetryIntegrityHealthy)
                return RejectAndFreeze("telemetry-integrity-unhealthy");
            if (!sensorHealthHealthy)
                return RejectAndFreeze("sensor-health-unhealthy");

            lock (_sync)
            {
                DateTime now = DateTime.UtcNow;
                while (_feedbackTimes.Count > 0 && now - _feedbackTimes.Peek() > TimeSpan.FromHours(1))
                    _feedbackTimes.Dequeue();
                if (_feedbackIds.Contains(feedbackId))
                    return Reject("feedback-id-already-used");
                if (_feedbackTimes.Count >= MaxFeedbackPerHour)
                    return Reject("feedback-rate-limit");

                double score = PredictUnsafe(vector);
                double gradient = (malicious ? 1.0 : 0.0) - score;
                foreach ((string name, double value) in vector.Values)
                    _weights[name] = Math.Clamp(_weights[name] + (_learningRate * gradient * value), -MaxWeight, MaxWeight);
                _bias = Math.Clamp(_bias + (_learningRate * gradient), -MaxBias, MaxBias);
                _feedbackTimes.Enqueue(now);
                _feedbackIds.Add(feedbackId);
                _updates++;
                _freezeReason = string.Empty;
                return new AdaptiveLearningResult { Accepted = true, Reason = "accepted", ModelUpdates = _updates };
            }
        }

        public void FreezeLearning(string reason)
        {
            lock (_sync)
                _freezeReason = string.IsNullOrWhiteSpace(reason) ? "operator-freeze" : reason[..Math.Min(128, reason.Length)];
        }

        public AdaptiveMemorySnapshot ExportSnapshot()
        {
            lock (_sync)
            {
                return new AdaptiveMemorySnapshot
                {
                    bias = _bias,
                    updates = _updates,
                    weights = new Dictionary<string, double>(_weights, StringComparer.Ordinal)
                };
            }
        }

        public bool TryImportSnapshot(AdaptiveMemorySnapshot snapshot)
        {
            if (snapshot == null || snapshot.version != 1 || snapshot.weights == null ||
                snapshot.weights.Keys.Any(x => !AdaptiveFeatureVector.KnownFeatures.Contains(x, StringComparer.Ordinal)) ||
                snapshot.weights.Values.Any(x => !double.IsFinite(x) || Math.Abs(x) > MaxWeight) ||
                !double.IsFinite(snapshot.bias) || Math.Abs(snapshot.bias) > MaxBias || snapshot.updates < 0)
                return false;

            lock (_sync)
            {
                foreach (string name in AdaptiveFeatureVector.KnownFeatures)
                    _weights[name] = snapshot.weights.TryGetValue(name, out double value) ? value : 0;
                _bias = snapshot.bias;
                _updates = Math.Min(snapshot.updates, 1_000_000);
                _freezeReason = string.Empty;
                return true;
            }
        }

        public bool SaveProtected(string path)
        {
            if (!IsSafePath(path))
                return false;
            try
            {
                string json = JsonSerializer.Serialize(ExportSnapshot());
                byte[] protectedBytes = ProtectForHost(Encoding.UTF8.GetBytes(json));
                string directory = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);
                File.WriteAllBytes(path, protectedBytes);
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public bool TryLoadProtected(string path)
        {
            if (!IsSafePath(path) || !File.Exists(path))
                return false;
            try
            {
                byte[] protectedBytes = File.ReadAllBytes(path);
                byte[] clearBytes = UnprotectForHost(protectedBytes);
                AdaptiveMemorySnapshot snapshot = JsonSerializer.Deserialize<AdaptiveMemorySnapshot>(clearBytes);
                return TryImportSnapshot(snapshot);
            }
            catch
            {
                return false;
            }
        }

        // Windows: DPAPI bound to the machine. Linux has no DPAPI; the file
        // lives in /var/lib/bastionops (root, 0700) and is written 0600.
        private static byte[] ProtectForHost(byte[] clear) => OperatingSystem.IsWindows()
            ? ProtectedData.Protect(clear, null, DataProtectionScope.LocalMachine)
            : clear;

        private static byte[] UnprotectForHost(byte[] stored) => OperatingSystem.IsWindows()
            ? ProtectedData.Unprotect(stored, null, DataProtectionScope.LocalMachine)
            : stored;

        private AdaptiveLearningResult Reject(string reason) => new() { Accepted = false, Reason = reason };

        private AdaptiveLearningResult RejectAndFreeze(string reason)
        {
            FreezeLearning(reason);
            return Reject(reason);
        }

        private double PredictUnsafe(AdaptiveFeatureVector vector)
        {
            double linear = _bias;
            foreach ((string name, double value) in vector.Values)
                linear += _weights[name] * value;
            return Sigmoid(linear);
        }

        private static double Sigmoid(double value) => 1.0 / (1.0 + Math.Exp(-Math.Clamp(value, -20, 20)));

        private static bool IsSafePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return false;
            try
            {
                string requested = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
                string root = Path.GetFullPath(ConfigurationPaths.RootDirectory).TrimEnd(Path.DirectorySeparatorChar);
                string temp = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar);
                return requested.StartsWith(root, StringComparison.OrdinalIgnoreCase) ||
                       requested.StartsWith(temp, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
    }
}
