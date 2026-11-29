using System;
using System.Collections.Generic;
using System.Linq;

namespace CapabilityDenialSystem
{
    public sealed class BehavioralDetectionConfig
    {
        public bool enabled { get; set; } = true;
        public int window_seconds { get; set; } = 300;
        public double suspicious_threshold { get; set; } = 6.0;
        public double high_confidence_threshold { get; set; } = 10.0;
        public int max_events { get; set; } = 512;
        public int duplicate_suppression_seconds { get; set; } = 15;
        public bool adaptive_memory_enabled { get; set; } = true;
        public double adaptive_bonus_max { get; set; } = 1.25;
        public double adaptive_learning_rate { get; set; } = 0.08;
    }

    public sealed record SecurityObservation(
        DateTime TimestampUtc,
        string Severity,
        string Source,
        string Message);

    public sealed class RiskAssessment
    {
        public double Score { get; init; }
        public double Confidence { get; init; }
        public double AdaptiveScore { get; init; }
        public string Verdict { get; init; } = "NORMAL";
        public bool IsDuplicate { get; init; }
        public bool ShouldAlert { get; init; }
        public IReadOnlyList<string> Tactics { get; init; } = Array.Empty<string>();
        public IReadOnlyList<string> Factors { get; init; } = Array.Empty<string>();

        public string ToCompactString()
        {
            string tactics = string.Join(",", Tactics);
            string factors = string.Join(";", Factors);
            return $"verdict={Verdict};score={Score:0.00};confidence={Confidence:0.00};tactics={tactics};factors={factors}";
        }
    }

    /// <summary>
    /// Correlates weak, explainable Windows signals over a bounded time window.
    /// This deliberately does not execute commands, terminate processes, or
    /// inspect secrets; it produces an assessment for telemetry and operator
    /// review. The design follows behavior invariants instead of file hashes so
    /// it remains useful against polymorphic and AI-assisted malware.
    /// </summary>
    public sealed class BehavioralRiskEngine
    {
        private sealed record ClassifiedObservation(
            SecurityObservation Observation,
            string Fingerprint,
            IReadOnlyList<string> Tactics,
            double BaseWeight);

        private static readonly (string Tactic, string[] Tokens, double Weight)[] Rules =
        {
            ("EXECUTION", new[] { "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "installutil", "script_interpreter", "lolbin", "scripted_child_process" }, 1.4),
            ("CREDENTIAL_ACCESS", new[] { "credential", "password", "browser cookie", "cookie", "dpapi", "lsass", "vault", "secret" }, 2.8),
            ("PERSISTENCE", new[] { "runonce", "currentversion\\run", "scheduled task", "schtasks", "startup", "service created", "persistence" }, 2.2),
            ("INJECTION", new[] { "injection", "virtualalloc", "writeprocessmemory", "remote thread", "writable-executable", "module load" }, 2.7),
            ("DEFENSE_EVASION", new[] { "bypass", "tamper", "disable firewall", "disable defender", "obfuscat", "encoded", "encoded_or_hidden", "user_writable_path", "masquerad", "debugger detected" }, 1.8),
            ("COMMAND_CONTROL", new[] { "c2", "command and control", "outbound connection", "suspicious network connection", "network connection detected", "dns tunnel", "socket", "beacon", "remote endpoint", "remote_script_or_download" }, 1.8),
            ("COLLECTION", new[] { "screen capture", "keyboard hook", "keylog", "clipboard", "input capture" }, 1.8)
        };

        private readonly object _sync = new();
        private readonly Queue<ClassifiedObservation> _observations = new();
        private readonly Dictionary<string, DateTime> _lastSeen = new(StringComparer.Ordinal);
        private BehavioralDetectionConfig _config;
        private AdaptiveBehaviorMemory _adaptiveMemory;

        public AdaptiveBehaviorMemory AdaptiveMemory => _adaptiveMemory;

        public BehavioralRiskEngine(BehavioralDetectionConfig config = null)
        {
            _config = Normalize(config ?? new BehavioralDetectionConfig());
            _adaptiveMemory = new AdaptiveBehaviorMemory(_config.adaptive_learning_rate);
        }

        public void Configure(BehavioralDetectionConfig config)
        {
            lock (_sync)
            {
                _config = Normalize(config ?? new BehavioralDetectionConfig());
                _observations.Clear();
                _lastSeen.Clear();
                _adaptiveMemory = new AdaptiveBehaviorMemory(_config.adaptive_learning_rate);
            }
        }

        public RiskAssessment Observe(SecurityObservation observation)
        {
            if (observation == null)
                throw new ArgumentNullException(nameof(observation));

            DateTime timestamp = observation.TimestampUtc == default
                ? DateTime.UtcNow
                : observation.TimestampUtc.ToUniversalTime();
            var normalized = observation with
            {
                TimestampUtc = timestamp,
                Severity = Clean(observation.Severity, 32),
                Source = Clean(observation.Source, 96),
                Message = Clean(observation.Message, 4096)
            };

            lock (_sync)
            {
                if (!_config.enabled)
                    return EmptyAssessment();

                RemoveExpired(normalized.TimestampUtc);
                (IReadOnlyList<string> tactics, double baseWeight) = Classify(normalized);
                string fingerprint = CreateFingerprint(normalized, tactics);
                bool duplicate = _lastSeen.TryGetValue(fingerprint, out DateTime previous) &&
                                 normalized.TimestampUtc.Subtract(previous).TotalSeconds < _config.duplicate_suppression_seconds;
                _lastSeen[fingerprint] = normalized.TimestampUtc;

                if (!duplicate && (tactics.Count > 0 || IsElevated(normalized.Severity)))
                {
                    _observations.Enqueue(new ClassifiedObservation(normalized, fingerprint, tactics, baseWeight));
                    while (_observations.Count > _config.max_events)
                        _observations.Dequeue();
                }

                return ApplyAdaptiveMemory(normalized, BuildAssessment(normalized.TimestampUtc, normalized.Severity, tactics, duplicate));
            }
        }

        public AdaptiveLearningResult LearnFromFeedback(
            SecurityObservation observation,
            RiskAssessment assessment,
            bool malicious,
            string feedbackId,
            bool telemetryIntegrityHealthy = true,
            bool sensorHealthHealthy = true)
        {
            if (observation == null || assessment == null)
                return new AdaptiveLearningResult { Accepted = false, Reason = "observation-or-assessment-missing" };
            if (!_config.adaptive_memory_enabled)
                return new AdaptiveLearningResult { Accepted = false, Reason = "adaptive-memory-disabled" };
            return _adaptiveMemory.Learn(
                AdaptiveFeatureVector.From(observation, assessment),
                malicious,
                feedbackId,
                telemetryIntegrityHealthy,
                sensorHealthHealthy);
        }

        public void Reset()
        {
            lock (_sync)
            {
                _observations.Clear();
                _lastSeen.Clear();
            }
        }

        private RiskAssessment BuildAssessment(DateTime now, string currentSeverity, IReadOnlyList<string> currentTactics, bool duplicate)
        {
            var active = _observations.ToArray();
            bool currentSignal = currentTactics.Count > 0 || IsElevated(currentSeverity);
            if (!currentSignal)
            {
                return new RiskAssessment
                {
                    Verdict = "NORMAL",
                    Tactics = Array.Empty<string>(),
                    Factors = Array.Empty<string>()
                };
            }

            var tactics = active.SelectMany(x => x.Tactics)
                .Concat(currentTactics)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(x => x, StringComparer.Ordinal)
                .ToArray();
            var factors = new List<string>();
            double score = 0;

            foreach (ClassifiedObservation item in active)
            {
                double ageSeconds = Math.Max(0, now.Subtract(item.Observation.TimestampUtc).TotalSeconds);
                double decay = Math.Exp(-ageSeconds / Math.Max(30, _config.window_seconds));
                score += item.BaseWeight * decay;
            }

            if (tactics.Length > 1)
            {
                double diversityBonus = Math.Min(3.5, (tactics.Length - 1) * 0.75);
                score += diversityBonus;
                factors.Add($"tactic-diversity:{tactics.Length}");
            }

            AddCombinationBonus(tactics, "CREDENTIAL_ACCESS", "PERSISTENCE", 2.5, "credential-access-plus-persistence", factors, ref score);
            AddCombinationBonus(tactics, "INJECTION", "COMMAND_CONTROL", 2.5, "injection-plus-command-control", factors, ref score);
            AddCombinationBonus(tactics, "EXECUTION", "COMMAND_CONTROL", 1.6, "execution-plus-command-control", factors, ref score);
            AddCombinationBonus(tactics, "COLLECTION", "COMMAND_CONTROL", 1.8, "collection-plus-command-control", factors, ref score);
            AddCombinationBonus(tactics, "PERSISTENCE", "EXECUTION", 1.5, "persistence-plus-execution", factors, ref score);

            if (active.Select(x => x.Observation.Source).Distinct(StringComparer.OrdinalIgnoreCase).Count() >= 3)
            {
                score += 0.75;
                factors.Add("independent-source-corroboration");
            }

            score = Math.Round(Math.Clamp(score, 0, 100), 2);
            string verdict = score >= _config.high_confidence_threshold
                ? "HIGH_CONFIDENCE"
                : score >= _config.suspicious_threshold ? "SUSPICIOUS" : "NORMAL";
            double confidence = Math.Round(Math.Clamp(
                (tactics.Length / 5.0) + (active.Length >= 3 ? 0.25 : 0) + (factors.Count(x => x.Contains("plus", StringComparison.Ordinal)) * 0.1),
                0, 1), 2);

            if (duplicate)
                factors.Add("duplicate-suppressed");
            if (currentTactics.Count > 0)
                factors.Add("current-signal:" + string.Join(",", currentTactics));

            return new RiskAssessment
            {
                Score = score,
                Confidence = confidence,
                Verdict = verdict,
                IsDuplicate = duplicate,
                ShouldAlert = score >= _config.suspicious_threshold && !duplicate && tactics.Length > 0,
                Tactics = tactics,
                Factors = factors
            };
        }

        private RiskAssessment ApplyAdaptiveMemory(SecurityObservation observation, RiskAssessment assessment)
        {
            if (!_config.adaptive_memory_enabled || assessment.Tactics.Count == 0)
                return assessment;

            AdaptivePrediction prediction = _adaptiveMemory.Predict(AdaptiveFeatureVector.From(observation, assessment));
            double bonus = _adaptiveMemory.HasLearned
                ? Math.Min(_config.adaptive_bonus_max,
                    Math.Max(0, prediction.Score - 0.5) * 2 * _config.adaptive_bonus_max * prediction.Confidence)
                : 0;
            if (bonus <= 0)
            {
                return new RiskAssessment
                {
                    Score = assessment.Score,
                    Confidence = assessment.Confidence,
                    AdaptiveScore = prediction.Score,
                    Verdict = assessment.Verdict,
                    IsDuplicate = assessment.IsDuplicate,
                    ShouldAlert = assessment.ShouldAlert,
                    Tactics = assessment.Tactics,
                    Factors = assessment.Factors
                };
            }

            double score = Math.Round(Math.Clamp(assessment.Score + bonus, 0, 100), 2);
            string verdict = score >= _config.high_confidence_threshold
                ? "HIGH_CONFIDENCE"
                : score >= _config.suspicious_threshold ? "SUSPICIOUS" : "NORMAL";
            var factors = assessment.Factors
                .Concat(new[] { $"adaptive-memory:{prediction.Score:0.00};bonus:{bonus:0.00}" })
                .ToArray();
            return new RiskAssessment
            {
                Score = score,
                Confidence = Math.Round(Math.Clamp(Math.Max(assessment.Confidence, prediction.Confidence * 0.25), 0, 1), 2),
                AdaptiveScore = prediction.Score,
                Verdict = verdict,
                IsDuplicate = assessment.IsDuplicate,
                ShouldAlert = assessment.ShouldAlert || (score >= _config.suspicious_threshold && !assessment.IsDuplicate),
                Tactics = assessment.Tactics,
                Factors = factors
            };
        }

        private static void AddCombinationBonus(
            IReadOnlyCollection<string> tactics,
            string left,
            string right,
            double bonus,
            string factor,
            List<string> factors,
            ref double score)
        {
            if (!tactics.Contains(left, StringComparer.OrdinalIgnoreCase) ||
                !tactics.Contains(right, StringComparer.OrdinalIgnoreCase))
                return;

            score += bonus;
            factors.Add(factor);
        }

        private (IReadOnlyList<string> Tactics, double BaseWeight) Classify(SecurityObservation observation)
        {
            string haystack = observation.Message.ToLowerInvariant();
            var tactics = new List<string>();
            double baseWeight = IsLifecycleMessage(observation.Message) &&
                                !IsElevated(observation.Severity)
                ? 0
                : SeverityWeight(observation.Severity);

            foreach ((string tactic, string[] tokens, double weight) in Rules)
            {
                if (!tokens.Any(haystack.Contains))
                    continue;

                tactics.Add(tactic);
                baseWeight += weight;
            }

            if (IsLifecycleMessage(observation.Message) && !IsElevated(observation.Severity))
                tactics.Clear();

            return (tactics, baseWeight);
        }

        private static bool IsLifecycleMessage(string message)
        {
            string normalized = message.ToLowerInvariant();
            return normalized.Contains("starting", StringComparison.Ordinal) ||
                   normalized.Contains("started", StringComparison.Ordinal) ||
                   normalized.Contains("stopped", StringComparison.Ordinal) ||
                   normalized.Contains("loaded successfully", StringComparison.Ordinal) ||
                   normalized.Contains("disabled in configuration", StringComparison.Ordinal) ||
                   normalized.Contains("already running", StringComparison.Ordinal) ||
                   normalized.Contains("actively protecting", StringComparison.Ordinal);
        }

        private void RemoveExpired(DateTime now)
        {
            DateTime cutoff = now.AddSeconds(-_config.window_seconds);
            while (_observations.Count > 0 && _observations.Peek().Observation.TimestampUtc < cutoff)
                _observations.Dequeue();

            foreach (string key in _lastSeen.Where(x => x.Value < cutoff).Select(x => x.Key).ToArray())
                _lastSeen.Remove(key);
        }

        private static string CreateFingerprint(SecurityObservation observation, IReadOnlyList<string> tactics)
        {
            string message = new string(observation.Message.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
            string tacticKey = string.Join(",", tactics.OrderBy(x => x, StringComparer.Ordinal));
            return $"{observation.Source.ToLowerInvariant()}|{observation.Severity.ToUpperInvariant()}|{tacticKey}|{message}";
        }

        private static bool IsElevated(string severity) =>
            !string.IsNullOrWhiteSpace(severity) &&
            (severity.Equals("WARNING", StringComparison.OrdinalIgnoreCase) ||
             severity.Equals("THREAT", StringComparison.OrdinalIgnoreCase) ||
             severity.Equals("ERROR", StringComparison.OrdinalIgnoreCase));

        private static double SeverityWeight(string severity) => severity.ToUpperInvariant() switch
        {
            "THREAT" => 2.5,
            "WARNING" => 1.2,
            "ERROR" => 1.0,
            "AUDIT" => 0.5,
            _ => 0.25
        };

        private static RiskAssessment EmptyAssessment() => new() { Verdict = "DISABLED" };

        private static BehavioralDetectionConfig Normalize(BehavioralDetectionConfig config) => new()
        {
            enabled = config.enabled,
            window_seconds = Math.Clamp(config.window_seconds, 30, 3600),
            suspicious_threshold = Math.Clamp(config.suspicious_threshold, 1, 100),
            high_confidence_threshold = Math.Clamp(Math.Max(config.high_confidence_threshold, config.suspicious_threshold), 1, 100),
            max_events = Math.Clamp(config.max_events, 32, 4096),
              duplicate_suppression_seconds = Math.Clamp(config.duplicate_suppression_seconds, 0, 300),
              adaptive_memory_enabled = config.adaptive_memory_enabled,
              adaptive_bonus_max = Math.Clamp(config.adaptive_bonus_max, 0, 5),
              adaptive_learning_rate = Math.Clamp(config.adaptive_learning_rate, 0.01, 0.25)
        };

        private static string Clean(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            string clean = new string(value.Where(c => !char.IsControl(c) || c is '\t').ToArray());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }
}
