using System;
using System.Collections.Generic;
using System.Linq;

namespace CapabilityDenialSystem
{
    public sealed class IncidentRecord
    {
        public string incident_id { get; init; } = string.Empty;
        public DateTime first_seen_utc { get; init; }
        public DateTime last_seen_utc { get; set; }
        public string status { get; set; } = "OPEN";
        public double max_score { get; set; }
        public double max_confidence { get; set; }
        public int event_count { get; set; }
        public string[] tactics { get; set; } = Array.Empty<string>();
        public string[] factors { get; set; } = Array.Empty<string>();
        public string last_source { get; set; } = string.Empty;
        public string last_message { get; set; } = string.Empty;

        public string ToDisplayString() =>
            $"{incident_id} {status} score={max_score:0.00} confidence={max_confidence:0.00} events={event_count} tactics={string.Join(",", tactics)} last={last_seen_utc:O}";
    }

    public sealed class IncidentManager
    {
        private readonly object _sync = new();
        private readonly TimeSpan _mergeWindow;
        private IncidentRecord _active;

        public IncidentManager(TimeSpan? mergeWindow = null)
        {
            _mergeWindow = mergeWindow ?? TimeSpan.FromMinutes(10);
        }

        public IncidentRecord Observe(SecurityObservation observation, RiskAssessment assessment)
        {
            if (observation == null || assessment == null || !assessment.ShouldAlert)
                return null;

            lock (_sync)
            {
                DateTime now = observation.TimestampUtc == default ? DateTime.UtcNow : observation.TimestampUtc.ToUniversalTime();
                bool canMerge = _active != null &&
                    now - _active.last_seen_utc <= _mergeWindow &&
                    SharesTactic(_active.tactics, assessment.Tactics);

                if (!canMerge)
                {
                    _active = new IncidentRecord
                    {
                        incident_id = "inc-" + Guid.NewGuid().ToString("N"),
                        first_seen_utc = now,
                        last_seen_utc = now,
                        max_score = assessment.Score,
                        max_confidence = assessment.Confidence,
                        event_count = 1,
                        tactics = assessment.Tactics.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                        factors = assessment.Factors.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
                        last_source = Clean(observation.Source, 96),
                        last_message = Clean(observation.Message, 1024)
                    };
                }
                else
                {
                    _active.last_seen_utc = now;
                    _active.max_score = Math.Max(_active.max_score, assessment.Score);
                    _active.max_confidence = Math.Max(_active.max_confidence, assessment.Confidence);
                    _active.event_count++;
                    _active.tactics = _active.tactics
                        .Concat(assessment.Tactics)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(x => x, StringComparer.Ordinal)
                        .ToArray();
                    _active.factors = _active.factors
                        .Concat(assessment.Factors)
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Take(32)
                        .ToArray();
                    _active.last_source = Clean(observation.Source, 96);
                    _active.last_message = Clean(observation.Message, 1024);
                }

                IncidentRecord snapshot = Clone(_active);
                TelemetryStore.PublishIncident(snapshot);
                return snapshot;
            }
        }

        public IncidentRecord[] Snapshot()
        {
            lock (_sync)
                return _active == null ? Array.Empty<IncidentRecord>() : new[] { Clone(_active) };
        }

        private static bool SharesTactic(IEnumerable<string> left, IEnumerable<string> right) =>
            left.Intersect(right, StringComparer.OrdinalIgnoreCase).Any();

        private static IncidentRecord Clone(IncidentRecord source) => new()
        {
            incident_id = source.incident_id,
            first_seen_utc = source.first_seen_utc,
            last_seen_utc = source.last_seen_utc,
            status = source.status,
            max_score = source.max_score,
            max_confidence = source.max_confidence,
            event_count = source.event_count,
            tactics = source.tactics.ToArray(),
            factors = source.factors.ToArray(),
            last_source = source.last_source,
            last_message = source.last_message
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
