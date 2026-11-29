using System;

namespace CapabilityDenialSystem
{
    public sealed class ProcessObservation
    {
        public DateTime timestamp_utc { get; init; }
        public int process_id { get; init; }
        public int parent_process_id { get; init; }
        public int session_id { get; init; }
        public string process_name { get; init; } = string.Empty;
        public string parent_process_name { get; init; } = string.Empty;
        public string image_path { get; init; } = string.Empty;
        public string command_line { get; init; } = string.Empty;
        public string[] behavior_tags { get; init; } = Array.Empty<string>();
    }

    public static class ProcessCommandLineRedactor
    {
        public static string Redact(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            string clean = value;
            foreach (string key in new[] { "password", "passwd", "token", "secret", "api_key", "apikey", "cookie" })
            {
                int index = clean.IndexOf(key, StringComparison.OrdinalIgnoreCase);
                while (index >= 0)
                {
                    int equals = clean.IndexOf('=', index);
                    if (equals < 0)
                        break;

                    int end = clean.IndexOf(' ', equals + 1);
                    if (end < 0)
                        end = clean.Length;
                    clean = clean.Remove(equals + 1, end - equals - 1).Insert(equals + 1, "<redacted>");
                    index = clean.IndexOf(key, equals + 1, StringComparison.OrdinalIgnoreCase);
                }
            }

            return clean;
        }
    }

}
