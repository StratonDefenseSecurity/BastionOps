using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ThreadingTimer = System.Threading.Timer;

namespace CapabilityDenialSystem
{
    public static class RemoteTelemetryForwarder
    {
        private sealed class Envelope
        {
            public string device_id { get; init; } = string.Empty;
            public TelemetryEvent @event { get; init; }
        }

        private static readonly ConcurrentQueue<Envelope> Queue = new();
        private static readonly HttpClient Client = CreateClient();
        private static readonly object Sync = new();
        private static ThreadingTimer _timer;
        private static string _endpoint = string.Empty;
        private static string _token = string.Empty;
        private static string _deviceId = string.Empty;
        private static bool _enabled;
        private static bool _allowLoopbackHttp;
        private static int _pending;
        private static int _flushing;

        public static void Configure(RemoteTelemetryConfig config)
        {
            lock (Sync)
            {
                _enabled = false;
                _timer?.Dispose();
                _timer = null;
                _endpoint = string.Empty;
                _token = string.Empty;
                _deviceId = string.Empty;
                _allowLoopbackHttp = false;
                while (Queue.TryDequeue(out _)) { }
                Interlocked.Exchange(ref _pending, 0);

                if (config == null || !config.enabled)
                    return;
                if (!TryValidateEndpoint(config.endpoint, config.allow_loopback_http, out string reason))
                {
                    SensorHealthRegistry.MarkFailure("remote-telemetry", new InvalidOperationException(reason));
                    CdsLogger.Warning($"Remote telemetry disabled: {reason}", "RemoteTelemetry");
                    return;
                }
                if (string.IsNullOrWhiteSpace(config.bearer_token) || string.IsNullOrWhiteSpace(config.device_id))
                {
                    SensorHealthRegistry.MarkFailure("remote-telemetry", new InvalidOperationException("remote bearer token and device id are required"));
                    CdsLogger.Warning("Remote telemetry disabled: credentials are incomplete", "RemoteTelemetry");
                    return;
                }

                _endpoint = config.endpoint.Trim();
                _token = config.bearer_token.Trim();
                _deviceId = Clean(config.device_id, 128);
                _allowLoopbackHttp = config.allow_loopback_http;
                Client.Timeout = TimeSpan.FromSeconds(Math.Clamp(config.timeout_seconds, 2, 30));
                _enabled = true;
                SensorHealthRegistry.Register("remote-telemetry", TimeSpan.FromSeconds(90));
                _timer = new ThreadingTimer(_ => _ = FlushAsync(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
                CdsLogger.Info("Remote telemetry forwarder enabled", "RemoteTelemetry");
            }
        }

        public static void Publish(TelemetryEvent item)
        {
            if (!_enabled || item == null)
                return;
            if (Interlocked.Increment(ref _pending) > 2048)
            {
                Interlocked.Decrement(ref _pending);
                SensorHealthRegistry.MarkFailure("remote-telemetry", new InvalidOperationException("remote telemetry queue limit reached"));
                return;
            }
            Queue.Enqueue(new Envelope { device_id = _deviceId, @event = item });
        }

        public static bool TryValidateEndpoint(string endpoint, bool allowLoopbackHttp, out string reason)
        {
            reason = string.Empty;
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out Uri uri))
            {
                reason = "endpoint must be an absolute URI";
                return false;
            }
            bool loopback = uri.IsLoopback;
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                !(allowLoopbackHttp && loopback && string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)))
            {
                reason = "remote endpoint must use HTTPS; loopback HTTP requires explicit opt-in";
                return false;
            }
            if (!string.IsNullOrEmpty(uri.UserInfo) || string.IsNullOrWhiteSpace(uri.Host))
            {
                reason = "endpoint must not include userinfo and must have a host";
                return false;
            }
            return true;
        }

        private static async Task FlushAsync()
        {
            if (!_enabled || Interlocked.Exchange(ref _flushing, 1) == 1)
                return;
            try
            {
                for (int index = 0; index < 16 && Queue.TryDequeue(out Envelope envelope); index++)
                {
                    Interlocked.Decrement(ref _pending);
                    using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(envelope), Encoding.UTF8, "application/json")
                    };
                    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", _token);
                    using HttpResponseMessage response = await Client.SendAsync(request).ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
                        Queue.Enqueue(envelope);
                        Interlocked.Increment(ref _pending);
                        SensorHealthRegistry.MarkFailure("remote-telemetry", new InvalidOperationException($"collector returned {(int)response.StatusCode}"));
                        break;
                    }
                    SensorHealthRegistry.Heartbeat("remote-telemetry");
                }
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("remote-telemetry", ex);
            }
            finally
            {
                Interlocked.Exchange(ref _flushing, 0);
            }
        }

        private static HttpClient CreateClient() => new(new HttpClientHandler { AllowAutoRedirect = false });

        private static string Clean(string value, int maxLength)
        {
            string clean = new(value?.Where(c => !char.IsControl(c)).ToArray() ?? Array.Empty<char>());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }
}
