using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("BASTIONOPS_CENTRAL_URLS") ?? "http://127.0.0.1:8787");
builder.Services.AddSingleton<AppendOnlyTelemetryStore>();
var app = builder.Build();

app.MapGet("/healthz", (AppendOnlyTelemetryStore store) =>
{
    bool configured = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("BASTIONOPS_CENTRAL_INGEST_TOKEN"));
    return Results.Ok(new { status = configured ? "ready" : "configuration_required", append_only = true, events = store.Count });
});

app.MapGet("/", (AppendOnlyTelemetryStore store) =>
{
    string html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>BastionOps Central</title>" +
        "<style>body{font:16px system-ui;background:#071525;color:#dbeafe;max-width:900px;margin:40px auto;padding:0 20px}.card{background:#10263e;border:1px solid #285277;border-radius:12px;padding:24px}code{color:#67e8f9}</style></head>" +
        $"<body><div class=\"card\"><h1>BastionOps Central</h1><p>Append-only telemetry collector</p><p>Events received: <code>{store.Count}</code></p><p>Last event: <code>{store.LastReceivedUtc:O}</code></p><p>Configure HTTPS/mTLS at the reverse proxy for production.</p></div></body></html>";
    return Results.Content(html, "text/html");
});

app.MapPost("/api/v1/telemetry", async (HttpRequest request, AppendOnlyTelemetryStore store, CancellationToken cancellationToken) =>
{
    if (!TokenValidator.IsAuthorized(request))
        return Results.Unauthorized();
    if (request.ContentLength is > 2_000_000)
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

    try
    {
        using JsonDocument document = await JsonDocument.ParseAsync(request.Body, new JsonDocumentOptions { MaxDepth = 32 }, cancellationToken);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
            return Results.BadRequest(new { error = "object_required" });
        string deviceId = document.RootElement.TryGetProperty("device_id", out JsonElement id) ? id.GetString() ?? string.Empty : string.Empty;
        if (deviceId.Length is < 1 or > 128)
            return Results.BadRequest(new { error = "device_id_required" });
        string recordId = await store.AppendAsync(deviceId, document.RootElement, cancellationToken);
        return Results.Accepted(value: new { accepted = true, record_id = recordId });
    }
    catch (JsonException)
    {
        return Results.BadRequest(new { error = "invalid_json" });
    }
});

app.MapGet("/api/v1/telemetry/recent", (HttpRequest request, AppendOnlyTelemetryStore store) =>
{
    if (!TokenValidator.IsAuthorized(request))
        return Results.Unauthorized();
    int limit = 100;
    if (int.TryParse(request.Query["limit"], out int requested))
        limit = Math.Clamp(requested, 1, 500);
    return Results.Ok(store.ReadRecent(limit));
});

app.Run();

static class TokenValidator
{
    public static bool IsAuthorized(HttpRequest request)
    {
        string configured = Environment.GetEnvironmentVariable("BASTIONOPS_CENTRAL_INGEST_TOKEN") ?? string.Empty;
        if (string.IsNullOrWhiteSpace(configured))
            return false;
        string header = request.Headers.Authorization.ToString();
        const string prefix = "Bearer ";
        if (!header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return false;
        byte[] presented = Encoding.UTF8.GetBytes(header[prefix.Length..].Trim());
        byte[] expected = Encoding.UTF8.GetBytes(configured);
        return presented.Length == expected.Length && CryptographicOperations.FixedTimeEquals(presented, expected);
    }
}

sealed class AppendOnlyTelemetryStore
{
    private readonly object _sync = new();
    private readonly string _directory;
    private string _previousHash = string.Empty;
    private long _sequence;
    public long Count { get; private set; }
    public DateTime LastReceivedUtc { get; private set; }

    public AppendOnlyTelemetryStore(IConfiguration configuration)
    {
        _directory = Environment.GetEnvironmentVariable("BASTIONOPS_CENTRAL_DATA") ??
            Path.Combine(AppContext.BaseDirectory, "data");
        Directory.CreateDirectory(_directory);
        LoadTail();
    }

    public async Task<string> AppendAsync(string deviceId, JsonElement payload, CancellationToken cancellationToken)
    {
        string id = Guid.NewGuid().ToString("N");
        DateTime received = DateTime.UtcNow;
        string serializedPayload = payload.GetRawText();
        lock (_sync)
        {
            string canonical = string.Join("\n", id, deviceId, received.ToString("O"), serializedPayload, _previousHash);
            string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))).ToLowerInvariant();
            _sequence++;
            var record = new
            {
                sequence = _sequence,
                record_id = id,
                device_id = deviceId,
                received_utc = received,
                previous_hash = _previousHash,
                record_hash = hash,
                payload = payload
            };
            string path = Path.Combine(_directory, $"telemetry-{received:yyyyMMdd}.jsonl");
            File.AppendAllText(path, JsonSerializer.Serialize(record) + Environment.NewLine, Encoding.UTF8);
            _previousHash = hash;
            Count++;
            LastReceivedUtc = received;
        }
        await Task.CompletedTask;
        cancellationToken.ThrowIfCancellationRequested();
        return id;
    }

    public object[] ReadRecent(int limit)
    {
        lock (_sync)
        {
            if (!Directory.Exists(_directory)) return Array.Empty<object>();
            return Directory.EnumerateFiles(_directory, "telemetry-*.jsonl")
                .OrderByDescending(x => x, StringComparer.OrdinalIgnoreCase)
                .SelectMany(File.ReadLines)
                .Reverse()
                .Take(limit)
                .Select(line => (object)line)
                .ToArray();
        }
    }

    private void LoadTail()
    {
        string? lastFile = Directory.EnumerateFiles(_directory, "telemetry-*.jsonl").OrderByDescending(x => x).FirstOrDefault();
        if (lastFile == null) return;
        string? lastLine = File.ReadLines(lastFile).LastOrDefault();
        if (string.IsNullOrWhiteSpace(lastLine)) return;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(lastLine);
            JsonElement root = doc.RootElement;
            _previousHash = root.TryGetProperty("record_hash", out JsonElement hash) ? hash.GetString() ?? string.Empty : string.Empty;
            _sequence = root.TryGetProperty("sequence", out JsonElement sequence) ? sequence.GetInt64() : 0;
            Count = Directory.EnumerateFiles(_directory, "telemetry-*.jsonl").Sum(file => File.ReadLines(file).LongCount());
            LastReceivedUtc = root.TryGetProperty("received_utc", out JsonElement received) ? received.GetDateTime() : default;
        }
        catch
        {
            _previousHash = string.Empty;
            _sequence = 0;
        }
    }
}
