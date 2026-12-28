using System.IO;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADGateKeeper.Shared.Config;
using ADGateKeeper.Shared.Contracts;

namespace ADGateKeeper.Agent.Services;

public sealed class ServerApiClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly HttpClient _sseHttp;
    private readonly AgentConfig _config;
    private readonly AgentLogger _logger;

    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() }
    };

    public ServerApiClient(AgentConfig config, AgentLogger logger)
    {
        _config = config;
        _logger = logger;

        var baseUri = new Uri(NormalizeBaseUrl(config.ServerUrl));
        _http = new HttpClient(CreateHandler(config))
        {
            BaseAddress = baseUri,
            Timeout = TimeSpan.FromSeconds(Math.Clamp(config.RequestTimeoutSeconds, 3, 60))
        };
        if (!string.IsNullOrWhiteSpace(config.ApiKey))
            _http.DefaultRequestHeaders.Add("X-Api-Key", config.ApiKey.Trim());

        _sseHttp = new HttpClient(CreateHandler(config))
        {
            BaseAddress = baseUri,
            Timeout = Timeout.InfiniteTimeSpan
        };
        if (!string.IsNullOrWhiteSpace(config.ApiKey))
            _sseHttp.DefaultRequestHeaders.Add("X-Api-Key", config.ApiKey.Trim());
    }

    private static HttpClientHandler CreateHandler(AgentConfig config)
    {
        var handler = new HttpClientHandler();
        if (config.AllowSelfSignedTls)
        {
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }
        return handler;
    }

    private static string NormalizeBaseUrl(string url)
    {
        var u = string.IsNullOrWhiteSpace(url) ? "http://localhost:5443" : url.Trim();
        if (!u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            u = "http://" + u;
        return u.TrimEnd('/') + "/";
    }

    public async Task<AgentPingResponse?> PingAsync(CancellationToken ct = default)
    {
        using var resp = await _http.GetAsync("api/v1/agent/ping", ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<AgentPingResponse>(JsonOpts, ct);
    }

    public async Task<BrandingDto?> GetBrandingAsync(CancellationToken ct = default)
    {
        using var resp = await _http.GetAsync("api/v1/branding", ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<BrandingDto>(JsonOpts, ct);
    }

    public async Task<CheckInResponse> CheckInWithRetryAsync(CheckInRequest req, int maxAttempts = 4, CancellationToken ct = default)
    {
        Exception? lastError = null;
        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                using var resp = await _http.PostAsJsonAsync("api/v1/sessions/check-in", req, JsonOpts, ct);
                resp.EnsureSuccessStatusCode();
                var data = await resp.Content.ReadFromJsonAsync<CheckInResponse>(JsonOpts, ct);
                if (data is not null) return data;
                throw new InvalidOperationException("Empty response from central server.");
            }
            catch (Exception ex) when (attempt < maxAttempts && !ct.IsCancellationRequested)
            {
                lastError = ex;
                var delayMs = Math.Min(4000, 600 * attempt);
                _logger.Warn($"Check-in attempt {attempt}/{maxAttempts} failed ({ex.Message}); retrying in {delayMs}ms...");
                await Task.Delay(delayMs, ct);
            }
            catch (Exception ex)
            {
                lastError = ex;
                break;
            }
        }

        throw lastError ?? new InvalidOperationException("Check-in failed.");
    }

    public async Task<HeartbeatResponse?> HeartbeatAsync(HeartbeatRequest req, CancellationToken ct = default)
    {
        using var resp = await _http.PostAsJsonAsync("api/v1/sessions/heartbeat", req, JsonOpts, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadFromJsonAsync<HeartbeatResponse>(JsonOpts, ct);
    }

    public async Task CheckOutAsync(CheckOutRequest req, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(4));
        using var resp = await _http.PostAsJsonAsync("api/v1/sessions/check-out", req, JsonOpts, cts.Token);
        resp.EnsureSuccessStatusCode();
    }

    public async Task<SelfDisconnectResponse> SelfDisconnectAsync(SelfDisconnectRequest req, CancellationToken ct = default)
    {
        using var resp = await _http.PostAsJsonAsync("api/v1/sessions/self-disconnect", req, JsonOpts, ct);
        var data = await resp.Content.ReadFromJsonAsync<SelfDisconnectResponse>(JsonOpts, ct);
        return data ?? new SelfDisconnectResponse { Success = resp.IsSuccessStatusCode, Message = resp.ReasonPhrase ?? "" };
    }

    public async Task AcknowledgeCommandAsync(CommandAckRequest req, CancellationToken ct = default)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync("api/v1/agent/commands/ack", req, JsonOpts, ct);
        }
        catch
        {
            // Best-effort ack
        }
    }

    public async Task ListenForCommandsAsync(string machineName, Func<AgentCommandDto, Task> onCommand, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var url = $"api/v1/agent/events?machineName={Uri.EscapeDataString(machineName)}";
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                using var response = await _sseHttp.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
                response.EnsureSuccessStatusCode();

                using var stream = await response.Content.ReadAsStreamAsync(ct);
                using var reader = new StreamReader(stream);

                string? currentEvent = null;
                while (!ct.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(ct);
                    if (line is null) break;

                    if (line.StartsWith("event:", StringComparison.OrdinalIgnoreCase))
                    {
                        currentEvent = line[6..].Trim();
                    }
                    else if (line.StartsWith("data:", StringComparison.OrdinalIgnoreCase) && currentEvent == "command")
                    {
                        var json = line[5..].Trim();
                        var cmd = JsonSerializer.Deserialize<AgentCommandDto>(json, JsonOpts);
                        if (cmd is not null)
                        {
                            await onCommand(cmd);
                        }
                        currentEvent = null;
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.Warn($"SSE command stream disconnected ({ex.Message}); reconnecting in 10s...");
                try { await Task.Delay(TimeSpan.FromSeconds(10), ct); } catch { break; }
            }
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _sseHttp.Dispose();
    }
}
