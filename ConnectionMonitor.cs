using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace OrbitProxy;

internal sealed record Metadata(string? Network, string? Host, string? DestinationIP, string? DestinationPort, string? ProcessPath);
internal sealed record LiveConnection(string Id, Metadata Metadata, long Upload, long Download, DateTimeOffset Start, string[]? Chains);
internal sealed record Snapshot(long UploadTotal, long DownloadTotal, List<LiveConnection>? Connections);

internal static class ConnectionMonitor
{
    public static int? ListeningPort(string line)
    {
        const string marker = "restful api listening at ";
        int index = line.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        return index >= 0 && IPEndPoint.TryParse(line[(index + marker.Length)..].Trim(), out var endpoint)
            && endpoint.Address.Equals(IPAddress.Loopback) && endpoint.Port > 0 ? endpoint.Port : null;
    }

    public static async Task Run(int port, string secret, Action<Snapshot> update, Action unavailable, CancellationToken token)
    {
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false }) {
            BaseAddress = new Uri($"http://127.0.0.1:{port}/"), Timeout = TimeSpan.FromSeconds(3)
        };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);
        while (!token.IsCancellationRequested) {
            try {
                var snapshot = await http.GetFromJsonAsync<Snapshot>("connections", token);
                token.ThrowIfCancellationRequested();
                if (snapshot == null) unavailable(); else update(snapshot);
            } catch (Exception e) when (!token.IsCancellationRequested && e is HttpRequestException or TaskCanceledException or JsonException) {
                unavailable();
            }
            await Task.Delay(TimeSpan.FromSeconds(1), token);
        }
    }
}

internal sealed class ConnectionRow : INotifyPropertyChanged
{
    public string Id { get; }
    public string ProcessName { get; }
    public string Target { get; }
    public string Network { get; }
    public string Route { get; }
    public DateTime Started { get; }
    public long Upload { get; private set; }
    public long Download { get; private set; }
    public string Sent => FormatSize(Upload);
    public string Received => FormatSize(Download);
    public event PropertyChangedEventHandler? PropertyChanged;

    public ConnectionRow(LiveConnection value)
    {
        Id = value.Id;
        var metadata = value.Metadata;
        var path = metadata.ProcessPath ?? "";
        int suffix = path.LastIndexOf(" (", StringComparison.Ordinal);
        if (suffix >= 0 && path.EndsWith(')')) path = path[..suffix];
        ProcessName = path.Length == 0 ? "—" : Path.GetFileName(path);
        var host = string.IsNullOrEmpty(metadata.Host) ? metadata.DestinationIP : metadata.Host;
        if (host?.Contains(':') == true) host = $"[{host}]";
        Target = string.IsNullOrEmpty(host) ? "—" : $"{host}:{metadata.DestinationPort}";
        Network = metadata.Network?.ToUpperInvariant() ?? "—";
        Route = value.Chains switch {
            ["direct", ..] => "Напрямую",
            ["proxy", ..] => "Прокси",
            _ => "—"
        };
        Started = value.Start.LocalDateTime;
        Update(value);
    }

    public void Update(LiveConnection value)
    {
        if (Upload == value.Upload && Download == value.Download) return;
        Upload = value.Upload;
        Download = value.Download;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    }

    public static string FormatSize(long bytes)
    {
        if (bytes < 1024) return $"{bytes} Б";
        if (bytes < 1024L * 1024) return $"{bytes / 1024d:0.#} КиБ";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / 1048576d:0.#} МиБ";
        return $"{bytes / 1073741824d:0.##} ГиБ";
    }
}
