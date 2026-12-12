using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;

namespace OrbitProxy;

public partial class MainWindow : Window
{
    private Tunnel? tunnel;
    private CancellationTokenSource? attempt;
    private string Protocol => ((ComboBoxItem)Kind.SelectedItem).Content.ToString()!;

    public MainWindow()
    {
        InitializeComponent();
        try {
            if (Profile.Load() is {} p) {
                Kind.SelectedIndex = p.Type switch { "HTTP" => 1, "HTTPS" => 2, _ => 0 };
                Host.Text = p.Host; Port.Text = p.Port.ToString(); User.Text = p.User; Secret.Password = p.Password;
            }
        } catch (Exception e) { Notice.Text = "Не удалось прочитать профиль. " + e.Message; }
        UpdateCoverage();
        Closed += (_, _) => Stop();
    }
    private void ProtocolChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Coverage is null) return;
        UpdateCoverage();
    }
    private void UpdateCoverage() => Coverage.Text = Protocol == "SOCKS5"
        ? "TCP и UDP через SOCKS5. Для UDP сервер должен поддерживать UDP ASSOCIATE."
        : "TCP через CONNECT. UDP-соединения блокируются.";

    private Profile ReadProfile()
    {
        var host = Host.Text.Trim();
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        if (Uri.CheckHostName(host) == UriHostNameType.Unknown)
            throw new FormatException("Укажи IP-адрес или имя сервера без схемы и порта.");
        if (!int.TryParse(Port.Text, out var port) || port is < 1 or > 65535)
            throw new FormatException("Порт должен быть числом от 1 до 65535.");
        if (string.IsNullOrEmpty(User.Text) && Secret.Password.Length > 0)
            throw new FormatException("Для подключения с паролем нужен логин.");
        return new Profile(Protocol, host, port, User.Text, Secret.Password);
    }
    private void SaveClick(object sender, RoutedEventArgs e)
    {
        try { ReadProfile().Save(); Notice.Text = "Профиль сохранён."; }
        catch (Exception ex) { Notice.Text = ex.Message; }
    }

    private static async Task<IPAddress> ReachableEndpoint(Profile p, CancellationToken token)
    {
        var addresses = await Dns.GetHostAddressesAsync(p.Host, token);
        foreach (var address in addresses.OrderBy(a => a.AddressFamily != AddressFamily.InterNetwork)) {
            using var client = new TcpClient(address.AddressFamily);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            try { await client.ConnectAsync(address, p.Port, timeout.Token); return address; }
            catch (SocketException) { }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        }
        token.ThrowIfCancellationRequested();
        throw new InvalidOperationException("Прокси-сервер недоступен. Проверь адрес и порт.");
    }

    // Check the same DNS provider that the tunnel uses before changing the default route.
    private static async Task CheckProxy(Profile p, IPAddress endpoint, CancellationToken token)
    {
        var address = new UriBuilder(p.Type.ToLowerInvariant(), p.Host, p.Port).Uri;
        var proxy = new WebProxy(address) { BypassProxyOnLocal = false };
        if (p.User.Length > 0) proxy.Credentials = new NetworkCredential(p.User, p.Password);
        using var handler = new SocketsHttpHandler {
            Proxy = proxy, UseProxy = true, AllowAutoRedirect = false,
            ConnectCallback = async (context, ct) => {
                var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try {
                    await socket.ConnectAsync(endpoint, p.Port, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                } catch { socket.Dispose(); throw; }
            }
        };
        using var http = new HttpClient(handler);
        using var request = new HttpRequestMessage(HttpMethod.Get,
            "https://1.1.1.1/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE");
        request.Headers.Accept.ParseAdd("application/dns-message");
        using var result = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        if (!result.IsSuccessStatusCode || result.Content.Headers.ContentType?.MediaType != "application/dns-message")
            throw new InvalidOperationException($"Проверка DNS через прокси не прошла (HTTP {(int)result.StatusCode}).");
    }

    private async void ToggleClick(object sender, RoutedEventArgs e)
    {
        if (attempt != null) { Stop(); return; }
        using var session = new CancellationTokenSource();
        attempt = session;
        try {
            var p = ReadProfile();
            p.Save();
            Fields.IsEnabled = SaveButton.IsEnabled = false;
            Toggle.Content = "Отменить"; Status.Text = "Проверка сервера…"; Notice.Text = "";
            session.CancelAfter(TimeSpan.FromSeconds(20));
            var endpoint = await ReachableEndpoint(p, session.Token);
            Status.Text = "Проверка DNS через прокси…";
            await CheckProxy(p, endpoint, session.Token);
            session.Token.ThrowIfCancellationRequested();
            Status.Text = "Запуск туннеля…";
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var core = new Tunnel();
            tunnel = core;
            core.Start(p.Configuration(endpoint), line => {
                if (line.Contains("sing-box started", StringComparison.OrdinalIgnoreCase)) ready.TrySetResult();
                if (line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) || line.Contains("ERROR", StringComparison.OrdinalIgnoreCase)) {
                    if (p.Password.Length > 0) line = line.Replace(p.Password, "***");
                    if (line.Contains("FATAL", StringComparison.OrdinalIgnoreCase))
                        ready.TrySetException(new InvalidOperationException(line));
                    RecordCoreError(core, line);
                }
            }, () => Dispatcher.BeginInvoke(new Action(() => {
                if (tunnel != core) return;
                ready.TrySetException(new InvalidOperationException("Сетевой процесс завершился."));
                Stop(); Notice.Text = "Сетевой процесс завершился. Подробности в журнале.";
            })));
            await ready.Task.WaitAsync(session.Token);
            if (attempt != session) return;
            session.CancelAfter(Timeout.Infinite);
            Toggle.Content = "Отключить"; Status.Text = "Туннель включён";
            AddLog($"Туннель включён · {p.Type} · {p.Host}");
            // Remain cancellable until the next click or window close.
            await Task.Delay(Timeout.Infinite, session.Token);
        } catch (Exception ex) {
            if (attempt != session) return;
            Stop();
            Notice.Text = ex is OperationCanceledException ? "Истекло время подключения." : ex.Message;
            AddLog(Notice.Text);
        }
    }
    private int queuedErrors;
    private void RecordCoreError(Tunnel core, string message)
    {
        if (Interlocked.Increment(ref queuedErrors) > 12) { Interlocked.Decrement(ref queuedErrors); return; }
        Dispatcher.BeginInvoke(new Action(() => {
            Interlocked.Decrement(ref queuedErrors);
            if (tunnel == core || tunnel == null) AddLog(message);
        }));
    }
    private void Stop()
    {
        var active = attempt;
        attempt = null; active?.Cancel();
        var core = tunnel;
        tunnel = null; core?.Dispose();
        Fields.IsEnabled = SaveButton.IsEnabled = true;
        Toggle.Content = "Подключить"; Status.Text = "Отключено";
        if (active != null) AddLog("Отключено");
    }
    private void AddLog(string message)
    {
        var rows = Log.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(39);
        Log.Text = string.Join("\n", rows.Append($"{DateTime.Now:HH:mm:ss}  {message}"));
        Log.ScrollToEnd();
    }
}
