using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;

namespace OrbitProxy;

public partial class MainWindow : Window
{
    private Tunnel? tunnel;
    private CancellationTokenSource? attempt;
    private readonly ObservableCollection<ConnectionRow> rows = new();
    private readonly Dictionary<string, ConnectionRow> byId = new();
    private bool monitoring;
    private bool feedUnavailable;
    private readonly string profilePath;
    private string Protocol => (string)((ComboBoxItem)Kind.SelectedItem).Tag;

    public MainWindow() : this(Profile.FilePath) { }
    internal MainWindow(string profilePath)
    {
        this.profilePath = profilePath;
        InitializeComponent();
        Connections.ItemsSource = rows;
        var view = CollectionViewSource.GetDefaultView(rows);
        view.Filter = MatchesSearch;
        if (view is System.ComponentModel.ICollectionViewLiveShaping { CanChangeLiveSorting: true } sorting)
            sorting.IsLiveSorting = true;
        try {
            if (Profile.Load(profilePath) is {} p) {
                Kind.SelectedIndex = p.Type switch { "HTTP" => 1, "HTTPS" => 2, _ => 0 };
                Host.Text = p.Host; Port.Text = p.Port.ToString(); User.Text = p.User; Secret.Password = p.Password;
                BypassDomains.IsChecked = p.BypassRussianDomains;
                foreach (var site in p.DirectSites) SiteList.Items.Add(site);
                foreach (var app in p.DirectApps) AppList.Items.Add(app);
                ProfileState.Text = "Сохранённый профиль загружен.";
            }
        } catch (Exception e) { ProfileState.Text = Notice.Text = "Не удалось прочитать профиль. " + e.Message; }
        Host.TextChanged += ProfileEdited;
        Port.TextChanged += ProfileEdited;
        User.TextChanged += ProfileEdited;
        Secret.PasswordChanged += ProfileEdited;
        Kind.SelectionChanged += ProfileEdited;
        BypassDomains.Checked += RoutingEdited;
        BypassDomains.Unchecked += RoutingEdited;
        UpdateCoverage();
        UpdateEmptyState();
        Closed += (_, _) => Stop();
    }
    private void ProfileEdited(object sender, RoutedEventArgs e) => ProfileState.Text = "Есть несохранённые изменения.";
    private void RoutingEdited(object sender, RoutedEventArgs e)
    {
        ProfileEdited(sender, e);
        UpdateCoverage();
    }
    private void ProfileClick(object sender, RoutedEventArgs e)
    {
        Pages.SelectedIndex = 1;
        Host.Focus();
    }
    private bool MatchesSearch(object item)
    {
        var row = (ConnectionRow)item;
        var query = Search.Text.Trim();
        return row.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
            || row.Target.Contains(query, StringComparison.OrdinalIgnoreCase)
            || row.Network.Contains(query, StringComparison.OrdinalIgnoreCase)
            || row.Route.Contains(query, StringComparison.OrdinalIgnoreCase);
    }
    private void FilterChanged(object sender, TextChangedEventArgs e)
    {
        if (EmptyPanel == null) return;
        CollectionViewSource.GetDefaultView(rows).Refresh();
        UpdateEmptyState();
    }
    private void UpdateEmptyState()
    {
        int count = Connections.Items.Count;
        CountText.Text = count == rows.Count ? $"{count}" : $"{count} из {rows.Count}";
        EmptyPanel.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyText.Text = feedUnavailable ? "Нет данных от сетевого модуля" :
            !monitoring ? (attempt == null ? "Туннель отключён" : "Подключение…") :
            rows.Count == 0 ? "Пока нет активных соединений" : "Совпадений не найдено";
        OpenProfile.Visibility = attempt == null ? Visibility.Visible : Visibility.Collapsed;
    }
    private void ApplySnapshot(Snapshot snapshot)
    {
        feedUnavailable = false;
        var seen = new HashSet<string>();
        var changes = new List<string>();
        foreach (var item in snapshot.Connections ?? []) {
            if (!seen.Add(item.Id)) continue;
            if (byId.TryGetValue(item.Id, out var existing)) existing.Update(item);
            else {
                var row = new ConnectionRow(item);
                byId.Add(row.Id, row);
                rows.Add(row);
                changes.Add($"Открыто  {row.ProcessName} → {row.Target}  {row.Network} · {row.Route}");
            }
        }
        for (int i = rows.Count - 1; i >= 0; i--) {
            if (seen.Contains(rows[i].Id)) continue;
            changes.Add($"Закрыто  {rows[i].ProcessName} → {rows[i].Target}");
            byId.Remove(rows[i].Id);
            rows.RemoveAt(i);
        }
        Totals.Text = $"За сеанс   ↑ {ConnectionRow.FormatSize(snapshot.UploadTotal)}    ↓ {ConnectionRow.FormatSize(snapshot.DownloadTotal)}";
        if (changes.Count > 0) AddLogLines(changes);
        UpdateEmptyState();
    }
    private void FeedUnavailable()
    {
        if (feedUnavailable) return;
        rows.Clear(); byId.Clear(); Totals.Text = "";
        feedUnavailable = true;
        AddLog("Монитор соединений временно недоступен.");
        UpdateEmptyState();
    }
    private void ProtocolChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Coverage is null) return;
        UpdateCoverage();
    }
    private void UpdateCoverage()
    {
        Coverage.Text = Protocol == "SOCKS5"
            ? "Для UDP через прокси нужна поддержка UDP ASSOCIATE."
            : "Прокси передаёт TCP. UDP через прокси блокируется.";
        RoutingSummary.Text = (BypassDomains.IsChecked == true
            ? "Домены .ru и .рф открываются напрямую."
            : "Обход для зон .ru и .рф выключен.") +
            $"\nСвои исключения — сайтов {SiteList.Items.Count}, приложений {AppList.Items.Count}.";
    }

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
        return new Profile(Protocol, host, port, User.Text, Secret.Password) {
            BypassRussianDomains = BypassDomains.IsChecked == true,
            DirectSites = SiteList.Items.Cast<string>().ToArray(),
            DirectApps = AppList.Items.Cast<string>().ToArray()
        };
    }
    private Profile? SaveProfile()
    {
        if (!string.IsNullOrWhiteSpace(SiteInput.Text) && !AddException(SiteInput) ||
            !string.IsNullOrWhiteSpace(AppInput.Text) && !AddException(AppInput)) {
            ExceptionsPage.IsSelected = true;
            return null;
        }
        try {
            var p = ReadProfile();
            p.Save(profilePath);
            ExceptionState.Text = ProfileState.Text = "Профиль сохранён.";
            return p;
        } catch (Exception ex) {
            if (ex is FormatException) Pages.SelectedIndex = 1;
            ExceptionState.Text = ProfileState.Text = Notice.Text = ex.Message;
            return null;
        }
    }
    private void SaveClick(object sender, RoutedEventArgs e)
    {
        if (SaveProfile() != null) Notice.Text = ProfileState.Text;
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
        using var result = await SendProbe();
        if (!result.IsSuccessStatusCode || result.Content.Headers.ContentType?.MediaType != "application/dns-message")
            throw new InvalidOperationException($"Проверка DNS через прокси не прошла (HTTP {(int)result.StatusCode}).");

        async Task<HttpResponseMessage> SendProbe()
        {
            try { return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token); }
            catch (HttpRequestException ex) when (p.Type == "HTTPS" && ex.GetBaseException() is AuthenticationException) {
                throw new InvalidOperationException("Ошибка TLS при подключении. Если в Proxifier выбран HTTPS, проверьте режим «HTTP CONNECT». Для прокси с TLS проверьте имя сервера и сертификат.", ex);
            }
        }
    }

    private void ToggleClick(object sender, RoutedEventArgs e)
    {
        if (attempt != null) { Stop(); return; }
        if (string.IsNullOrWhiteSpace(Host.Text) && Pages.SelectedIndex == 0) {
            ProfileClick(sender, e); return;
        }
        if (SaveProfile() is {} p) Connect(p);
    }

    private async void Connect(Profile p)
    {
        using var session = new CancellationTokenSource();
        attempt = session;
        try {
            Fields.IsEnabled = SaveButton.IsEnabled = ExceptionsPage.IsEnabled = false;
            Toggle.Content = "Отменить"; Status.Text = "Проверка сервера…"; Notice.Text = "";
            UpdateEmptyState();
            session.CancelAfter(TimeSpan.FromSeconds(20));
            var endpoint = await ReachableEndpoint(p, session.Token);
            Status.Text = "Проверка DNS через прокси…";
            await CheckProxy(p, endpoint, session.Token);
            session.Token.ThrowIfCancellationRequested();
            Status.Text = "Запуск туннеля…";
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var controller = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var monitorSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            var core = new Tunnel();
            tunnel = core;
            core.Start(p.Configuration(endpoint, monitorSecret), line => {
                if (ConnectionMonitor.ListeningPort(line) is int port) controller.TrySetResult(port);
                if (line.Contains("sing-box started", StringComparison.OrdinalIgnoreCase)) ready.TrySetResult();
                if (line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) || line.Contains("ERROR", StringComparison.OrdinalIgnoreCase)) {
                    if (p.Password.Length > 0) line = line.Replace(p.Password, "***");
                    if (line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) &&
                        ready.TrySetException(new InvalidOperationException(line))) return;
                    RecordCoreError(core, line);
                }
            }, () => Dispatcher.BeginInvoke(new Action(() => {
                if (tunnel != core) return;
                if (!ready.Task.IsCompletedSuccessfully) {
                    ready.TrySetException(new InvalidOperationException("Сетевой процесс завершился при запуске. Подробности в журнале."));
                    return;
                }
                Stop(); Notice.Text = "Сетевой процесс завершился. Подробности в журнале.";
            })));
            await ready.Task.WaitAsync(session.Token);
            if (attempt != session) return;
            session.CancelAfter(Timeout.Infinite);
            Toggle.Content = "Отключить"; Status.Text = "Туннель включён";
            Notice.Text = $"{p.Type} · {p.Host}:{p.Port}";
            monitoring = true; Pages.SelectedIndex = 0;
            ExceptionsPage.IsEnabled = true;
            SaveExceptions.Content = "Сохранить и переподключить";
            UpdateEmptyState();
            AddLog($"Туннель включён · {p.Type} · {p.Host}");
            if (p.BypassRussianDomains) AddLog("Напрямую · .ru и .рф");
            AddLog($"Свои исключения · сайтов {p.DirectSites.Length} · приложений {p.DirectApps.Length}");
            if (!controller.Task.IsCompleted) FeedUnavailable();
            var controllerPort = await controller.Task.WaitAsync(session.Token);
            await ConnectionMonitor.Run(controllerPort, monitorSecret, ApplySnapshot, FeedUnavailable, session.Token);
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
        monitoring = feedUnavailable = false;
        rows.Clear(); byId.Clear(); Totals.Text = ""; Notice.Text = "";
        Fields.IsEnabled = SaveButton.IsEnabled = ExceptionsPage.IsEnabled = true;
        SaveExceptions.Content = "Сохранить";
        Toggle.Content = "Подключить"; Status.Text = "Отключено";
        UpdateEmptyState();
        if (active != null) AddLog("Отключено");
    }
    private void AddLog(string message) => AddLogLines(new[] { message });
    private void AddLogLines(IEnumerable<string> messages)
    {
        var time = DateTime.Now.ToString("HH:mm:ss");
        var previous = Log.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Log.Text = string.Join("\n", previous.Concat(messages.Select(m => $"{time}  {m}")).TakeLast(200));
        Log.ScrollToEnd();
    }
}
