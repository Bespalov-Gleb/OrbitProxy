using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;

namespace OrbitProxy;

public partial class MainWindow
{
    private readonly List<string> appRules = new();
    private RunningApp[] runningApps = [];
    private bool scanning;
    private bool scanFailed;

    private sealed record AppChoice(string Rule, string Title, string Detail, ImageSource? Icon, bool Excluded);

    private void ExceptionsSelected(object sender, SelectionChangedEventArgs e)
    {
        if (e.OriginalSource == Pages && ExceptionsPage.IsSelected) ReloadApps(sender, e);
    }

    private async void ReloadApps(object sender, RoutedEventArgs e)
    {
        if (scanning) return;
        scanning = true;
        scanFailed = false;
        RefreshApps.IsEnabled = false;
        RefreshAppList();
        try {
            runningApps = await Task.Run(RunningApps.Scan);
        } catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or UnauthorizedAccessException) {
            scanFailed = true;
        } finally {
            scanning = false;
            RefreshApps.IsEnabled = true;
            RefreshAppList();
        }
    }

    private void FilterApps(object sender, TextChangedEventArgs e) => RefreshAppList();

    private void ClearAppSearch(object sender, RoutedEventArgs e)
    {
        AppInput.Clear();
        AppInput.Focus();
    }

    private void RefreshAppList()
    {
        var query = AppInput.Text.Trim();
        var rules = appRules.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var choices = new List<AppChoice>();
        foreach (var rule in appRules) {
            bool byPath = Path.IsPathFullyQualified(rule);
            var app = runningApps.FirstOrDefault(a => string.Equals(rule,
                byPath ? a.Path : Path.GetFileName(a.Path), StringComparison.OrdinalIgnoreCase));
            choices.Add(new(rule, app?.Title ?? Path.GetFileNameWithoutExtension(rule),
                byPath ? rule : "По имени · " + rule, app?.Icon, true));
        }
        foreach (var app in runningApps) {
            var name = Path.GetFileName(app.Path);
            if (rules.Contains(app.Path) || rules.Contains(name)) continue;
            choices.Add(new(app.Path, app.Title, name, app.Icon, false));
        }
        choices.RemoveAll(a => !a.Title.Contains(query, StringComparison.CurrentCultureIgnoreCase) &&
            !a.Rule.Contains(query, StringComparison.OrdinalIgnoreCase));
        AppList.ItemsSource = choices;
        ClearSearch.Visibility = query.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        AppListHint.Visibility = choices.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        AppListHint.Text = scanning ? "Ищем запущенные программы…" :
            scanFailed ? "Не удалось получить список. Обновите его или выберите файл." :
            query.Length > 0 ? "Совпадений нет. Выберите файл или добавьте имя с расширением .exe." :
            "Нет доступных программ. Запустите приложение и обновите список.";
        if (scanFailed && choices.Count > 0) ExceptionState.Text = "Не удалось обновить список программ.";
    }

    private void AddAppRule(string rule)
    {
        if (appRules.Contains(rule, StringComparer.OrdinalIgnoreCase)) {
            ExceptionState.Text = "Такое правило уже есть в списке.";
        } else {
            appRules.Insert(0, rule);
            ExceptionsEdited();
            RefreshAppList();
        }
        AppInput.Clear();
        if (AppList.Items.Count > 0) AppList.ScrollIntoView(AppList.Items[0]);
    }

    private void ToggleApp(object sender, RoutedEventArgs e)
    {
        var choice = (AppChoice)((Button)sender).DataContext;
        if (!choice.Excluded) {
            AddAppRule(choice.Rule);
            return;
        }
        appRules.Remove(choice.Rule);
        ExceptionsEdited();
        RefreshAppList();
    }

    private static string SiteName(string value)
    {
        const string hint = "Введите домен или ссылку, например example.org.";
        if (value.StartsWith("*.", StringComparison.Ordinal)) value = value[2..];
        if (!value.Contains("://")) value = "https://" + value;
        if (value.Contains('\\') || !Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || uri.UserInfo.Length != 0 ||
            uri.HostNameType != UriHostNameType.Dns) throw new FormatException(hint);
        var host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        if (!host.Contains('.') || host.Length > 253 || host.Contains('_') ||
            Uri.CheckHostName(host) != UriHostNameType.Dns) throw new FormatException(hint);
        try { return new IdnMapping().GetUnicode(host); }
        catch (ArgumentException) { throw new FormatException(hint); }
    }

    private static string AppName(string value)
    {
        const string hint = "Выберите программу в списке или введите полное имя, например Telegram.exe.";
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"') value = value[1..^1];
        var name = Path.GetFileName(value);
        if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(name[..^4]) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new FormatException(hint);
        if (name == value) return name;
        if (!Path.IsPathFullyQualified(value) || value.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0)
            throw new FormatException(hint);
        return Path.GetFullPath(value);
    }

    private void OpenExceptions(object sender, RoutedEventArgs e)
    {
        ExceptionsPage.IsSelected = true;
        SiteInput.Focus();
    }

    private void AddSiteClick(object sender, RoutedEventArgs e) => AddException(SiteInput);
    private void AddAppClick(object sender, RoutedEventArgs e) => AddException(AppInput);

    private void ExceptionKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        AddException((TextBox)sender);
    }

    private bool AddException(TextBox input)
    {
        try {
            var value = input.Text.Trim();
            if (input == SiteInput) AddItem(SiteList, SiteName(value));
            else if (value.Length > 0 && !value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                AppList.Items.Count == 1 && AppList.Items[0] is AppChoice { Excluded: false } match)
                AddAppRule(match.Rule);
            else AddAppRule(AppName(value));
            input.Clear();
            return true;
        } catch (Exception ex) when (ex is FormatException or ArgumentException or IOException) {
            ExceptionState.Text = ex.Message;
            input.Focus();
            input.SelectAll();
            return false;
        }
    }

    private void AddItem(ListBox list, string value)
    {
        var existing = list.Items.Cast<string>().FirstOrDefault(item =>
            string.Equals(item, value, StringComparison.OrdinalIgnoreCase));
        if (existing == null) {
            list.Items.Add(value);
            ExceptionsEdited();
        } else ExceptionState.Text = "Такое правило уже есть в списке.";
        list.SelectedItem = existing ?? value;
        list.ScrollIntoView(list.SelectedItem);
    }

    private void BrowseApps(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Программы (*.exe)|*.exe", Multiselect = true };
        if (dialog.ShowDialog(this) != true) return;
        foreach (var file in dialog.FileNames) {
            try { AddAppRule(AppName(file)); }
            catch (Exception ex) when (ex is FormatException or ArgumentException or IOException) {
                ExceptionState.Text = ex.Message;
                return;
            }
        }
    }

    private void RemoveException(object sender, RoutedEventArgs e)
    {
        var button = (Button)sender;
        SiteList.Items.Remove(button.DataContext);
        ExceptionsEdited();
    }

    private void ExceptionsEdited()
    {
        ProfileState.Text = ExceptionState.Text = "Есть несохранённые изменения.";
        UpdateCoverage();
    }

    private void SaveExceptionsClick(object sender, RoutedEventArgs e)
    {
        if (SaveProfile() is not {} p || !monitoring) return;
        Stop();
        Connect(p);
    }
}
