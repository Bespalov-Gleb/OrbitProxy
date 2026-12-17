using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Microsoft.Win32;

namespace OrbitProxy;

public partial class MainWindow
{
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
        const string hint = "Введите имя программы с расширением .exe или выберите файл.";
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
            else AddItem(AppList, AppName(value));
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
            try { AddItem(AppList, AppName(file)); }
            catch (Exception ex) when (ex is FormatException or ArgumentException or IOException) {
                ExceptionState.Text = ex.Message;
                return;
            }
        }
    }

    private void RemoveException(object sender, RoutedEventArgs e)
    {
        var button = (Button)sender;
        var list = SiteList.IsAncestorOf(button) ? SiteList : AppList;
        list.Items.Remove(button.DataContext);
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
