using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace OrbitProxy;

internal sealed record RunningApp(string Path, string Title, ImageSource? Icon, bool HasWindow);

internal static class RunningApps
{
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconEx(string file, int index, out IntPtr large, IntPtr small, uint count);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr icon);

    private static ImageSource? ReadIcon(string path)
    {
        ExtractIconEx(path, 0, out var icon, IntPtr.Zero, 1);
        if (icon == IntPtr.Zero) return null;
        try {
            var source = Imaging.CreateBitmapSourceFromHIcon(icon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            source.Freeze();
            return source;
        } finally { DestroyIcon(icon); }
    }

    public static RunningApp[] Scan()
    {
        using var current = Process.GetCurrentProcess();
        var paths = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        var engine = Path.Combine(AppContext.BaseDirectory, "engine", "sing-box.exe");
        foreach (var process in Process.GetProcesses()) {
            using (process) {
                try {
                    if (process.Id == current.Id || process.SessionId != current.SessionId) continue;
                    var path = process.MainModule?.FileName;
                    if (path == null || !Path.IsPathFullyQualified(path) ||
                        !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                        path.Equals(engine, StringComparison.OrdinalIgnoreCase)) continue;
                    paths[path] = paths.GetValueOrDefault(path) || process.MainWindowHandle != IntPtr.Zero;
                } catch (Exception e) when (e is Win32Exception or InvalidOperationException or NotSupportedException) {
                    // Protected processes and programs that exited during enumeration.
                }
            }
        }

        var apps = new List<RunningApp>();
        foreach (var (path, hasWindow) in paths) {
            var title = Path.GetFileNameWithoutExtension(path);
            ImageSource? icon = null;
            try {
                // Don't fetch version resources or icons from network shares.
                if (new DriveInfo(Path.GetPathRoot(path)!).DriveType == DriveType.Fixed) {
                    var description = FileVersionInfo.GetVersionInfo(path).FileDescription?.Trim();
                    if (!string.IsNullOrWhiteSpace(description)) title = description;
                    icon = ReadIcon(path);
                }
            } catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException
                or Win32Exception or ExternalException or InvalidOperationException or NotSupportedException) {
                // A missing icon or version resource shouldn't hide a usable executable.
            }
            apps.Add(new(path, title, icon, hasWindow));
        }
        return apps.OrderByDescending(a => a.HasWindow)
            .ThenBy(a => a.Title, StringComparer.CurrentCultureIgnoreCase).ToArray();
    }
}
