using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace OrbitProxy;

public sealed record Profile(string Type, string Host, int Port, string User, string Password)
{
    public bool BypassRussianDomains { get; init; } = true;
    public string[] DirectSites { get; init; } = [];
    public string[] DirectApps { get; init; } = [];
    private static readonly string[] DirectSuffixes = [".ru", ".xn--p1ai"];
    internal static readonly string FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OrbitProxy", "profile.dat");
    public static Profile? Load() => Load(FilePath);
    internal static Profile? Load(string path) => File.Exists(path)
        ? JsonSerializer.Deserialize<Profile>(ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser))
        : null;

    public void Save() => Save(FilePath);
    internal void Save(string path)
    {
        var data = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(this), null, DataProtectionScope.CurrentUser);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try {
            File.WriteAllBytes(temp, data);
            File.Move(temp, path, true);
        } finally { File.Delete(temp); }
    }

    public string Configuration(IPAddress endpoint) => Configuration(endpoint, null);

    public string Configuration(IPAddress endpoint, string? monitorSecret)
        => Configuration(endpoint, monitorSecret, UseIPv6ForTun());

    private static bool UseIPv6ForTun()
    {
        // Windows can keep the IPv6 loopback interface even when all other IPv6 is disabled.
        const int disableTunnelAndNativeIPv6 = 0x11;
        var mask = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters",
            "DisabledComponents", 0);
        if (mask is not int flags || (flags & disableTunnelAndNativeIPv6) != disableTunnelAndNativeIPv6)
            return true;
        // A registry change may still be pending a reboot. Check the effective bindings.
        return NetworkInterface.GetAllNetworkInterfaces().Any(adapter =>
            adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
            adapter.Supports(NetworkInterfaceComponent.IPv6));
    }

    internal string Configuration(IPAddress endpoint, string? monitorSecret, bool useIPv6)
    {
        var proxy = new Dictionary<string, object> {
            ["type"] = Type == "SOCKS5" ? "socks" : "http", ["tag"] = "proxy",
            ["server"] = endpoint.ToString(), ["server_port"] = Port,
            ["username"] = User, ["password"] = Password
        };
        if (Type == "SOCKS5") proxy["version"] = "5";
        if (Type == "HTTPS") proxy["tls"] = new { enabled = true, server_name = Host };
        var rules = new List<object> { new { port = 53, action = "hijack-dns" } };
        var outbounds = new List<object> { proxy };
        var dnsServers = new List<object> {
            new { type = "https", tag = "remote-dns", server = "1.1.1.1", detour = "proxy" }
        };
        var dnsRules = new List<object>();
        var idn = new IdnMapping();
        var suffixes = DirectSites.Select(site => idn.GetAscii(site))
            .Concat(BypassRussianDomains ? DirectSuffixes : []).ToArray();
        if (suffixes.Length > 0 || DirectApps.Length > 0) {
            dnsServers.Add(new { type = "https", tag = "direct-dns", server = "1.1.1.1" });
            outbounds.Add(new { type = "direct", tag = "direct",
                domain_resolver = new { server = "direct-dns", strategy = useIPv6 ? "prefer_ipv4" : "ipv4_only" } });
        }
        if (DirectApps.Length > 0) {
            var paths = DirectApps.Select(app => {
                var prefix = Path.IsPathFullyQualified(app) ? "^" : @"(?:^|[\\/])";
                return "(?i)" + prefix + Regex.Escape(app) + "$";
            }).ToArray();
            rules.Add(new { process_path_regex = paths, action = "route", outbound = "direct" });
        }
        if (suffixes.Length > 0) {
            // Separate synthetic addresses keep names distinct even on a shared CDN IP.
            dnsServers.Add(new { type = "fakeip", tag = "site-names",
                inet4_range = "198.18.0.0/15", inet6_range = "fc00::/18" });
            dnsRules.Add(new { domain_suffix = suffixes, query_type = new[] { "A", "AAAA" },
                action = "route", server = "site-names", rewrite_ttl = 1 });
            dnsRules.Add(new { domain_suffix = suffixes, action = "route", server = "direct-dns" });
            var direct = new { domain_suffix = suffixes, action = "route", outbound = "direct" };
            rules.Add(direct);
            // Cached DNS and browser DoH can leave only an IP at the TUN boundary.
            rules.Add(new { action = "sniff", sniffer = new[] { "http", "tls", "quic" }, timeout = "500ms" });
            rules.Add(direct);
        }
        if (Type != "SOCKS5") rules.Add(new { network = "udp", action = "reject" });
        return JsonSerializer.Serialize(new {
            log = new { level = "info" },
            dns = new { servers = dnsServers, rules = dnsRules, final = "remote-dns" },
            inbounds = new[] { new {
                type = "tun", interface_name = "OrbitProxy", address = useIPv6
                    ? new[] { "172.28.253.1/30", "fdfe:721a:ab00::1/126" }
                    : new[] { "172.28.253.1/30" },
                auto_route = true, strict_route = true, stack = "mixed"
            } },
            outbounds,
            route = new { auto_detect_interface = true, find_process = monitorSecret != null || DirectApps.Length > 0, final = "proxy", rules },
            experimental = monitorSecret == null ? null : new {
                clash_api = new { external_controller = "127.0.0.1:0", secret = monitorSecret }
            }
        });
    }
}
