using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace OrbitProxy;

public sealed record Profile(string Type, string Host, int Port, string User, string Password)
{
    private static readonly string FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OrbitProxy", "profile.dat");
    public static Profile? Load() => File.Exists(FilePath)
        ? JsonSerializer.Deserialize<Profile>(ProtectedData.Unprotect(File.ReadAllBytes(FilePath), null, DataProtectionScope.CurrentUser))
        : null;

    public void Save()
    {
        var data = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(this), null, DataProtectionScope.CurrentUser);
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        var temp = FilePath + ".tmp";
        File.WriteAllBytes(temp, data);
        File.Move(temp, FilePath, true);
    }

    public string Configuration(IPAddress endpoint) => Configuration(endpoint, null);

    public string Configuration(IPAddress endpoint, string? monitorSecret)
    {
        var proxy = new Dictionary<string, object> {
            ["type"] = Type == "SOCKS5" ? "socks" : "http", ["tag"] = "proxy",
            ["server"] = endpoint.ToString(), ["server_port"] = Port,
            ["username"] = User, ["password"] = Password
        };
        if (Type == "SOCKS5") proxy["version"] = "5";
        if (Type == "HTTPS") proxy["tls"] = new { enabled = true, server_name = Host };
        var rules = new List<object> { new { port = 53, action = "hijack-dns" } };
        if (Type != "SOCKS5") rules.Add(new { network = "udp", action = "reject" });
        return JsonSerializer.Serialize(new {
            log = new { level = "info" },
            dns = new { servers = new[] { new { type = "https", tag = "remote-dns", server = "1.1.1.1", detour = "proxy" } } },
            inbounds = new[] { new {
                type = "tun", interface_name = "OrbitProxy", address = new[] { "172.28.253.1/30", "fdfe:721a:ab00::1/126" },
                auto_route = true, strict_route = true, stack = "mixed"
            } },
            outbounds = new[] { proxy },
            route = new { auto_detect_interface = true, find_process = monitorSecret != null, final = "proxy", rules },
            experimental = monitorSecret == null ? null : new {
                clash_api = new { external_controller = "127.0.0.1:0", secret = monitorSecret }
            }
        });
    }
}
