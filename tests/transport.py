"""Loopback-only smoke check. Run after build.ps1 with Python + cryptography and pwsh."""
import contextlib
import datetime
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import tempfile
import urllib.request
import urllib.error

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
BUILD_DIR = Path(os.environ.get("ORBIT_TEST_DIST", ROOT / "dist")).resolve()
ENGINE = BUILD_DIR / "engine/sing-box.exe"
LOCAL = "127.0.0.1"
AUTH = {"username": "guest", "password": "local-test"}


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"orbit-loopback")

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def core(config, port):
    with subprocess.Popen([ENGINE, "run", "--disable-color", "-c", "stdin"], stdin=subprocess.PIPE,
                          stderr=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            child.stdin.write(json.dumps(config).encode())
            child.stdin.close()
            for _ in range(120):
                if child.poll() is not None:
                    raise RuntimeError(child.stderr.read().decode())
                try:
                    with socket.create_connection((LOCAL, port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.05)
            else:
                raise TimeoutError("Local test listener did not start")
            yield
        finally:
            child.kill()


def certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode())


def udp_roundtrip(port):
    with socket.create_connection((LOCAL, port), timeout=3) as ctrl, socket.socket(type=socket.SOCK_DGRAM) as echo:
        ctrl.sendall(bytes.fromhex("05 01 00"))
        stream = ctrl.makefile("rb")
        assert stream.read(2) == bytes.fromhex("05 00")
        ctrl.sendall(bytes.fromhex("05 03 00 01 00 00 00 00 00 00"))
        header = stream.read(4)
        assert header[:2] == bytes.fromhex("05 00")
        addr = ipaddress.ip_address(stream.read({1: 4, 4: 16}[header[3]]))
        relay = (LOCAL if addr.is_unspecified else str(addr), struct.unpack("!H", stream.read(2))[0])
        echo.bind((LOCAL, 0))
        echo.settimeout(4)
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(4)
            packet = bytes.fromhex("00 00 00 01") + socket.inet_aton(LOCAL) + struct.pack("!H", echo.getsockname()[1])
            client.sendto(packet + b"ping", relay)
            data, sender = echo.recvfrom(1024)
            assert data == b"ping"
            echo.sendto(b"pong", sender)
            assert client.recv(1024).endswith(b"pong")


def monitor_reader(config, log):
    text = log.read_text(encoding="utf-8")
    match = re.search(r"restful api listening at (127\.0\.0\.1:\d+)", text, flags=re.I)
    assert match, "Missing loopback controller address"
    url = f"http://{match[1]}/connections"
    local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        local.open(url, timeout=3)
        raise AssertionError("Controller accepted an anonymous request")
    except urllib.error.HTTPError as error:
        assert error.code == 401
    token = config["experimental"]["clash_api"]["secret"]
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})

    def snapshot():
        with local.open(req, timeout=3) as response:
            return json.load(response)["connections"] or []
    return snapshot


def client_hello(host):
    output = ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=host)
    with contextlib.suppress(ssl.SSLWantReadError):
        client.do_handshake()
    return output.read()


def check_dns_route(local_port, target_port, host):
    # Ask the engine for a synthetic address, then use it without sending a hostname.
    with socket.create_connection((LOCAL, local_port), timeout=4) as conn, conn.makefile("rb") as stream:
        conn.sendall(bytes.fromhex("05 01 00"))
        assert stream.read(2) == bytes.fromhex("05 00")
        conn.sendall(bytes.fromhex("05 01 00 01 7f 00 00 01 00 35"))
        assert stream.read(10)[:2] == bytes.fromhex("05 00")
        labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in host.split("."))
        packet = bytes.fromhex("1234 0100 0001 0000 0000 0000") + labels + b"\0\0\1\0\1"
        conn.sendall(struct.pack("!H", len(packet)) + packet)
        size = struct.unpack("!H", stream.read(2))[0]
        reply = stream.read(size)
        address = ipaddress.ip_address(reply[-4:])
        assert address in ipaddress.ip_network("198.18.0.0/15"), address
    with socket.create_connection((LOCAL, local_port), timeout=4) as conn, conn.makefile("rb") as stream:
        conn.sendall(bytes.fromhex("05 01 00"))
        assert stream.read(2) == bytes.fromhex("05 00")
        conn.sendall(bytes.fromhex("05 01 00 01") + address.packed + struct.pack("!H", target_port))
        assert stream.read(10)[:2] == bytes.fromhex("05 00")
        conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
        assert stream.read().endswith(b"orbit-loopback")
    print(f"DNS-based routing for {host} without a visible hostname OK")


def check_routes(config, log, local_port, by_app=False):
    snapshot = monitor_reader(config, log)
    cases = [
        ("shop.example.ru", "direct"), ("xn--e1afmkfd.xn--p1ai", "direct"),
        ("example.ru.com", "proxy"), ("example.rr", "proxy"), ("guru", "proxy"),
        ("example.org", "proxy"), ("custom.test", "direct"), ("img.custom.test", "direct"),
        ("notcustom.test", "proxy"), ("custom.test.com", "proxy")
    ]
    if by_app:
        cases = [("example.org", "direct")]
    # Simulate a browser with its own DNS. All names share one destination IP.
    with socket.socket() as origin:
        origin.bind((LOCAL, 0))
        origin.listen()
        origin.settimeout(3)
        target_port = origin.getsockname()[1]
        for host, expected in cases:
            with socket.create_connection((LOCAL, local_port), timeout=4) as conn, conn.makefile("rb") as stream:
                conn.sendall(bytes.fromhex("05 01 00"))
                assert stream.read(2) == bytes.fromhex("05 00")
                conn.sendall(bytes.fromhex("05 01 00 01") + socket.inet_aton(LOCAL) + struct.pack("!H", target_port))
                assert stream.read(2) == bytes.fromhex("05 00")
                payload = client_hello(host) if host != "shop.example.ru" else b"GET / HTTP/1.1\r\nHost: shop.example.ru\r\n\r\n"
                conn.sendall(payload)
                with origin.accept()[0] as peer:
                    peer.settimeout(3)
                    with peer.makefile("rb") as received:
                        assert received.read(len(payload)) == payload
                    rows = [c for c in snapshot() if c["metadata"]["destinationPort"] == str(target_port)
                            and c["metadata"]["sourcePort"] == str(conn.getsockname()[1])]
                    assert len(rows) == 1 and rows[0]["chains"][0] == expected, (host, rows)
    print("App exclusion OK" if by_app else "HTTP Host and TLS SNI routing on a shared IP OK")


def check(protocol, target_port, folder):
    upstream_port, local_port = free_port(), free_port()
    script = """
    Add-Type -Path (Join-Path $env:ORBIT_TEST_DIST 'OrbitProxy.dll')
    $p = [OrbitProxy.Profile]::new($env:TEST_PROTOCOL,'localhost',[int]$env:TEST_PORT,'guest','local-test')
    $p.DirectSites = [string[]]@('custom.test')
    if ($env:TEST_PROTOCOL -eq 'HTTP') { $p.DirectApps = [string[]]@([IO.Path]::GetFileName($env:TEST_APP)) }
    if ($env:TEST_PROTOCOL -eq 'HTTPS') { $p.DirectApps = [string[]]@($env:TEST_APP) }
    if ($env:TEST_PROTOCOL -eq 'SOCKS5') { $p.DirectApps = [string[]]@('not-' + [IO.Path]::GetFileName($env:TEST_APP)) }
    $p.Configuration([Net.IPAddress]::Loopback, 'loopback-smoke')
    """
    raw = subprocess.check_output(["pwsh", "-NoProfile", "-Command", script], cwd=ROOT,
                                  env=dict(os.environ, ORBIT_TEST_DIST=str(BUILD_DIR),
                                           TEST_PROTOCOL=protocol, TEST_PORT=str(upstream_port),
                                           TEST_APP=str(Path(sys.executable).resolve()).upper()))
    subprocess.run([ENGINE, "check", "-c", "stdin"], input=raw, check=True)
    config = json.loads(raw)
    log = Path(folder) / f"{protocol}.log"
    config["log"]["output"] = str(log)
    assert config["inbounds"][0]["auto_route"] and config["inbounds"][0]["strict_route"]
    assert config["route"]["final"] == config["dns"]["servers"][0]["detour"] == "proxy"
    config["inbounds"] = [{"type": "socks", "listen": LOCAL, "listen_port": local_port}]
    config["dns"]["servers"] = [
        {"type": "hosts", "tag": "direct-dns", "predefined": {"shop.example.ru": LOCAL, "img.custom.test": LOCAL}}
        if server["tag"] == "direct-dns" else server for server in config["dns"]["servers"]
    ]
    inbound = {"type": "socks" if protocol == "SOCKS5" else "http", "listen": LOCAL,
               "listen_port": upstream_port, "users": [AUTH]}
    if protocol == "HTTPS":
        cert, key = certificate()
        inbound["tls"] = {"enabled": True, "certificate": cert, "key": key}
        config["outbounds"][0]["tls"]["certificate"] = cert
    with core({"inbounds": [inbound], "outbounds": [{"type": "direct"}]}, upstream_port), core(config, local_port):
        # curl can bypass localhost through NO_PROXY even with an explicit proxy.
        env = {k: v for k, v in os.environ.items() if k.lower() != "no_proxy"}
        body = subprocess.check_output(["curl.exe", "-fsS", "--max-time", "5", "--proxy",
                                        f"socks5://{LOCAL}:{local_port}", f"http://{LOCAL}:{target_port}/"], env=env)
        assert body == b"orbit-loopback"
        if protocol == "SOCKS5":
            udp_roundtrip(local_port)
            check_routes(config, log, local_port)
            check_dns_route(local_port, target_port, "img.custom.test")
            check_dns_route(local_port, target_port, "shop.example.ru")
        else:
            assert {"network": "udp", "action": "reject"} in config["route"]["rules"]
            check_dns_route(local_port, target_port, "shop.example.ru")
            check_routes(config, log, local_port, by_app=True)
    print(f"{protocol} authenticated forwarding OK", flush=True)


if __name__ == "__main__":
    with http.server.ThreadingHTTPServer((LOCAL, 0), Echo) as server, tempfile.TemporaryDirectory() as folder:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            for kind in ("SOCKS5", "HTTP", "HTTPS"):
                check(kind, server.server_port, folder)
        finally:
            server.shutdown()
            thread.join()
