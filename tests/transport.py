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
import struct
import subprocess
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
ENGINE = ROOT / "dist/engine/sing-box.exe"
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


def check_monitor(config, log, local_port, target_port):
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
    with socket.create_connection((LOCAL, local_port), timeout=4) as conn, conn.makefile("rb") as stream:
        conn.sendall(bytes.fromhex("05 01 00"))
        assert stream.read(2) == bytes.fromhex("05 00")
        conn.sendall(bytes.fromhex("05 01 00 01") + socket.inet_aton(LOCAL) + struct.pack("!H", target_port))
        assert stream.read(2) == bytes.fromhex("05 00")
        conn.sendall(b"GET / HTTP/1.1\r\n")  # Hold the connection open while sampling it.
        for _ in range(20):
            with local.open(req, timeout=3) as response:
                sample = json.load(response)
            if any(c["metadata"]["destinationPort"] == str(target_port) for c in sample["connections"] or []):
                return
            time.sleep(.05)
        raise AssertionError("Live connection missing from snapshot")


def check(protocol, target_port, folder):
    upstream_port, local_port = free_port(), free_port()
    script = """
    Add-Type -Path (Resolve-Path dist/OrbitProxy.dll)
    $p = [OrbitProxy.Profile]::new($env:TEST_PROTOCOL,'localhost',[int]$env:TEST_PORT,'guest','local-test')
    $p.Configuration([Net.IPAddress]::Loopback, 'loopback-smoke')
    """
    raw = subprocess.check_output(["pwsh", "-NoProfile", "-Command", script], cwd=ROOT,
                                  env=dict(os.environ, TEST_PROTOCOL=protocol, TEST_PORT=str(upstream_port)))
    subprocess.run([ENGINE, "check", "-c", "stdin"], input=raw, check=True)
    config = json.loads(raw)
    log = Path(folder) / f"{protocol}.log"
    config["log"]["output"] = str(log)
    assert config["inbounds"][0]["auto_route"] and config["inbounds"][0]["strict_route"]
    assert config["route"]["final"] == config["dns"]["servers"][0]["detour"] == "proxy"
    config["inbounds"] = [{"type": "socks", "listen": LOCAL, "listen_port": local_port}]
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
            check_monitor(config, log, local_port, target_port)
        else:
            assert {"network": "udp", "action": "reject"} in config["route"]["rules"]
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
