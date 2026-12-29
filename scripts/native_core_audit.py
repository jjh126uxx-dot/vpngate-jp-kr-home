#!/usr/bin/env python3
"""Real-exit country audit using FlClash's own FlClashCore binary over named-pipe RPC.

Why this exists
---------------
Free subscription node names frequently disagree with the real egress country
(e.g. a node labelled "美国4" exits in Thailand, so a naive `url-test` for the
US category always picks that Thailand node).

Upstream standalone Mihomo builds also reject some TLS fingerprints that
FlClash's own core connects to fine. This module drives the *exact* FlClashCore
binary in isolated child processes (no TUN, no local ports, physical NIC binding,
DoH-resolved hosts overrides so FlClash's fake-ip DNS cannot swallow probes) and
calls the native `probe.outboundIp` RPC through each node to learn:

    node_key -> {country, exit_ip, rtt_ms, alive, checked_at, probe}

Only nodes confirmed alive with a verified 2-letter exit country are classified
into that country's category. Nodes confirmed dead in two independent passes are
kept out of classified pools (the original subscriptions/providers and their
auto-update settings are never modified).
"""
from __future__ import annotations

import base64
import http.client
import concurrent.futures
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

import yaml

from exit_consensus import CONSENSUS_URLS, advance_stability, evidence_row, observation, stable_consensus_country

KEY_FIELDS = (
    "server", "port", "type", "uuid", "password", "cipher", "tls", "sni", "servername",
    "network", "path", "host", "ws-opts", "grpc-opts", "alpn", "client-fingerprint",
    "flow", "plugin", "plugin-opts", "transport", "obfs", "obfs-host", "up", "down",
    "skip-cert-verify",
)

DEFAULT_CORE_BIN = os.environ.get(
    "FLCLASH_CORE_BIN",
    r"C:\Program Files\FlClashHelperService\FlClashCore.exe",
)
DEFAULT_FLCLASH_HOME = Path(
    os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming"))
) / "com.follow" / "clash"

CACHE_TTL_SECONDS = 72 * 3600
NEGATIVE_TTL_SECONDS = 12 * 3600
DNS_TTL_SECONDS = 24 * 3600
DNS_NEGATIVE_TTL = 3600

PASS1_URLS = ["https://api.ip.sb/geoip"]
PASS2_URLS = [
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://api.country.is",
]
DEFAULT_PASS1_URL = "http://ip-api.com/json/"
DEFAULT_PASS2_URLS = ["http://ip-api.com/json/"]
ECHO_DOMAINS = (
    "api.ip.sb",
    "www.cloudflare.com",
    "api.country.is",
    "ip-api.com",
    "cloudflare-dns.com",
    "dns.google",
)
SKIP_TYPES: set[str] = set()
EXTRA_DROP_FIELDS = (
    "dialer-proxy", "proxy", "sub_tag", "country", "delay",
    "x-toolall-mihomo", "x-hiddify", "remark",
)
_VALID_CC = re.compile(r"^[A-Z]{2}$")
_TLS_CONTEXT: ssl.SSLContext | None = None
_TLS_CONTEXT_LOCK = threading.Lock()


def default_tls_context() -> ssl.SSLContext:
    """Reuse certificate roots without weakening HTTPS verification.

    Constructing a context reloads every Windows root store. Doing that for
    every node adds local latency before the proxy request can even start.
    One immutable context is safe for concurrent sockets and retains the
    default CERT_REQUIRED and hostname checks for each destination host.
    """
    global _TLS_CONTEXT
    if _TLS_CONTEXT is None:
        with _TLS_CONTEXT_LOCK:
            if _TLS_CONTEXT is None:
                _TLS_CONTEXT = ssl.create_default_context()
    return _TLS_CONTEXT


class CoreBrokenError(RuntimeError):
    """The probe core process or named pipe failed (infrastructure error)."""


def node_key(node: dict) -> str:
    selected = {k: node.get(k) for k in KEY_FIELDS if k in node}
    return hashlib.sha256(
        json.dumps(selected, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:20]


def sanitize_node(raw: dict, name: str | None = None) -> dict:
    node = dict(raw)
    for field in EXTRA_DROP_FIELDS:
        node.pop(field, None)
    for field in ("username", "password", "uuid", "cipher", "sni", "servername", "alterId", "alter-id"):
        if field in node:
            if node[field] is None:
                node.pop(field)
            elif not isinstance(node[field], str):
                node[field] = str(node[field])
    if name is not None:
        node["name"] = name
    return node


def dechunk(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(data[i:j].split(b";")[0].strip(), 16)
        except ValueError:
            break
        i = j + 2
        if size == 0:
            break
        out += data[i:i + size]
        i += size + 2
    return bytes(out)


def doh_query(domain: str, doh_ip: str = "1.1.1.1", bind_ip: str | None = None, timeout: float = 4.0) -> list[str]:
    try:
        socket.inet_aton(domain)
        return [domain]
    except OSError:
        pass
    try:
        labels = [p for p in domain.rstrip(".").split(".") if p]
        q = b"".join(bytes([len(p)]) + p.encode("idna") for p in labels) + b"\x00" + struct.pack(">HH", 1, 1)
    except Exception:
        return []
    if not labels:
        return []
    pkt = struct.pack(">HHHHHH", 0x2222, 0x0100, 1, 0, 0, 0) + q
    for doh_server in (doh_ip, "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if bind_ip:
                s.bind((bind_ip, 0))
            s.connect((doh_server, 443))
            ctx = default_tls_context()
            ss = ctx.wrap_socket(s, server_hostname="cloudflare-dns.com")
            ss.settimeout(timeout)
            b64 = base64.urlsafe_b64encode(pkt).rstrip(b"=").decode("ascii")
            ss.sendall(
                f"GET /dns-query?dns={b64} HTTP/1.1\r\nHost: cloudflare-dns.com\r\n"
                "Accept: application/dns-message\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            raw = b""
            while len(raw) < 65536:
                chunk = ss.recv(8192)
                if not chunk:
                    break
                raw += chunk
            ss.close()
        except Exception:
            try:
                s.close()
            except OSError:
                pass
            continue
        finally:
            try:
                s.close()
            except OSError:
                pass

        if b"\r\n\r\n" not in raw:
            continue
        hdr, body = raw.split(b"\r\n\r\n", 1)
        if b"chunked" in hdr.lower():
            body = dechunk(body)
        if len(body) < 12:
            continue

        def skip_name(buf: bytes, off: int) -> int:
            while off < len(buf):
                ln = buf[off]
                if ln == 0:
                    return off + 1
                if (ln & 0xC0) == 0xC0:
                    return off + 2
                off += 1 + ln
            return len(buf)

        qdcount, ancount = struct.unpack(">HH", body[4:8])
        off = 12
        for _ in range(qdcount):
            off = skip_name(body, off) + 4
        ips: list[str] = []
        for _ in range(min(ancount, 64)):
            if off >= len(body):
                break
            off = skip_name(body, off)
            if off + 10 > len(body):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", body[off:off + 10])
            off += 10
            if rtype == 1 and rdlen == 4 and off + 4 <= len(body):
                ips.append(".".join(str(x) for x in body[off:off + 4]))
            off += rdlen
        if ips:
            return ips
    return []


def detect_physical_interface() -> tuple[str | None, str | None]:
    """Return (interface_name, ipv4) of the physical NIC with a default route."""
    exclude_re = re.compile(
        r"tun|tap|wintun|vethernet|hyper-v|flclash|clash|meta|oppa|utun|tailscale|wireguard|virtual|loopback",
        re.I,
    )
    if os.name == "nt":
        ps = (
            "$r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
            "Sort-Object InterfaceMetric, RouteMetric | Select-Object -First 12; "
            "foreach ($x in $r) { "
            "$ip = (Get-NetIPAddress -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress; "
            "Write-Output ($x.InterfaceAlias + '|' + $ip + '|' + $x.InterfaceMetric) }"
        )
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True, text=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
            rows = []
            for line in out.splitlines():
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 2 and parts[0] and parts[1] and not exclude_re.search(parts[0]):
                    rows.append((parts[0], parts[1]))
            if rows:
                return rows[0]
        except Exception:
            pass
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("1.1.1.1", 80))
            local_ip = s.getsockname()[0]
            s.close()
            if local_ip and not local_ip.startswith("28."):
                return "WLAN", local_ip
        except Exception:
            pass
    return None, None


def parse_ip_body(url: str, body: str) -> tuple[str | None, str | None]:
    if not body:
        return None, None
    try:
        if "cdn-cgi/trace" in url:
            kv = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
            ip, cc = kv.get("ip"), (kv.get("loc") or "").upper()
            if ip and cc and _VALID_CC.match(cc) and cc not in ("XX", "T1"):
                return ip, cc
            return None, None
        d = json.loads(body)
        if not isinstance(d, dict):
            return None, None
        ip = d.get("ip") or d.get("query") or d.get("address")
        cc = d.get("country_code") or d.get("country") or d.get("countryCode") or d.get("cc")
        if not cc and isinstance(d.get("country"), str) and len(d["country"]) != 2:
            cc = None
        if isinstance(cc, str) and _VALID_CC.match(cc.upper()):
            cc = cc.upper()
        else:
            cc = None
        if cc in ("XX", "T1"):
            cc = None
        return (str(ip) if ip else None), cc
    except Exception:
        return None, None


class PipeRpcCore:
    """Minimal named-pipe JSON-RPC client for FlClashCore.exe (Windows)."""

    def __init__(
        self,
        core_bin: str | Path = DEFAULT_CORE_BIN,
        flclash_home: Path = DEFAULT_FLCLASH_HOME,
        home_dir: Path | None = None,
    ) -> None:
        self.core_bin = str(core_bin)
        self.flclash_home = Path(flclash_home)
        self.home_dir = Path(home_dir) if home_dir else Path(tempfile.mkdtemp(prefix="flclash-exit-audit-home-"))
        self.token = secrets.token_hex(16)
        self.pipe_name = r"\\.\pipe\FlClashCore_" + secrets.token_hex(16)
        self._cv = threading.Condition()
        self._next_id = 0
        self._pending: dict[int, dict] = {}
        self._closed = False
        self._reader_error = ""
        self.proc: subprocess.Popen | None = None
        self.pipe = None
        self._stderr_fh = None

    @staticmethod
    def _win():
        import win32file
        import win32pipe
        import pywintypes
        return win32file, win32pipe, pywintypes

    def _available(self) -> int:
        win32pipe = self._win()[1]
        pywintypes = self._win()[2]
        try:
            _, avail, _ = win32pipe.PeekNamedPipe(self.pipe, 0)
            return avail
        except pywintypes.error as e:
            if e.winerror in (109, 232, 233, 995):
                raise EOFError(f"pipe closed (winerror {e.winerror})") from e
            raise

    def _read_exact(self, n: int, timeout: float = 15.0) -> bytes:
        win32file = self._win()[0]
        out = bytearray()
        deadline = time.time() + timeout
        while len(out) < n:
            if self.proc is not None and self.proc.poll() is not None:
                raise EOFError(f"core process exited rc={self.proc.returncode}")
            avail = self._available()
            if avail > 0:
                want = min(avail, n - len(out), 65536)
                chunk = win32file.ReadFile(self.pipe, want)[1]
                if not chunk:
                    raise EOFError("pipe closed (0 bytes)")
                out.extend(chunk)
                continue
            remain = deadline - time.time()
            if remain <= 0:
                raise TimeoutError(f"pipe read timeout ({len(out)}/{n} bytes)")
            time.sleep(min(0.02, remain))
        return bytes(out)

    def _read_frame(self, timeout: float = 15.0) -> bytes:
        (length,) = struct.unpack("<I", self._read_exact(4, timeout=timeout))
        return self._read_exact(length, timeout=timeout)

    def _write_frame(self, payload: bytes) -> None:
        self._win()[0].WriteFile(self.pipe, struct.pack("<I", len(payload)) + payload)

    def start(self) -> Any:
        win32pipe = self._win()[1]
        pywintypes = self._win()[2]
        if not Path(self.core_bin).exists():
            raise CoreBrokenError(f"FlClashCore binary not found: {self.core_bin}")
        self.home_dir.mkdir(parents=True, exist_ok=True)
        for name in ("GEOIP.metadb", "GEOIP.dat", "GEOSITE.dat", "ASN.mmdb"):
            src = self.flclash_home / name
            dst = self.home_dir / name
            if src.exists() and not dst.exists():
                try:
                    os.link(src, dst)
                except OSError:
                    shutil.copy2(src, dst)
        self.pipe = win32pipe.CreateNamedPipe(
            self.pipe_name,
            win32pipe.PIPE_ACCESS_DUPLEX,
            win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT,
            1,
            8 * 1024 * 1024,
            8 * 1024 * 1024,
            0,
            None,
        )
        self._stderr_fh = open(str(self.home_dir / "core-stderr.log"), "wb")
        try:
            self.proc = subprocess.Popen(
                [self.core_bin, self.pipe_name],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=self._stderr_fh,
                cwd=str(self.home_dir),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.proc.stdin.write((self.token + "\n").encode("ascii"))
            self.proc.stdin.close()
            try:
                win32pipe.ConnectNamedPipe(self.pipe, None)
            except pywintypes.error as e:
                if e.winerror != 535:
                    raise
            init_nonce = self._read_frame(timeout=20)
            resp_nonce = secrets.token_bytes(16)
            key = self.token.encode("utf-8")
            label = b"concord-ipc/1"
            resp_proof = hmac.new(key, label + bytes([2]) + init_nonce + resp_nonce, hashlib.sha256).digest()
            self._write_frame(resp_nonce + resp_proof)
            init_proof = self._read_frame(timeout=20)
            expected = hmac.new(key, label + bytes([1]) + init_nonce + resp_nonce, hashlib.sha256).digest()
            if not hmac.compare_digest(init_proof, expected):
                raise CoreBrokenError("Core handshake proof mismatch")
        except Exception as e:
            self.close()
            if isinstance(e, CoreBrokenError):
                raise
            raise CoreBrokenError(f"core handshake failed: {e}") from e

        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()
        try:
            hello = self.call(
                "core.hello",
                {"protocol": {"min": 1, "max": 1}, "client": {"name": "flclash-exit-audit", "version": "0.9.7"}},
                timeout=20,
            )
            self.call("core.init", {"home": str(self.home_dir)}, timeout=40)
            return hello
        except Exception as e:
            self.close()
            raise CoreBrokenError(f"core init failed: {e}") from e

    def _reader_loop(self) -> None:
        try:
            while not self._closed:
                hdr = self._read_exact(4, timeout=86400)
                (length,) = struct.unpack("<I", hdr)
                if length > 256 * 1024 * 1024:
                    raise RuntimeError(f"oversized frame {length}")
                body = self._read_exact(length, timeout=120)
                msg = json.loads(bytes(body).decode("utf-8"))
                mid = msg.get("id")
                if mid is not None:
                    with self._cv:
                        self._pending[mid] = msg
                        self._cv.notify_all()
        except Exception as e:
            with self._cv:
                self._closed = True
                self._reader_error = repr(e)
                self._cv.notify_all()

    def call(self, method: str, params: Any = None, timeout: float = 30.0) -> Any:
        with self._cv:
            if self._closed:
                raise CoreBrokenError(f"core pipe closed: {self._reader_error}")
            self._next_id += 1
            mid = self._next_id
            msg = {"jsonrpc": "2.0", "id": mid, "method": method}
            if params is not None:
                msg["params"] = params
            raw = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            try:
                self._write_frame(raw)
            except Exception as e:
                raise CoreBrokenError(f"pipe write failed: {e}") from e
            deadline = time.time() + timeout
            while mid not in self._pending:
                if self._closed:
                    raise CoreBrokenError(f"core pipe closed during {method}: {self._reader_error}")
                remain = deadline - time.time()
                if remain <= 0:
                    raise TimeoutError(f"RPC {method} timed out after {timeout}s")
                self._cv.wait(min(remain, 0.5))
            resp = self._pending.pop(mid)
        if "error" in resp:
            raise RuntimeError(f"RPC {method} error: {json.dumps(resp['error'], ensure_ascii=False)}")
        return resp.get("result")

    def apply_nodes(
        self,
        nodes: list[dict],
        hosts: dict[str, Any],
        interface_name: str | None,
        timeout_ms: int,
        listeners: list[dict] | None = None,
    ) -> None:
        cfg_path = self.home_dir / "probe-config.yaml"
        cfg = {
            "port": 0,
            "socks-port": 0,
            "redir-port": 0,
            "tproxy-port": 0,
            "mixed-port": 0,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "error",
            "ipv6": True,
            "external-controller": "",
            "secret": "",
            "profile": {"store-selected": False, "store-fake-ip": False},
            "tun": {"enable": False},
            "hosts": hosts,
            "dns": {
                "enable": True,
                "enhanced-mode": "redir-host",
                "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
                "proxy-server-nameserver": ["https://1.1.1.1/dns-query"],
            },
            "proxies": nodes,
            "inbounds": True,
            "listeners": listeners or [],
            "proxy-groups": [
                {
                    "name": "PROBE",
                    "type": "select",
                    "proxies": [n["name"] for n in nodes] + ["DIRECT"],
                }
            ] if nodes else [{"name": "PROBE", "type": "select", "proxies": ["DIRECT"]}],
            "rules": ["MATCH,DIRECT"],
        }
        if interface_name:
            cfg["interface-name"] = interface_name
        cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
        patch = [
            {"op": "replace", "path": "/mixed-port", "value": 0},
            {"op": "replace", "path": "/port", "value": 0},
            {"op": "replace", "path": "/socks-port", "value": 0},
            {"op": "replace", "path": "/redir-port", "value": 0},
            {"op": "replace", "path": "/tproxy-port", "value": 0},
            {"op": "replace", "path": "/tun/enable", "value": False},
            {"op": "replace", "path": "/external-controller", "value": ""},
            {"op": "replace", "path": "/profile/store-selected", "value": False},
        ]
        if interface_name:
            patch.append({"op": "replace", "path": "/interface-name", "value": interface_name})
        recipe = {
            "source": {"path": str(cfg_path), "inbounds": False, "system": False},
            "patch": patch,
        }
        try:
            self.apply_config(recipe, timeout_ms)
        except CoreBrokenError:
            raise
        except Exception as e:
            raise CoreBrokenError(f"config.apply/engine.start failed: {e}") from e

    def apply_config(self, recipe: dict, timeout_ms: int) -> None:
        self.call("config.apply", {
            "source": {
                "compose": {
                    "compose": recipe,
                    "selection": {},
                    "options": {
                        "testUrl": "https://www.gstatic.com/generate_204",
                        "skipCertVerify": False,
                        "delayTestTimeout": max(timeout_ms, 8000),
                        "mitmCapture": False,
                    },
                    "host": {
                        "externalController": "",
                        "secret": "",
                        "externalControllerCors": {"allowOrigins": [], "allowPrivateNetwork": False},
                        "hostCredential": "",
                    },
                    "tailscaleInbound": {},
                }
            }
        }, timeout=180)
        self.call("engine.start", {}, timeout=30)

    def probe_url(self, rt_name: str, url: str, timeout_ms: int) -> dict[str, Any]:
        """Probe one URL through rt_name. Node failure returns alive=False;
        pipe/process failure raises CoreBrokenError."""
        try:
            r = self.call("probe.outboundIp", {
                "proxy": rt_name,
                "urls": [url],
                "timeout": int(timeout_ms),
            }, timeout=timeout_ms / 1000.0 + 12.0)
        except CoreBrokenError:
            raise
        except TimeoutError:
            return {"alive": False, "timeout": True}
        except Exception as e:
            return {"alive": False, "error": str(e)[:200]}
        if not isinstance(r, dict):
            return {"alive": False, "error": "bad-result"}
        if r.get("error"):
            return {"alive": False, "error": str(r.get("error"))[:120]}
        ip, cc = parse_ip_body(r.get("url") or url, r.get("body") or "")
        if ip and cc:
            return {"alive": True, "exit_ip": ip, "country": cc, "rtt_ms": r.get("delay")}
        return {"alive": False, "error": "unparsed"}

    def close(self) -> None:
        self._closed = True
        with self._cv:
            self._cv.notify_all()
        try:
            if self.pipe is not None:
                self._win()[0].CloseHandle(self.pipe)
        except Exception:
            pass
        self.pipe = None
        if self.proc is not None:
            try:
                self.proc.kill()
            except Exception:
                pass
            try:
                self.proc.wait(timeout=5)
            except Exception:
                pass
            self.proc = None
        if self._stderr_fh is not None:
            try:
                self._stderr_fh.close()
            except Exception:
                pass
            self._stderr_fh = None
        try:
            shutil.rmtree(self.home_dir, ignore_errors=True)
        except Exception:
            pass


class NativeExitAuditor:
    """Parallel multi-core real-exit auditor with persistent caching and 2-pass retry."""

    def __init__(
        self,
        core_bin: str | Path | None = None,
        *,
        cache_file: str | Path | None = None,
        dns_cache_file: str | Path | None = None,
        workers: int = 36,
        cores: int = 3,
        chunk_size: int = 200,
        timeout: float = 4.5,
        retry_timeout: float = 5.5,
        cache_ttl: float = CACHE_TTL_SECONDS,
        negative_ttl: float = NEGATIVE_TTL_SECONDS,
        interface_name: str | None = None,
        bind_ip: str | None = None,
        logger: Callable[[str], None] | None = None,
        consensus: bool = False,
    ) -> None:
        self.core_bin = str(core_bin or DEFAULT_CORE_BIN)
        self.cache_file = Path(cache_file) if cache_file else None
        self.dns_cache_file = Path(dns_cache_file) if dns_cache_file else None
        self.workers = max(4, int(workers))
        self.cores = max(1, int(cores))
        self.chunk_size = max(20, int(chunk_size))
        self.timeout = float(timeout)
        self.retry_timeout = float(retry_timeout)
        self.cache_ttl = float(cache_ttl)
        self.negative_ttl = float(negative_ttl)
        self.interface_name = interface_name
        self.bind_ip = bind_ip
        self.log = logger or (lambda msg: print(f"[audit] {msg}", flush=True))
        self.consensus = bool(consensus)
        self._cache_lock = threading.Lock()

        self.cache: dict[str, dict[str, Any]] = {}
        if self.cache_file and self.cache_file.exists():
            try:
                data = json.loads(self.cache_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.cache = {k: v for k, v in data.items() if isinstance(v, dict)}
            except Exception:
                self.cache = {}
        self.dns_cache: dict[str, dict[str, Any]] = {}
        if self.dns_cache_file and self.dns_cache_file.exists():
            try:
                data = json.loads(self.dns_cache_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.dns_cache = data
            except Exception:
                self.dns_cache = {}

    def save_cache(self) -> None:
        with self._cache_lock:
            if self.cache_file:
                cutoff = time.time() - max(self.cache_ttl * 3, 7 * 86400)
                self.cache = {k: v for k, v in self.cache.items() if v.get("checked_at", 0) >= cutoff or v.get("probe") == "flclash-core-openvpn"}
                self.cache_file.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.cache_file.with_name(self.cache_file.name + f".{os.getpid()}.tmp")
                tmp.write_text(json.dumps(self.cache, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
                tmp.replace(self.cache_file)
            if self.dns_cache_file:
                self.dns_cache_file.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.dns_cache_file.with_name(self.dns_cache_file.name + f".{os.getpid()}.tmp")
                tmp.write_text(json.dumps(self.dns_cache, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
                tmp.replace(self.dns_cache_file)

    def _cache_fresh(self, row: dict | None, now: float) -> bool:
        if not row:
            return False
        age = now - float(row.get("checked_at", 0))
        if row.get("alive") and row.get("country"):
            if self.consensus:
                return bool(stable_consensus_country(row, now=now, ttl=self.cache_ttl))
            return age < self.cache_ttl
        return age < self.negative_ttl

    def _resolve_hosts(self, servers: list[str]) -> dict[str, Any]:
        now = time.time()
        hosts: dict[str, Any] = {}
        to_resolve: list[str] = []
        for domain in list(ECHO_DOMAINS) + list(servers):
            row = self.dns_cache.get(domain)
            if row:
                age = now - float(row.get("ts", 0))
                if row.get("ips") and age < DNS_TTL_SECONDS:
                    ips = row["ips"]
                    hosts[domain] = ips if len(ips) > 1 else ips[0]
                    continue
                if not row.get("ips") and age < DNS_NEGATIVE_TTL:
                    continue
            to_resolve.append(domain)
        if to_resolve:
            resolved = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
                for domain, ips in zip(to_resolve, pool.map(lambda d: self._safe_doh(d), to_resolve)):
                    self.dns_cache[domain] = {"ips": ips, "ts": now}
                    if ips:
                        hosts[domain] = ips if len(ips) > 1 else ips[0]
                        resolved += 1
            self.log(f"DoH resolved {resolved}/{len(to_resolve)} uncached domains (total hosts={len(hosts)})")
        for d in ECHO_DOMAINS:
            if d not in hosts:
                ips = self._safe_doh(d)
                if ips:
                    hosts[d] = ips if len(ips) > 1 else ips[0]
        return hosts

    def _safe_doh(self, domain: str) -> list[str]:
        try:
            return doh_query(domain, bind_ip=self.bind_ip, timeout=4.0)
        except Exception:
            return []

    def audit(
        self,
        items: list[tuple[str, dict]],
        *,
        force: bool = False,
        max_new: int = 0,
    ) -> dict[str, dict[str, Any]]:
        now = time.time()
        results: dict[str, dict[str, Any]] = {}
        todo: list[tuple[str, dict]] = []
        seen: set[str] = set()
        for key, node in items:
            if not key or key in seen:
                continue
            seen.add(key)
            if node.get("type") in SKIP_TYPES or not node.get("server"):
                continue
            row = self.cache.get(key)
            if not force and self._cache_fresh(row, now):
                results[key] = row
            else:
                todo.append((key, node))
        total_requested = len(seen)
        if max_new and max_new > 0:
            todo = todo[:max_new]
        if not todo:
            self.log(f"all {len(results)}/{total_requested} audit results served from fresh cache")
            return results

        if not self.interface_name or not self.bind_ip:
            auto_iface, auto_ip = detect_physical_interface()
            if not self.interface_name:
                self.interface_name = auto_iface or "WLAN"
            if not self.bind_ip:
                self.bind_ip = auto_ip
        self.log(f"auditing {len(todo)} nodes (cached={len(results)}) iface={self.interface_name!r} bind={self.bind_ip!r} cores={self.cores} workers={self.workers}")

        servers = sorted({str(n.get("server", "")) for _, n in todo if n.get("server")})
        hosts = self._resolve_hosts(servers)
        t0 = time.time()
        chunks = [todo[i:i + self.chunk_size] for i in range(0, len(todo), self.chunk_size)]

        pass1_out: dict[str, dict[str, Any]] = {}
        pass1_done = [0]
        lock = threading.Lock()
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.cores) as pool:
            futs = [
                pool.submit(self._probe_chunk, sub, hosts,
                            list(CONSENSUS_URLS) if self.consensus else [DEFAULT_PASS1_URL],
                            self.timeout, f"p1-{i}")
                for i, sub in enumerate(chunks)
            ]
            for fut in concurrent.futures.as_completed(futs):
                try:
                    res = fut.result()
                except Exception as e:
                    self.log(f"pass1 chunk exception (infra): {e}")
                    continue
                pass1_out.update(res)
                with lock:
                    pass1_done[0] += len(res)
                    done = pass1_done[0]
                ok = sum(1 for r in res.values() if r.get("alive"))
                self.log(f"pass1 progress {done}/{len(todo)} (last chunk {ok}/{len(res)} alive, elapsed={time.time()-t0:.0f}s)")

        retry_items = []
        measured_now = time.time()
        for key, node in todo:
            row = pass1_out.get(key)
            if row and (row.get("observations") or (row.get("alive") and row.get("country"))):
                entry = {
                    "country": row["country"],
                    "exit_ip": row.get("exit_ip"),
                    "rtt_ms": row.get("rtt_ms"),
                    "alive": True,
                    "checked_at": measured_now,
                    "probe": "flclash-core",
                }
                if row.get("observations"):
                    entry = row
                with self._cache_lock:
                    self.cache[key] = advance_stability(self.cache.get(key), entry)
                results[key] = self.cache[key]
            elif row is None or row.get("_infra"):
                continue
            else:
                retry_items.append((key, node))
        self.save_cache()

        if retry_items:
            self.log(f"pass2 retrying {len(retry_items)} failed nodes")
            retry_chunks = [retry_items[i:i + self.chunk_size] for i in range(0, len(retry_items), self.chunk_size)]
            pass2_out: dict[str, dict[str, Any]] = {}
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.cores) as pool:
                futs = [
                    pool.submit(self._probe_chunk, sub, hosts, DEFAULT_PASS2_URLS, self.retry_timeout, f"p2-{i}")
                    for i, sub in enumerate(retry_chunks)
                ]
                for fut in concurrent.futures.as_completed(futs):
                    try:
                        pass2_out.update(fut.result())
                    except Exception as e:
                        self.log(f"pass2 chunk exception (infra): {e}")
            revived = 0
            confirmed_dead = 0
            now2 = time.time()
            for key, _node in retry_items:
                row = pass2_out.get(key)
                if row and row.get("alive") and row.get("country"):
                    entry = {
                        "country": row["country"],
                        "exit_ip": row.get("exit_ip"),
                        "rtt_ms": row.get("rtt_ms"),
                        "alive": True,
                        "checked_at": now2,
                        "probe": "flclash-core",
                    }
                    self.cache[key] = advance_stability(self.cache.get(key), entry)
                    results[key] = self.cache[key]
                    revived += 1
                elif row is not None and not row.get("_infra"):
                    entry = {
                        "country": "",
                        "exit_ip": None,
                        "rtt_ms": None,
                        "alive": False,
                        "checked_at": now2,
                        "probe": "flclash-core",
                    }
                    self.cache[key] = entry
                    results[key] = entry
                    confirmed_dead += 1
            self.save_cache()
            self.log(f"pass2 done: revived={revived}, confirmed_dead={confirmed_dead}")

        self.save_cache()
        total_ok = sum(1 for r in results.values() if r.get("alive"))
        self.log(f"audit finished: {total_ok}/{total_requested} alive with verified country in {time.time()-t0:.0f}s")
        return {k: self.cache[k] for k in seen if k in self.cache}

    def _probe_chunk(
        self,
        sub: list[tuple[str, dict]],
        hosts: dict[str, Any],
        urls: list[str],
        timeout_s: float,
        label: str,
    ) -> dict[str, dict[str, Any]]:
        import urllib.parse

        clean_nodes = []
        names: list[str] = []
        for i, (_k, raw) in enumerate(sub):
            rt = f"N{i:05d}"
            names.append(rt)
            clean_nodes.append(sanitize_node(raw, rt))

        core = PipeRpcCore(core_bin=self.core_bin)
        results: dict[str, dict[str, Any]] = {}
        try:
            core.start()
            ports = self._allocate_ports(len(clean_nodes))
            listeners = [
                {
                    "name": f"in{i}",
                    "type": "mixed",
                    "listen": "127.0.0.1",
                    "port": pt,
                    "proxy": names[i],
                }
                for i, pt in enumerate(ports)
            ]
            cfg_path = core.home_dir / "listener-config.yaml"
            cfg = {
                "port": 0,
                "socks-port": 0,
                "redir-port": 0,
                "tproxy-port": 0,
                "mixed-port": 0,
                "allow-lan": False,
                "mode": "rule",
                "log-level": "error",
                "ipv6": False,
                "external-controller": "",
                "secret": "",
                "profile": {"store-selected": False, "store-fake-ip": False},
                "tun": {"enable": False},
                "hosts": hosts,
                "dns": {
                    "enable": True,
                    "enhanced-mode": "redir-host",
                    "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
                    "proxy-server-nameserver": ["https://1.1.1.1/dns-query"],
                },
                "proxies": clean_nodes,
                "listeners": listeners,
                "proxy-groups": [{
                    "name": "PROBE",
                    "type": "select",
                    "proxies": names + ["DIRECT"],
                }],
                "rules": ["MATCH,DIRECT"],
            }
            if self.interface_name:
                cfg["interface-name"] = self.interface_name
            cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
            recipe = {
                "source": {"path": str(cfg_path), "inbounds": True, "system": False},
                "patch": [
                    {"op": "replace", "path": "/mixed-port", "value": 0},
                    {"op": "replace", "path": "/port", "value": 0},
                    {"op": "replace", "path": "/socks-port", "value": 0},
                    {"op": "replace", "path": "/tun/enable", "value": False},
                    {"op": "replace", "path": "/external-controller", "value": ""},
                    {"op": "replace", "path": "/profile/store-selected", "value": False},
                ],
            }
            if self.interface_name:
                recipe["patch"].append({"op": "replace", "path": "/interface-name", "value": self.interface_name})
            core.apply_config(recipe, int(timeout_s * 1000))
            time.sleep(0.3)

            def probe_idx(i: int) -> tuple[str, dict[str, Any]]:
                last: dict[str, Any] = {"alive": False}
                observed: dict[str, dict[str, Any]] = {}
                checked_at = time.time()
                for url in urls:
                    r = self._http_probe_via_port(ports[i], url, timeout_s)
                    if self.consensus:
                        observed[url] = observation(url, r, checked_at)
                        continue
                    if r.get("alive") and r.get("country"):
                        return sub[i][0], r
                    last = r
                if self.consensus:
                    return sub[i][0], evidence_row(observed, checked_at, "flclash-core")
                return sub[i][0], last

            out_list: list[tuple[str, dict[str, Any]]] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.workers) as pool:
                futs = [pool.submit(probe_idx, i) for i in range(len(sub))]
                broken = False
                for f in futs:
                    if broken:
                        out_list.append(("", {"_infra": True}))
                        continue
                    try:
                        row_pair = f.result()
                        out_list.append(row_pair)
                        if row_pair[1].get("_infra"):
                            broken = True
                    except CoreBrokenError:
                        out_list.append(("", {"_infra": True}))
                        broken = True
                    except Exception:
                        out_list.append(("", {"_infra": True}))
            for (key, _node), (_k2, row) in zip(sub, out_list):
                if key:
                    results[key] = row
            for key, _node in sub:
                if key not in results:
                    results[key] = {"_infra": True}
            return results
        except CoreBrokenError as e:
            self.log(f"{label} core broken (not cached as dead): {e}")
            return {key: {"_infra": True} for key, _ in sub}
        except Exception as e:
            self.log(f"{label} unexpected error: {e}")
            return {key: {"_infra": True} for key, _ in sub}
        finally:
            core.close()

    @staticmethod
    def _allocate_ports(n: int) -> list[int]:
        socks = []
        ports = []
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            socks.append(s)
            ports.append(s.getsockname()[1])
        for s in socks:
            s.close()
        return ports

    @staticmethod
    def _http_probe_via_port(port: int, url: str, timeout_s: float) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or ""
        target_port = parsed.port or (443 if scheme == "https" else 80)
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        t0 = time.perf_counter()
        s = None
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=timeout_s)
            s.settimeout(timeout_s)
            s.sendall(f"CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}:{target_port}\r\n\r\n".encode("ascii"))
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = s.recv(1024)
                if not chunk:
                    return {"alive": False}
                head += chunk
                if len(head) > 16384:
                    return {"alive": False}
            if b" 200" not in head.split(b"\r\n")[0]:
                return {"alive": False}
            if scheme == "https":
                ctx = default_tls_context()
                s = ctx.wrap_socket(s, server_hostname=host)
                s.settimeout(timeout_s)
            s.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\n"
                "Accept: application/json, text/plain\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            raw = b""
            while len(raw) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                raw += chunk
            ms = int((time.perf_counter() - t0) * 1000)
            rhead, _, body = raw.partition(b"\r\n\r\n")
            if not rhead.startswith(b"HTTP/1."):
                return {"alive": False}
            if b" 200" not in rhead.split(b"\r\n")[0]:
                return {"alive": False}
            if b"chunked" in rhead.lower():
                body = dechunk(body)
            ip, cc = parse_ip_body(url, body.decode("utf-8", "replace"))
            if not cc:
                # ip-api returns query + countryCode; handled by parse_ip_body? ensure query fallback:
                try:
                    j = json.loads(body.decode("utf-8", "replace"))
                    ip = ip or j.get("query")
                    cc = cc or str(j.get("countryCode") or "").upper() or None
                except Exception:
                    pass
            if ip and cc and _VALID_CC.match(cc) and cc not in ("XX", "T1"):
                return {"alive": True, "country": cc, "exit_ip": ip, "rtt_ms": ms}
            return {"alive": False}
        except Exception:
            return {"alive": False}
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
