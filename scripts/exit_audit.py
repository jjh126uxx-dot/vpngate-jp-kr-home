#!/usr/bin/env python3
"""Cross-platform real-exit-country audit using isolated Mihomo listeners.

Used on GitHub Actions (Linux) and any machine that has a `mihomo` binary.
Each candidate node gets its own loopback `mixed` listener bound to that single
node, and the auditor fetches `http://ip-api.com/json/` (plain HTTP, so upstream
TLS SNI/cert-rewrite quirks cannot cause false negatives) through the listener.
FlClash desktop incremental audits use `native_core_audit.NativeExitAuditor`
(FlClashCore binary); both produce the exact same cache schema.
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import os
import re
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

from exit_consensus import advance_stability, evidence_row, observation, stable_consensus_country

CACHE_TTL_SECONDS = 72 * 3600
NEGATIVE_TTL_SECONDS = 12 * 3600
# Upstream Mihomo does not implement OpenVPN outbounds (FlClash's fork does).
# Skip only OpenVPN here so its presence never aborts a 600-node batch; OpenVPN
# residential nodes are audited and merged locally by FlClashCore instead.
SKIP_TYPES = {"openvpn"}
SPECIAL_REFS = {"DIRECT", "REJECT", "PASS", "GLOBAL", "COMPATIBILITY"}

KEY_FIELDS = (
    "server", "port", "type", "uuid", "password", "cipher", "tls", "sni", "servername",
    "network", "path", "host", "ws-opts", "grpc-opts", "alpn", "client-fingerprint",
    "flow", "plugin", "plugin-opts", "transport", "obfs", "obfs-host", "up", "down",
    "skip-cert-verify",
)


def node_key(node: dict) -> str:
    selected = {k: node.get(k) for k in KEY_FIELDS if k in node}
    return hashlib.sha256(
        json.dumps(selected, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:20]


def sanitize_node(raw: dict, name: str | None = None) -> dict:
    node = dict(raw)
    for field in ("dialer-proxy", "proxy", "sub_tag", "country", "delay", "x-toolall-mihomo", "x-hiddify", "remark"):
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
            ctx = ssl.create_default_context()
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
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
        return sorted({info[4][0] for info in infos if not info[4][0].startswith("28.")})
    except Exception:
        return []


def detect_physical_interface() -> tuple[str | None, str | None]:
    proc_route = Path("/proc/net/route")
    if proc_route.exists():
        try:
            candidates = []
            for line in proc_route.read_text().splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 8 and parts[1] == "00000000":
                    candidates.append((int(parts[6]), parts[0]))
            if candidates:
                candidates.sort()
                iface = candidates[0][1]
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.connect(("1.1.1.1", 80))
                    ip = s.getsockname()[0]
                    s.close()
                    return iface, ip
                except Exception:
                    return iface, None
        except Exception:
            pass
    if os.name == "nt":
        try:
            from native_core_audit import detect_physical_interface as _win_detect
            return _win_detect()
        except Exception:
            return "WLAN", None
    return None, None


class ExitAuditor:
    """Mihomo real-exit auditor using per-node loopback listeners and HTTP echo."""

    def __init__(
        self,
        mihomo_bin: str | Path,
        geoip_source: str | Path | None = None,
        *,
        cache_file: str | Path | None = None,
        interface_name: str | None = None,
        bind_ip: str | None = None,
        workers: int = 64,
        timeout: float = 4.5,
        cache_ttl: float = CACHE_TTL_SECONDS,
        negative_ttl: float = NEGATIVE_TTL_SECONDS,
        echo_url: str = "http://ip-api.com/json/",
        echo_urls: list[str] | tuple[str, ...] | None = None,
        logger: Callable[[str], None] | None = None,
        **kwargs: Any,
    ) -> None:
        self.mihomo_bin = Path(mihomo_bin)
        self.geoip_source = Path(geoip_source) if geoip_source else None
        self.cache_file = Path(cache_file) if cache_file else None
        self.interface_name = interface_name
        self.bind_ip = bind_ip
        self.workers = max(4, int(workers))
        self.timeout = float(timeout)
        self.cache_ttl = float(cache_ttl)
        self.negative_ttl = float(negative_ttl)
        self.echo_url = echo_url
        self.echo_urls = list(echo_urls or (echo_url,))
        self.log = logger or (lambda msg: print(f"[audit] {msg}", flush=True))
        self._lock = threading.Lock()

        self.cache: dict[str, dict[str, Any]] = {}
        if self.cache_file and self.cache_file.exists():
            try:
                data = json.loads(self.cache_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.cache = {k: v for k, v in data.items() if isinstance(v, dict)}
            except Exception:
                self.cache = {}

    def save_cache(self) -> None:
        with self._lock:
            if not self.cache_file:
                return
            cutoff = time.time() - max(self.cache_ttl * 3, 7 * 86400)
            self.cache = {k: v for k, v in self.cache.items() if v.get("checked_at", 0) >= cutoff}
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_file.with_name(self.cache_file.name + f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(self.cache, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
            tmp.replace(self.cache_file)

    def _cache_fresh(self, row: dict | None, now: float) -> bool:
        if not row:
            return False
        age = now - float(row.get("checked_at", 0))
        if row.get("alive") and row.get("country"):
            if len(self.echo_urls) >= 2:
                # Disagreement and one-source success are not fresh proof for
                # automatic routing; re-evaluate them on the next cloud pass.
                # Pending/single-round results are measured again. Stable
                # routes are still re-evaluated when their normal TTL expires.
                return bool(stable_consensus_country(row, now=now, ttl=self.cache_ttl))
            return age < self.cache_ttl
        return age < self.negative_ttl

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
            if str(node.get("type", "")).lower() in SKIP_TYPES or not node.get("server"):
                continue
            row = self.cache.get(key)
            if not force and self._cache_fresh(row, now):
                results[key] = row
            else:
                todo.append((key, node))
        if max_new and max_new > 0:
            todo = todo[:max_new]
        if not todo:
            self.log(f"all {len(results)} audit results served from fresh cache")
            return results

        if not self.interface_name or not self.bind_ip:
            auto_iface, auto_ip = detect_physical_interface()
            if not self.interface_name:
                self.interface_name = auto_iface
            if not self.bind_ip:
                self.bind_ip = auto_ip
        self.log(f"auditing {len(todo)} uncached/stale nodes (cached={len(results)}) iface={self.interface_name!r} bind={self.bind_ip!r}")

        servers = sorted({str(n.get("server", "")) for _, n in todo if n.get("server")})
        hosts: dict[str, Any] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
            for s, ips in zip(servers, pool.map(lambda d: doh_query(d, bind_ip=self.bind_ip), servers)):
                if ips:
                    hosts[s] = ips if len(ips) > 1 else ips[0]
        self.log(f"resolved {len(hosts)}/{len(servers)} server domains")

        batch_size = max(self.workers * 12, 600)
        t0 = time.time()
        for start in range(0, len(todo), batch_size):
            batch = todo[start:start + batch_size]
            try:
                batch_res = self._run_batch(batch, hosts)
            except Exception as e:
                self.log(f"batch {start} failed (infra, not cached): {e}")
                continue
            with self._lock:
                for key, row in batch_res.items():
                    self.cache[key] = advance_stability(self.cache.get(key), row)
            self.save_cache()
            results.update({k: self.cache[k] for k in batch_res if k in self.cache})
            ok_cnt = sum(1 for r in batch_res.values() if r.get("alive"))
            self.log(f"batch {min(start + batch_size, len(todo))}/{len(todo)}: {ok_cnt}/{len(batch_res)} alive (elapsed={time.time()-t0:.0f}s)")

        retry_items = [kv for kv in todo if kv[0] in results and not results[kv[0]].get("alive")]
        if retry_items:
            self.log(f"pass2 retrying {len(retry_items)} negative nodes with https endpoints")
            saved_echo = self.echo_url
            for start in range(0, len(retry_items), batch_size):
                sub = retry_items[start:start + batch_size]
                for fallback_url in ("https://api.country.is", "https://api.ip.sb/geoip"):
                    still = [kv for kv in sub if not results[kv[0]].get("alive")]
                    if not still:
                        break
                    self.echo_url = fallback_url
                    try:
                        r2 = self._run_batch(still, hosts)
                    except Exception:
                        continue
                    for k, row in r2.items():
                        if row.get("alive"):
                            self.cache[k] = advance_stability(self.cache.get(k), row)
                            results[k] = self.cache[k]
            self.echo_url = saved_echo
            self.save_cache()

        out = {k: self.cache[k] for k in seen if k in self.cache}
        ok_total = sum(1 for r in out.values() if r.get("alive"))
        self.log(f"audit complete: {ok_total}/{len(seen)} alive in {time.time()-t0:.0f}s")
        return out

    def _run_batch(self, batch: list[tuple[str, dict]], hosts: dict[str, Any]) -> dict[str, dict[str, Any]]:
        socks = []
        ports = []
        try:
            for _ in range(len(batch)):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind(("127.0.0.1", 0))
                socks.append(s)
                ports.append(s.getsockname()[1])
        finally:
            for s in socks:
                s.close()

        proxies = []
        listeners = []
        for i, (_key, raw) in enumerate(batch):
            rt = f"L{i:05d}"
            proxies.append(sanitize_node(raw, rt))
            listeners.append({"name": f"in{i}", "type": "mixed", "port": ports[i], "listen": "127.0.0.1", "proxy": rt})

        cfg: dict[str, Any] = {
            "mode": "rule",
            "log-level": "error",
            "ipv6": False,
            "external-controller": "",
            "hosts": hosts,
            "dns": {
                "enable": True,
                "enhanced-mode": "redir-host",
                "nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
            },
            "proxies": proxies,
            "listeners": listeners,
            "rules": ["MATCH,DIRECT"],
        }
        if self.interface_name:
            cfg["interface-name"] = self.interface_name

        tmpdir = Path(tempfile.mkdtemp(prefix="flclash-exit-audit-"))
        proc: subprocess.Popen | None = None
        log_handle = None
        try:
            cfg_path = tmpdir / "config.yaml"
            cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False), encoding="utf-8")
            log_path = tmpdir / "mihomo.log"
            log_handle = open(log_path, "w", encoding="utf-8")
            proc = subprocess.Popen(
                [str(self.mihomo_bin), "-d", str(tmpdir), "-f", str(cfg_path)],
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            time.sleep(1.5)
            if proc.poll() is not None:
                detail = log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
                raise RuntimeError(f"mihomo exited early rc={proc.returncode}: {detail}")

            checked_at = time.time()
            echo_url = self.echo_url

            def _worker(i: int) -> tuple[str, dict[str, Any]]:
                observed = {}
                for url in self.echo_urls:
                    r = self._fetch_via_port(ports[i], url, self.timeout)
                    observed[url] = observation(url, r, checked_at)
                return batch[i][0], evidence_row(observed, checked_at, "mihomo-http-listener")

            with concurrent.futures.ThreadPoolExecutor(max_workers=self.workers) as pool:
                return dict(pool.map(_worker, range(len(batch))))
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
            if log_handle is not None:
                log_handle.close()
            shutil.rmtree(tmpdir, ignore_errors=True)

    @staticmethod
    def _fetch_via_port(port: int, url: str, timeout_s: float) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or "ip-api.com"
        target_port = parsed.port or (443 if scheme == "https" else 80)
        path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        t0 = time.perf_counter()
        s = None
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=timeout_s)
            s.settimeout(timeout_s)
            if scheme == "http":
                s.sendall(
                    f"GET {url} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode("ascii")
                )
            else:
                s.sendall(f"CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}:{target_port}\r\n\r\n".encode("ascii"))
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = s.recv(1024)
                    if not chunk:
                        return {}
                    buf += chunk
                if b" 200" not in buf.split(b"\r\n")[0]:
                    return {}
                ctx = ssl.create_default_context()
                s = ctx.wrap_socket(s, server_hostname=host)
                s.settimeout(timeout_s)
                s.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode("ascii")
                )
            raw = b""
            while len(raw) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                raw += chunk
            ms = int((time.perf_counter() - t0) * 1000)
            head, _, body = raw.partition(b"\r\n\r\n")
            if not head.startswith(b"HTTP/1.") or b" 200" not in head.split(b"\r\n")[0]:
                return {}
            if b"chunked" in head.lower():
                body = dechunk(body)
            j = json.loads(body.decode("utf-8", "replace"))
            if not isinstance(j, dict):
                return {}
            ip = j.get("query") or j.get("ip")
            cc = str(j.get("countryCode") or j.get("country_code") or "").upper()
            if not cc and isinstance(j.get("country"), str) and len(j["country"]) == 2:
                cc = j["country"].upper()
            if ip and len(cc) == 2 and cc.isalpha() and cc not in ("XX", "T1"):
                return {"alive": True, "country": cc, "exit_ip": str(ip), "rtt_ms": ms}
            return {}
        except Exception:
            return {}
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
