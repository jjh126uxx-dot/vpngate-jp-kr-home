#!/usr/bin/env python3
"""Independent exit-country evidence shared by cloud and native auditors."""
from __future__ import annotations

import re
import time
import urllib.parse
import ipaddress
from typing import Any

# Two agreeing providers are required; a successful third provider is a veto
# against routing when it disagrees. Timeout of the optional third is non-fatal.
CONSENSUS_URLS = ("http://ip-api.com/json/", "https://api.ip.sb/geoip", "https://api.country.is")
_CC = re.compile(r"^[A-Z]{2}$")
# One lucky multi-provider result is not proof of a stable route. In
# particular, free WireGuard/WARP/Anycast nodes may change both exit IP and
# country between connections. Require two genuinely separated audit rounds.
STABILITY_MIN_SEPARATION_SECONDS = 60.0
STABILITY_HISTORY_LIMIT = 4
# These are Cloudflare's public edge/WARP address space, not evidence that a
# proxy server's hostname happens to use Cloudflare DNS. A proxy that actually
# exits through this space can change PoP/country between TCP connections.
# Keep it manually selectable, but exclude it from automatic country routing.
DYNAMIC_EXIT_NETWORKS = tuple(
    ipaddress.ip_network(prefix)
    for prefix in (
        "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        # Cloudflare's published aggregate includes 104.16.0.0/13 plus
        # 104.24.0.0/14. The combined 104.16.0.0/12 avoids the exact
        # 104.28.x.x WARP leak that a /13-only check would miss.
        "104.16.0.0/12", "108.162.192.0/18", "131.0.72.0/22",
        "141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13",
        "173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20",
        "197.234.240.0/22", "198.41.128.0/17",
        "2400:cb00::/32", "2405:8100::/32", "2405:b500::/32",
        "2606:4700::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )
)


def dynamic_exit_ip(ip: str | None) -> bool:
    try:
        address = ipaddress.ip_address(str(ip or ""))
    except ValueError:
        return False
    return any(address in network for network in DYNAMIC_EXIT_NETWORKS)


def observation(url: str, result: dict[str, Any], checked_at: float) -> dict[str, Any]:
    cc = str(result.get("country") or "").upper()
    ip = str(result.get("exit_ip") or "")
    valid = bool(result.get("alive") and ip and _CC.fullmatch(cc) and cc not in {"XX", "T1"})
    return {
        "alive": valid,
        "country": cc if valid else "",
        "exit_ip": ip if valid else None,
        "rtt_ms": result.get("rtt_ms"),
        "checked_at": checked_at,
        "source": urllib.parse.urlsplit(url).hostname or url,
    }


def evidence_row(observations: dict[str, dict[str, Any]], checked_at: float, probe: str) -> dict[str, Any]:
    """Keep all observations, including disagreement; never overwrite evidence."""
    valid = [o for o in observations.values() if o.get("alive") and o.get("country") and o.get("exit_ip")]
    countries = {str(o["country"]).upper() for o in valid}
    exits = {str(o["exit_ip"]) for o in valid}
    consensus = len(valid) >= 2 and len(countries) == 1 and len(exits) == 1
    if len(valid) >= 2 and (len(countries) > 1 or len(exits) > 1):
        status = "disagreement"
    elif consensus:
        status = "consensus"
    elif valid:
        status = "single_source"
    else:
        status = "unavailable"
    first = valid[0] if valid else {}
    rtts = [o.get("rtt_ms") for o in valid if isinstance(o.get("rtt_ms"), (int, float))]
    return {
        "alive": bool(valid),
        "country": next(iter(countries)) if consensus else str(first.get("country") or ""),
        "exit_ip": next(iter(exits)) if consensus else first.get("exit_ip"),
        "rtt_ms": min(rtts) if rtts else None,
        "checked_at": checked_at,
        "probe": probe,
        "observations": observations,
        "country_status": status,
        "consensus_country": next(iter(countries)) if consensus else "",
    }


def _round(row: dict[str, Any]) -> dict[str, Any] | None:
    """Extract a compact, independently checkable successful audit round."""
    if row.get("history_stripped_for_auto"):
        return None
    rebuilt = evidence_row(row.get("observations") or {}, float(row.get("checked_at") or 0), str(row.get("probe") or ""))
    cc = str(rebuilt.get("consensus_country") or "")
    ip = rebuilt.get("exit_ip")
    if not cc or not ip or dynamic_exit_ip(str(ip)):
        return None
    try:
        ip = str(ipaddress.ip_address(str(ip)))
        checked_at = float(row.get("checked_at"))
    except (ValueError, TypeError):
        return None
    return {
        "country": cc,
        "exit_ip": ip,
        "checked_at": checked_at,
        "rtt_ms": rebuilt.get("rtt_ms"),
    }


def advance_stability(previous: dict[str, Any] | None, latest: dict[str, Any]) -> dict[str, Any]:
    """Append a fresh consensus round, or immediately revoke unstable evidence.

    Never combine observations from different nodes or from different rounds
    into artificial consensus. A negative, disagreement, country change, or
    exit-IP change starts qualification over. Manual proxy entries are handled
    separately by the builder and are never deleted by this function.
    """
    current = _round(latest)
    previous_ts = float((previous or {}).get("checked_at") or 0)
    latest_ts = float(latest.get("checked_at") or 0)
    # Apply this to both eligible and ineligible rows. A late failure from a
    # dynamic route must not hide a newer ordinary observation, either.
    if previous is not None and latest_ts < previous_ts:
        return dict(previous)
    if current is None:
        out = dict(latest)
        # A negative/disputed/dynamic observation invalidates older automatic
        # eligibility immediately. It may still be useful for a manual label.
        out.pop("stability_history", None)
        out["auto_status"] = "unavailable" if not latest.get("observations") else "revoked"
        out["history_stripped_for_auto"] = True
        return out
    # Ignore an explicit revoked/negative row before looking at its summary
    # country/IP: those fields describe the last observation, not eligibility.
    old = None if (previous or {}).get("history_stripped_for_auto") else _round(previous or {})
    # Ignore an out-of-order duplicate: a late cache write must not move the
    # latest known country backwards or resurrect a revoked old IP.
    if previous is not None and current["checked_at"] < previous_ts:
        return dict(previous)
    history_source = previous if old else latest
    history = list((history_source or {}).get("stability_history") or [])
    # Upgrade a legacy consensus row into the first history entry. Otherwise
    # the first new measurement would discard its valid predecessor instead of
    # counting it as the first round.
    if old and not any(
        isinstance(x, dict) and abs(float(x.get("checked_at") or 0) - old["checked_at"]) < 0.001
        for x in history
    ):
        history.append(old)
    if old and (old["country"] != current["country"] or old["exit_ip"] != current["exit_ip"]):
        history = []
    # Reprobing the same logical round must not manufacture two confirmations.
    if not any(
        isinstance(x, dict)
        and x.get("country") == current["country"]
        and x.get("exit_ip") == current["exit_ip"]
        and abs(float(x.get("checked_at") or 0) - current["checked_at"]) < 0.001
        for x in history
    ):
        history.append(current)
    history.sort(key=lambda x: float(x.get("checked_at") or 0))
    out = dict(latest)
    out["stability_history"] = history[-STABILITY_HISTORY_LIMIT:]
    out["auto_status"] = "stable" if len(history) >= 2 and history[-1]["checked_at"] - history[-2]["checked_at"] >= STABILITY_MIN_SEPARATION_SECONDS else "pending"
    return out


def fresh(row: dict[str, Any] | None, now: float, ttl: float) -> bool:
    if not row:
        return False
    try:
        age = now - float(row.get("checked_at") or 0)
    except (TypeError, ValueError):
        return False
    return 0 <= age <= ttl


def consensus_country(row: dict[str, Any] | None, *, now: float | None = None, ttl: float) -> str:
    now = time.time() if now is None else now
    if not fresh(row, now, ttl) or not row or row.get("alive") is not True:
        return ""
    observations = row.get("observations")
    if not isinstance(observations, dict) or len(observations) < 2:
        return ""
    # Recompute from raw evidence, not a summary field that could be stale.
    rebuilt = evidence_row(observations, float(row.get("checked_at") or 0), str(row.get("probe") or ""))
    return str(rebuilt.get("consensus_country") or "")


def stable_consensus_country(row: dict[str, Any] | None, *, now: float | None = None, ttl: float) -> str:
    """Country allowed in an automatic pool, with cross-round IP stability."""
    now = time.time() if now is None else now
    cc = consensus_country(row, now=now, ttl=ttl)
    latest = _round(row or {})
    if not cc or not latest or latest["country"] != cc:
        return ""
    history = (row or {}).get("stability_history")
    if not isinstance(history, list):
        return ""
    valid: list[dict[str, Any]] = []
    for item in history:
        if not isinstance(item, dict):
            continue
        try:
            ip = str(ipaddress.ip_address(str(item.get("exit_ip") or "")))
            ts = float(item.get("checked_at"))
            rtt = item.get("rtt_ms")
        except (ValueError, TypeError):
            continue
        item_cc = str(item.get("country") or "").upper()
        if item_cc != cc or ip != latest["exit_ip"] or not (0 <= now - ts <= ttl):
            continue
        if dynamic_exit_ip(ip):
            continue
        valid.append({"country": item_cc, "exit_ip": ip, "checked_at": ts, "rtt_ms": rtt})
    valid.sort(key=lambda x: x["checked_at"])
    if len(valid) < 2 or abs(valid[-1]["checked_at"] - latest["checked_at"]) >= 0.001:
        return ""
    if valid[-1]["checked_at"] - valid[-2]["checked_at"] < STABILITY_MIN_SEPARATION_SECONDS:
        return ""
    return cc


def observed_country(row: dict[str, Any] | None, *, now: float | None = None, ttl: float) -> str:
    """Country usable for labels; disputed evidence is not treated as certain."""
    now = time.time() if now is None else now
    if not fresh(row, now, ttl) or not row or row.get("alive") is not True or not row.get("exit_ip"):
        return ""
    cc = consensus_country(row, now=now, ttl=ttl)
    if cc:
        return cc
    if row.get("country_status") == "disagreement":
        return ""
    cc = str(row.get("country") or "").upper()
    return cc if _CC.fullmatch(cc) and cc not in {"XX", "T1"} else ""
