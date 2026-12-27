#!/usr/bin/env python3
"""Independent exit-country evidence shared by cloud and native auditors."""
from __future__ import annotations

import re
import time
import urllib.parse
from typing import Any

# Two agreeing providers are required; a successful third provider is a veto
# against routing when it disagrees. Timeout of the optional third is non-fatal.
CONSENSUS_URLS = ("http://ip-api.com/json/", "https://api.ip.sb/geoip", "https://api.country.is")
_CC = re.compile(r"^[A-Z]{2}$")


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
