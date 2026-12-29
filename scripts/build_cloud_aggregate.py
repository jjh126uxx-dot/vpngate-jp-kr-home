#!/usr/bin/env python3
"""Build the cloud-hosted, fully self-contained aggregate subscription.
Design requirements (user's explicit contract):
- NO NODE LOSS: every valid proxy entry from every source is preserved in top-level
  `proxies`. Nodes are NEVER filtered out based on live exit-probe timeouts.
  Pure informational entries ("剩余流量", "到期时间", official website banners) that
  have no real server/port are excluded by `valid_node` (they are not proxy nodes).
- Linked nodes (`dialer-proxy` / `proxy` fields pointing at sibling nodes) keep their
  dependencies inlined and renamed consistently so chains work standalone.
- Zero private subscription URLs in output: nodes are inlined as connection dicts;
  source URLs never appear in the YAML.
- Deterministic clean names: `[CC] <src_key> | <clean_tail> · <fp6>` (residential:
  `🏠 [CC] ...`). Country comes from verified exit-IP GeoIP first, then server IP
  GeoIP, then name country; nodes that still have no country are kept in `🌍 全部节点`
  and `🚀 自动选择` (never dropped, no "其他地区" group).
- Group rules:
  - `🧭 节点总控.proxies[0] == 🚀 自动选择`
  - `🌍 全部节点.proxies[0] == 🚀 自动选择`
  - `🏠 住宅.proxies[0] == 🏠 住宅 · 自动选择`
  - every country group `proxies[0] == '<group> · 自动选择'` (hidden url-test)
  - countries Asia-Pacific-first (both ordinary and residential)
  - residential nodes ONLY in `🏠` groups (never in ordinary country groups)
  - `url-test` groups use `tolerance: 0`, bounded verified providers and one
    explicit Cloudflare 204 URL.  Provider health checks refresh only automatic
    candidates, not ordinary/manual providers.  Routing and the UI therefore
    read the same health record and a newly dead node loses its selection.
"""
from __future__ import annotations
import argparse
import base64
import copy
import ipaddress
import json
import time
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_flclash_aggregate as build  # noqa: E402
from geo_classify import (  # noqa: E402
    BY_CODE,
    GeoClassifier,
    classified_node_name,
    country_from_name,
    country_label,
    is_residential,
    sort_country_codes,
)
from exit_consensus import CONSENSUS_URLS, advance_stability, consensus_country, dynamic_exit_ip, observed_country, stable_consensus_country  # noqa: E402
AUTO_HEALTH_REFRESH_CONTRACT = "bounded-auto-provider-refresh-v2"
TEST_URL = "https://cp.cloudflare.com/generate_204"
EXPECTED_STATUS = "204"
# One URL is essential: Concord keys url-test routing health by this string.
# Only the explicitly marked bounded auto providers below enable its timer.
# Keep one shared probe record for the UI and url-test routing. Sixty seconds
# bounds stale selections without probing the much larger manual pools.
INTERVAL = 60
HEALTH_CHECK_INTERVAL = 60
AUTO_PROVIDER_PREFIXES = ("pool_top", "pool_auto_", "pool_res_auto")
# Curated top-level global auto pool size (concrete leaf nodes, never sub-groups).
TOP_AUTO_POOL_SIZE = 160
TOP_AUTO_PER_COUNTRY_CAP = 10
COUNTRY_AUTO_POOL_SIZE = 64
RESIDENTIAL_AUTO_PER_COUNTRY_CAP = 32
RESIDENTIAL_AUTO_POOL_SIZE = 128
_CONFIRMED_DEAD_NAMES: set[str] = set()
_FRESH_ALIVE_NAMES: set[str] = set()
# Prevent background dial failures from kicking off simultaneous thousand-node health sweeps.
MAX_FAILED_TIMES = 100
PROBE_TIMEOUT_MS = 5000
LIVE_PROBE_TTL_SECONDS = 6 * 3600
EXIT_AUDIT_TTL_SECONDS = 72 * 3600
AUTO_AUDIT_TTL_SECONDS = 6 * 3600
_AUTO_TRUSTED_NAMES: set[str] = set()
def verified_exit_country(row: dict | None, *, now: float | None = None, ttl: float = EXIT_AUDIT_TTL_SECONDS) -> str:
    """Fresh independently measured real-exit countries beat GeoIP/name guesses."""
    cc = observed_country(row, now=now, ttl=ttl)
    return cc if cc in BY_CODE else ""
def verified_auto_country(row: dict | None, *, now: float | None = None) -> str:
    """Auto-route only after two separated, identical-country/IP audit rounds."""
    cc = stable_consensus_country(row, now=now, ttl=AUTO_AUDIT_TTL_SECONDS)
    return cc if cc in BY_CODE else ""
def audit_candidate_sort_key(pair: tuple[str, dict], rows: dict[str, dict]) -> tuple:
    key, node = pair
    actual = str((rows.get(key) or {}).get("country") or "")
    named = country_from_name(str(node.get("name") or ""))
    row = rows.get(key) or {}
    try:
        checked = float(row.get("checked_at") or 0)
    except (TypeError, ValueError):
        checked = 0
    # Recheck existing auto candidates, oldest first. Legacy single-source rows
    # are not fresh for automatic selection, even if their label cache is fresh.
    trusted = bool(verified_auto_country(row))
    pending = bool(consensus_country(row, ttl=AUTO_AUDIT_TTL_SECONDS)) and (not named or named == actual)
    dynamic = dynamic_exit_ip(str(row.get("exit_ip") or ""))
    mismatch = bool(named and actual and named != actual)
    has_first_round = bool(row.get("stability_history")) and not row.get("history_stripped_for_auto")
    # The second pass must revisit the nodes just measured by the first pass.
    # Otherwise thousands of older pending cache rows can consume the whole
    # budget before any new first-round candidate gets its stability recheck.
    return (0 if trusted else 1 if has_first_round else 5 if dynamic else 2 if pending else 3 if mismatch or key not in rows else 4, checked, key)
def merge_audit_cache(cache_file: Path, rows: dict[str, dict], results: dict[str, dict]) -> None:
    merged = dict(rows)
    # Replace the whole evidence record. A fresh negative/disagreement must
    # revoke an older positive; never merge probes into artificial consensus.
    for key, row in results.items():
        current = merged.get(key)
        if current is None or float(row.get("checked_at") or 0) >= float(current.get("checked_at") or 0):
            merged[key] = advance_stability(current, row)
    build.atomic_write(cache_file, json.dumps(merged, ensure_ascii=False, separators=(",", ":")))
def audit_source_documents(source_docs: list[tuple[dict, dict, str]], *, mihomo_bin: Path, cache_file: Path, budget: int = 3000, workers: int = 64, stability_wait: float = 65.0) -> dict:
    """Bounded isolated audit; no user's engine, TUN, or system proxy is touched."""
    from exit_audit import ExitAuditor
    items: dict[str, dict] = {}
    for _source, doc, _tag in source_docs:
        for raw in doc.get("proxies") or []:
            if not isinstance(raw, dict) or is_info_entry(raw):
                continue
            node = clean_base_node(raw)
            items.setdefault(build.node_key(node), node)
    previous = load_audit_rows()
    ordered = sorted(items.items(), key=lambda kv: audit_candidate_sort_key(kv, previous))
    auditor = ExitAuditor(mihomo_bin, cache_file=cache_file, workers=workers, timeout=4.5,
                          echo_urls=CONSENSUS_URLS, cache_ttl=AUTO_AUDIT_TTL_SECONDS)
    merged = dict(previous)
    merged.update(auditor.cache)
    auditor.cache = merged
    results = auditor.audit(ordered, force=False, max_new=max(0, int(budget)))
    merge_audit_cache(cache_file, merged, results)
    # A second real audit after a one-minute gap prevents a lucky WARP/relay
    # result from qualifying a country before its next connection has changed.
    if stability_wait > 0:
        auditor.log(f"waiting {stability_wait:.0f}s before independent stability recheck")
        time.sleep(stability_wait)
    ordered = sorted(items.items(), key=lambda kv: audit_candidate_sort_key(kv, auditor.cache))
    results = auditor.audit(ordered, force=False, max_new=max(0, int(budget)))
    merge_audit_cache(cache_file, merged, results)
    return {"unique_connections": len(items), "budget": int(budget), "stability_rounds": 2, "stability_wait_seconds": stability_wait, "audited_alive": sum(1 for r in results.values() if r.get("alive") is True), "stable_auto_candidates": sum(1 for r in results.values() if verified_auto_country(r)), "returned_results": len(results)}
# Placeholder endpoints used by subscription templates purely to display traffic/quota/website banners.
PLACEHOLDER_SERVERS = {
    "qq.com",
    "www.qq.com",
    "baidu.com",
    "www.baidu.com",
}
BANNER_NAME_RE = re.compile(
    r"(剩余流量|流量剩余|已用流量|距离下次重置|下次重置|套餐到期|套餐过期|有效期至|官网[：:]|剩余时间|流量重置|"
    r"reset\s*in\s*\d+|expire[sd]?\s*(at|in|:)?\s*20\d{2}|traffic\s*[:：]\s*\d)",
    re.I,
)
def _strip_nulls(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_nulls(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_strip_nulls(v) for v in value if v is not None]
    return value
def clean_base_node(raw: dict) -> dict:
    n = build.normalize_node(raw)
    # Remove informational/provider metadata keys that do not belong to standalone inline outbounds
    for k in ("x-residential", "sub_tag", "country", "delay"):
        n.pop(k, None)
    # Compatibility normalization for FlClash's Concord core (and mihomo):
    # 1. REALITY requires an explicit client-fingerprint in Concord; mihomo defaults it.
    t = str(n.get("type", "")).lower()
    if t in ("vless", "vmess", "trojan") and isinstance(n.get("reality-opts"), dict):
        ro = n["reality-opts"]
        public_key = str(ro.get("public-key") or "").strip()
        if public_key and not n.get("client-fingerprint"):
            n["client-fingerprint"] = "chrome"
        # reality requires TLS enabled
        if public_key:
            n["tls"] = True
        # A malformed upstream REALITY public key makes Mihomo reject the whole
        # document. Keep that entry visible as plain TLS; a fresh real-exit audit
        # must still pass before it can enter any automatic pool.
        try:
            decoded_key = base64.b64decode(
                public_key + "=" * (-len(public_key) % 4), altchars=b"-_", validate=True,
            )
            valid_public_key = len(decoded_key) == 32 and re.fullmatch(r"[A-Za-z0-9_-]{43}=?", public_key) is not None
        except (ValueError, TypeError):
            valid_public_key = False
        if not valid_public_key:
            n.pop("reality-opts", None)
            n.pop("client-fingerprint", None)
            n.pop("flow", None)
            n["tls"] = True
    # Guard against broken upstream entries that would make Mihomo refuse the whole YAML (never drops any node).
    if t == "hysteria2":
        obfs_val = str(n.get("obfs") or "").strip()
        obfs_pw = str(n.get("obfs-password") or "")
        if obfs_val and (obfs_val != "salamander" or not obfs_pw):
            n.pop("obfs", None)
            if not obfs_pw:
                n.pop("obfs-password", None)
    elif t == "ss":
        if not n.get("cipher"):
            n["cipher"] = "aes-256-gcm"
        if not n.get("password"):
            n["password"] = "0"
    elif t in ("vmess", "vless"):
        # Keep a malformed upstream VLESS entry visible just like VMess. An
        # empty UUID still will not connect, but it must not make the core
        # reject all other nodes in the shared subscription.
        if not n.get("cipher"):
            n["cipher"] = "auto"
        if t == "vmess" and "alterId" not in n and "alter-id" not in n:
            n["alterId"] = "0"
        if not n.get("uuid"):
            n["uuid"] = "00000000-0000-0000-0000-000000000000"
    elif t in ("trojan", "anytls"):
        if n.get("password") is None:
            n["password"] = ""
    # Strip non-protocol generator tag (not a connection field; avoids 500+ parser warnings).
    n.pop("x-toolall-mihomo", None)
    # Hysteria v1: protocol none means plain UDP; up/down must be unit strings (Concord req_string + parse_bps).
    if t == "hysteria":
        if str(n.get("protocol") or "").lower() in ("", "none"):
            n["protocol"] = "udp"
        for sk in ("up", "down"):
            v = n.get(sk)
            if isinstance(v, (int, float)):
                v_str = f"{int(v)}Mbps" if float(v).is_integer() else f"{v}Mbps"
                n[sk] = v_str
            elif isinstance(v, str) and re.fullmatch(r"\d+(\.\d+)?", v.strip()):
                n[sk] = f"{v.strip()}Mbps"
        # Keep password (part of connection key for audit cache); normalize auth-str for Concord.
        if n.get("auth-str") is None:
            plain = n.get("auth_str") or n.get("auth")
            if plain is not None and str(plain) != "":
                n["auth-str"] = str(plain)
        n.pop("auth_str", None)
    n = _strip_nulls(n)
    return n
def is_info_entry(raw: dict) -> bool:
    """Exclude ONLY pure banner placeholders; never real nodes just because label says t.me / 机场."""
    if not isinstance(raw, dict):
        return True
    name = str(raw.get("name") or "").strip()
    srv = str(raw.get("server") or "").strip().lower()
    port = raw.get("port")
    ptype = raw.get("type")
    if not name or not srv or not port or not ptype:
        return True
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return True
    if port_i <= 0 or port_i > 65535:
        return True
    # Explicit invalid placeholder domain used only for group/channel links
    if srv.endswith(".invalid"):
        return True
    # Pure subscription banner templates (server=qq.com:1234 etc. carrying 剩余流量/套餐到期/官网 text)
    if srv in PLACEHOLDER_SERVERS and (BANNER_NAME_RE.search(name) or port_i in (1, 1234)):
        return True
    return False
def is_loopback_server(server: object) -> bool:
    s = str(server or "").strip().lower()
    if s in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(s)
        return ip.is_loopback or ip.is_unspecified
    except ValueError:
        return False
def url_test_group(name: str, use: list[str], *, hidden: bool, lazy: bool = False, group_filter: str = "") -> dict:
    """A bounded automatic pool whose UI and router share the same 204 health.

    Do not make an automatic group's own schedule lazy. An unused lazy group
    can keep an untested (or stale failed) leaf while its parent selector still
    routes through that leaf. The bounded automatic providers already limit
    probing to curated candidates; manual providers never gain a timer.
    """
    g: dict[str, Any] = {
        "name": name,
        "type": "url-test",
        "use": list(use),
        "url": TEST_URL,
        "expected-status": EXPECTED_STATUS,
        "interval": INTERVAL,
        "timeout": PROBE_TIMEOUT_MS,
        "tolerance": 0,
        "max-failed-times": MAX_FAILED_TIMES,
        "lazy": lazy,
        "empty-fallback": "REJECT",
    }
    if group_filter:
        g["filter"] = group_filter
    if hidden:
        g["hidden"] = True
    return g
def select_group(name: str, proxies: list[str]) -> dict:
    # `interval: 0` on `select` groups stays 0 in Concord (`profile.rs` only rewrites non-select
    # groups), so selector `own_check.period()` is None -> zero background probes.
    return {
        "name": name,
        "type": "select",
        "proxies": list(proxies),
        "interval": 0,
        "timeout": PROBE_TIMEOUT_MS,
        "lazy": True,
    }
def _regex_escape(text: str) -> str:
    return re.escape(text)
def resolve_country(
    raw: dict,
    audit_row: dict | None,
    geo: GeoClassifier,
    server_country_cache: dict[str, str],
    *,
    now: float | None = None,
) -> str:
    # Fresh real-exit observations outrank GeoIP and server/name guesses.
    observed_cc = verified_exit_country(audit_row, now=now)
    if observed_cc:
        return observed_cc
    if audit_row and audit_row.get("country_status") == "disagreement":
        # Keep the node visible in 全部节点, but do not relabel a disputed exit
        # into a country where automatic/manual country routing would be wrong.
        return ""
    # 2. An explicit ISO country prefix on an unclassified relay takes precedence
    # over its entry server's GeoIP. This is later replaced by a fresh exit audit.
    explicit_prefix = re.match(r"^(?:🏠\s*)?\[([A-Z]{2})\]\s", str(raw.get("name") or ""))
    if explicit_prefix and explicit_prefix.group(1) in BY_CODE:
        return explicit_prefix.group(1)
    # 2. Name explicit country (stronger than server IP for broadcast VPS)
    nc = country_from_name(str(raw.get("name") or ""))
    if nc in BY_CODE:
        return nc
    # 3. Server IP GeoIP (cached DNS+geo)
    srv = str(raw.get("server") or "")
    if srv:
        sc = server_country_cache.get(srv) or geo.lookup_ip(srv)
        if sc:
            return sc
        c = geo.country(srv)
        if c:
            server_country_cache[srv] = c
            return c
    return ""
def ingest_source_nodes(
    source_key: str,
    source_label: str,
    res_source: bool,
    raw_nodes: list[dict],
    audit_rows: dict[str, dict],
    geo: GeoClassifier,
    server_country_cache: dict[str, str],
    *,
    now: float | None = None,
) -> tuple[list[dict], dict[str, str], dict[str, tuple[bool, str, bool]]]:
    """Convert one source's nodes into standalone renamed nodes with chains preserved.
    Returns (list_of_nodes, old_name_to_new_name_map).
    Every valid non-info node is included at least once (deduplicated only if exact
    name+connection duplicate within the same source).
    """
    valid_raw: dict[str, list[tuple[str, int, dict]]] = defaultdict(list)
    connection_counts: dict[tuple[str, str], int] = defaultdict(int)
    for raw in raw_nodes:
        if not isinstance(raw, dict) or is_info_entry(raw):
            continue
        if not (raw.get("server") and raw.get("port") and raw.get("type")):
            continue
        n = clean_base_node(raw)
        orig = build.clean_name(n.get("name"))
        # Same-name entries collapse only when their connection fields also match.
        fingerprint = json.dumps(n, ensure_ascii=False, sort_keys=True, default=str)
        pair = (orig, fingerprint)
        if pair in connection_counts:
            continue
        connection_counts[pair] = len(connection_counts) + 1
        valid_raw[orig].append((fingerprint, connection_counts[pair], n))
    # Map original name -> new name first (so dialer-proxy references resolve).
    # Key of final node uses the clean connection fields WITHOUT name/dialer-proxy so it stays stable.
    name_map: dict[str, str] = {}
    out: list[dict] = []
    used_names: set[str] = set()
    meta_by_name: dict[str, tuple[bool, str, bool]] = {}
    from geo_classify import clean_tail_label
    # Pre-compute country for every node (pass 1)
    prepared: list[tuple[str, dict, str, bool, str]] = []
    for orig, entries in sorted(valid_raw.items(), key=lambda item: item[1][0][1]):
        for occurrence, (_fingerprint, _order, n) in enumerate(entries, start=1):
            kh = build.node_key(n)
            arow = audit_rows.get(kh)
            cc = resolve_country(n, arow, geo, server_country_cache, now=now)
            # Never let a newer/single-source label override the stricter automatic
            # country. This also corrects stale runtime rows after a merged audit.
            auto_cc = verified_auto_country(arow, now=now)
            if cc and auto_cc and cc != auto_cc:
                cc = auto_cc
            is_res = res_source or build.is_residential_labelled(orig) or build.is_residential_labelled(n.get("name", ""))
            loopback = is_loopback_server(n.get("server"))
            target_cc = cc if (cc in BY_CODE and not loopback) else ""
            label_cc = target_cc or (country_from_name(orig) or "ZZ")
            if target_cc:
                display_orig = orig if occurrence == 1 else f"{orig} · duplicate-{occurrence}"
                base_disp = classified_node_name(label_cc, source_key, display_orig, kh, is_res)
            else:
                clean_t = clean_tail_label(orig, label_cc)
                if occurrence > 1:
                    clean_t = f"{clean_t} · duplicate-{occurrence}"
                prefix = "🏠 " if is_res else "🌐 "
                base_disp = f"{prefix}{source_key} | {clean_t} · {(kh or '')[:6]}"
            unique = base_disp
            idx = 2
            while unique in used_names:
                unique = f"{base_disp} ({idx})"
                idx += 1
            used_names.add(unique)
            name_map.setdefault(orig, unique)
            meta_by_name[unique] = (is_res, target_cc, loopback)
            prepared.append((orig, n, unique, is_res, target_cc))
    for orig, n, unique, is_res, target_cc in prepared:
        nn = dict(n)
        nn["name"] = unique
        # Keep chain fields only if they point to nodes in this same source (renamed);
        # otherwise drop dangling chain ref rather than breaking config load.
        for field in ("dialer-proxy", "proxy"):
            ref = nn.get(field)
            if isinstance(ref, str) and ref:
                if ref in name_map:
                    nn[field] = name_map[ref]
                elif ref in build.SPECIAL_REFS:
                    nn[field] = ref
                else:
                    nn.pop(field, None)
        out.append(nn)
    return out, name_map, meta_by_name
def build_cloud_groups(
    all_nodes: list[dict],
    meta_by_name: dict[str, tuple[bool, str, bool]],
    node_stats: dict[str, tuple[bool, int]] | None = None,
) -> tuple[list[dict], dict[str, dict]]:
    """Build zero-background-storm topology.
    Provider ownership invariant:
    Every concrete node name appears in **at most one** inline provider `payload`. In Concord,
    `lookup(name)` resolves provider nodes before top-level `proxies`; if two providers contained
    the same name, manual delay tests and a group's url-test members would hit different `Leaf`
    health instances. Disjoint ownership guarantees every test updates the exact Leaf watched by
    the url-test groups.
    Returns (groups, proxy_providers).
    """
    stats = node_stats or {}
    trusted_for = lambda names: [n for n in names if n in _AUTO_TRUSTED_NAMES]
    def is_alive(nm: str) -> bool:
        st = stats.get(nm)
        return bool(st and st[0])
    def rtt_of(nm: str) -> int:
        st = stats.get(nm)
        return int(st[1]) if (st and st[0]) else 999999
    def sort_names(names: list[str]) -> list[str]:
        # Strict tiering: freshly verified-alive FIRST (never outranked by 58-hour-old dead nodes with tiny historical RTT).
        # Concord url-test picks members.nodes().first() when a node has NO measured delay for the test URL!
        fresh_alive = sorted([n for n in names if is_alive(n) and n in _FRESH_ALIVE_NAMES], key=lambda n: (rtt_of(n), n))
        stale_alive = sorted([n for n in names if is_alive(n) and n not in _FRESH_ALIVE_NAMES], key=lambda n: (rtt_of(n), n))
        untested = sorted([n for n in names if not is_alive(n) and n not in _CONFIRMED_DEAD_NAMES], key=lambda n: n)
        dead = sorted([n for n in names if n in _CONFIRMED_DEAD_NAMES and not is_alive(n)], key=lambda n: n)
        return fresh_alive + stale_alive + untested + dead
    normal_by_cc_all: dict[str, list[str]] = defaultdict(list)
    res_by_cc_all: dict[str, list[str]] = defaultdict(list)
    all_selectable_names: list[str] = []
    for n in all_nodes:
        nm = n["name"]
        if nm in build.SPECIAL_REFS:
            continue
        is_res, cc, loopback = meta_by_name.get(nm, (False, "", False))
        all_selectable_names.append(nm)
        if loopback:
            continue
        if is_res and cc in BY_CODE:
            res_by_cc_all[cc].append(nm)
        elif not is_res and cc in BY_CODE:
            normal_by_cc_all[cc].append(nm)
    normal_codes = sort_country_codes(normal_by_cc_all.keys())
    res_codes = sort_country_codes(res_by_cc_all.keys())
    # 1. Curated global TOP_AUTO pool: verified-alive ordinary leaf nodes across the fastest
    #    countries (at most TOP_AUTO_PER_COUNTRY_CAP per country, total <= TOP_AUTO_POOL_SIZE),
    #    ordered by historical RTT ascending. Every entry is a concrete node name, never a sub-group.
    cc_median: list[tuple[float, str]] = []
    for c, ns in normal_by_cc_all.items():
        rtts = sorted(rtt_of(n) for n in ns if is_alive(n))
        if rtts:
            sample = rtts[:20]
            cc_median.append((sample[len(sample) // 2], c))
    cc_median.sort()
    preferred_ccs = [c for _m, c in cc_median]
    top_set: list[str] = []
    top_set_seen: set[str] = set()
    for c in preferred_ccs:
        if len(top_set) >= TOP_AUTO_POOL_SIZE:
            break
        alive_c = sorted([n for n in normal_by_cc_all[c] if is_alive(n) and n in _AUTO_TRUSTED_NAMES], key=lambda n: (0 if n in _FRESH_ALIVE_NAMES else 1, rtt_of(n), n))
        for n in alive_c[:TOP_AUTO_PER_COUNTRY_CAP]:
            if n not in top_set_seen and len(top_set) < TOP_AUTO_POOL_SIZE:
                top_set.append(n)
                top_set_seen.add(n)
    if not top_set:
        # Fallback if audit cache had no alive entries: take non-loopback ordinary candidates (never sub-groups).
        fallback_ord = [n for c in normal_codes for n in sort_names(trusted_for(normal_by_cc_all[c]))]
        for n in fallback_ord[:TOP_AUTO_POOL_SIZE]:
            if n not in top_set_seen:
                top_set.append(n)
                top_set_seen.add(n)
    top_set.sort(key=lambda n: (0 if n in _FRESH_ALIVE_NAMES else 1, rtt_of(n), n))
    # 2. Disjoint inline providers.
    providers: dict[str, dict] = {}
    by_name_obj = {n["name"]: n for n in all_nodes}
    def add_provider(name: str, ordered_names: list[str]) -> None:
        # Deduplicate while preserving order (defensive).
        seen: set[str] = set()
        dedup = [n for n in ordered_names if not (n in seen or seen.add(n))]
        if not dedup:
            return
        auto_refresh = (
            name == "pool_top"
            or name.startswith("pool_auto_")
            or name == "pool_res_auto"
        )
        providers[name] = {
            "type": "inline",
            "payload": [by_name_obj[n] for n in dedup],
            # Keep UI/manual delay records on the same key used by url-test.
            # Only bounded automatic pools refresh; all manual/rest pools stay
            # quiet. The candidates were already exit-country verified.
            "health-check": {
                "enable": auto_refresh,
                "url": TEST_URL,
                "expected-status": EXPECTED_STATUS,
                "interval": HEALTH_CHECK_INTERVAL if auto_refresh else 0,
                "timeout": PROBE_TIMEOUT_MS,
                "lazy": False,
            },
        }
    add_provider("pool_top", top_set)
    norm_provider_for_cc: dict[str, str] = {}
    for c in normal_codes:
        auto_rest = [n for n in sort_names(trusted_for(normal_by_cc_all[c]))[:COUNTRY_AUTO_POOL_SIZE] if n not in top_set_seen]
        auto_pname = f"pool_auto_{c}"
        add_provider(auto_pname, auto_rest)
        rest = [n for n in normal_by_cc_all[c] if n not in top_set_seen and n not in set(auto_rest)]
        pname = f"pool_{c}"
        add_provider(pname, sort_names(rest))
        if auto_pname in providers:
            norm_provider_for_cc[c] = auto_pname
    all_res_sorted = sort_names([n for c in res_codes for n in res_by_cc_all[c]])
    res_auto = []
    for c in res_codes:
        res_auto.extend(trusted_for(sort_names(res_by_cc_all[c]))[:RESIDENTIAL_AUTO_PER_COUNTRY_CAP])
    res_auto = sort_names(res_auto)[:RESIDENTIAL_AUTO_POOL_SIZE]
    add_provider("pool_res_auto", res_auto)
    add_provider("pool_res", [n for n in all_res_sorted if n not in set(res_auto)])
    norm_labels = [country_label(c, False) for c in normal_codes]
    res_labels = [country_label(c, True) for c in res_codes]
    master_children = ["🚀 自动选择", "🌍 全部节点"] + (["🏠 住宅"] if res_codes else []) + norm_labels + res_labels
    # Keep master free of duplicates.
    seen_mc: set[str] = set()
    master_children = [x for x in master_children if not (x in seen_mc or seen_mc.add(x))]
    groups: list[dict] = [
        select_group("🧭 节点总控", master_children),
    ]
    # 🚀 自动选择: visible url-test with concrete leaf nodes only (use pool_top, no filter needed).
    top_use = ["pool_top"] if "pool_top" in providers else []
    if not top_use:
        # Empty evidence is never an excuse to route through a guessed country.
        top_use = []
    if top_use:
            groups.append(url_test_group("🚀 自动选择", top_use, hidden=False))
    else:
        groups.append(select_group("🚀 自动选择", ["REJECT"]))
    # 🌍 全部节点: 自动选择 first, then category selectors, then EVERY concrete node (0 node hidden/dropped).
    all_children = ["🚀 自动选择"] + (["🏠 住宅"] if res_codes else []) + norm_labels + res_labels + all_selectable_names
    seen_all: set[str] = set()
    all_children = [x for x in all_children if not (x in seen_all or seen_all.add(x))]
    groups.append(select_group("🌍 全部节点", all_children))
    if res_codes and "pool_res_auto" in providers:
        groups.append(select_group("🏠 住宅", ["🏠 住宅 · 自动选择", *res_labels]))
        groups.append(url_test_group("🏠 住宅 · 自动选择", ["pool_res_auto"], hidden=True))
    else:
        groups.append(select_group("🏠 住宅", ["🚀 自动选择"]))
    for c in normal_codes:
        lbl = country_label(c, False)
        auto_name = build.country_auto_name(c)
        pname = norm_provider_for_cc.get(c)
        cc_auto_members = sort_names(trusted_for(normal_by_cc_all[c]))[:COUNTRY_AUTO_POOL_SIZE]
        has_top_in_cc = any(n in top_set_seen for n in cc_auto_members)
        use_list = []
        if has_top_in_cc and "pool_top" in providers:
            use_list.append("pool_top")
        if pname:
            use_list.append(pname)
        if use_list:
            cc_filter = "^" + _regex_escape(f"[{c}] ")
            groups.append(url_test_group(auto_name, use_list, hidden=True, group_filter=cc_filter))
        elif cc_auto_members:
            groups.append(select_group(auto_name, cc_auto_members))
        else:
            # Never silently select an unverified/differently-labelled country.
            groups.append(select_group(auto_name, ["REJECT"]))
        # Selector shows 自动选择 first, then EVERY ordinary node of that country (0 node hidden/dropped),
        # in the exact same order as the url-test pool so they correspond 1:1.
        groups.append(select_group(lbl, [auto_name, *sort_names(normal_by_cc_all[c])]))
    for c in res_codes:
        lbl = country_label(c, True)
        auto_name = build.residential_auto_name(c)
        res_members = [x["name"] for x in providers.get("pool_res_auto", {}).get("payload", []) if meta_by_name.get(x["name"], (False, "", False))[0] and meta_by_name.get(x["name"], (False, "", False))[1] == c]
        if not res_members:
            res_members = trusted_for(sort_names(res_by_cc_all[c]))[:1]
        if res_members and "pool_res_auto" in providers:
            res_filter = "^" + _regex_escape(f"🏠 [{c}] ")
            groups.append(url_test_group(auto_name, ["pool_res_auto"], hidden=True, group_filter=res_filter))
        else:
            groups.append(select_group(auto_name, res_members if res_members and res_members[0] in _AUTO_TRUSTED_NAMES else ["REJECT"]))
        groups.append(select_group(lbl, [auto_name, *sort_names(res_by_cc_all[c])]))
    # Ensure every group referenced in master exists (e.g. res_labels only exist if res_codes non-empty).
    existing_names = {g["name"] for g in groups}
    master_proxies = [x for x in master_children if x in existing_names]
    groups[0]["proxies"] = master_proxies
    return groups, providers
def validate_cloud_layout(doc: dict, *, auto_trusted_names: set[str] | None = None) -> dict:
    groups = {g["name"]: g for g in doc["proxy-groups"]}
    assert len(groups) == len(doc["proxy-groups"]), "duplicate group names"
    providers = doc.get("proxy-providers") or {}
    assert isinstance(providers, dict)
    names = [p["name"] for p in doc["proxies"]]
    assert len(names) == len(set(names)), "duplicate proxy names"
    name_set = set(names)
    for n in doc["proxies"]:
        for ref_k in ("dialer-proxy", "proxy"):
            ref = n.get(ref_k)
            if ref:
                assert ref in name_set or ref in build.SPECIAL_REFS, f"broken chain ref {ref} on {n['name']}"
        for k, v in n.items():
            if isinstance(v, str):
                assert not re.search(r"[?&](?:token|api_key|access_token)=", v, re.I), f"suspicious token-like URL field {k} on {n['name']}"
    # Verify disjoint provider node ownership (critical so lookup(name) and url-test share one Leaf health).
    owner_of: dict[str, str] = {}
    for pname, pdef in providers.items():
        assert isinstance(pdef, dict) and pdef.get("type") == "inline", f"provider {pname} must be inline"
        hc = pdef.get("health-check")
        automatic_provider = pname == "pool_top" or pname.startswith("pool_auto_") or pname == "pool_res_auto"
        if hc is not None:
            assert isinstance(hc, dict), f"provider {pname} health-check must be a map"
            assert hc.get("enable") is automatic_provider, f"provider {pname} must refresh only if it is an automatic candidate pool"
            expected_interval = HEALTH_CHECK_INTERVAL if automatic_provider else 0
            assert int(hc.get("interval") or 0) == expected_interval, f"provider {pname} health-check interval must be {expected_interval}"
            assert hc.get("expected-status") == EXPECTED_STATUS
            assert hc.get("lazy") is False
            assert hc.get("url") == TEST_URL, f"provider {pname} health-check url must be TEST_URL"
            assert 0 < int(hc.get("timeout") or 0) <= PROBE_TIMEOUT_MS, f"provider {pname} health-check timeout must be 1..{PROBE_TIMEOUT_MS}"
        payload = pdef.get("payload") or []
        assert payload, f"provider {pname} payload must not be empty"
        for item in payload:
            inm = item.get("name")
            assert inm in name_set, f"provider {pname} node {inm} not in top-level proxies"
            assert inm not in owner_of, f"node {inm} duplicated in providers {owner_of.get(inm)} and {pname}"
            owner_of[inm] = pname
        if automatic_provider:
            limit = (TOP_AUTO_POOL_SIZE if pname == "pool_top" else
                     RESIDENTIAL_AUTO_POOL_SIZE if pname == "pool_res_auto" else COUNTRY_AUTO_POOL_SIZE)
            assert len(payload) <= limit, f"provider {pname} exceeds its automatic probe bound"
            trusted_names = _AUTO_TRUSTED_NAMES if auto_trusted_names is None else auto_trusted_names
            for item in payload:
                assert item["name"] in trusted_names, f"unverified node in active automatic pool {pname}"
    for g in doc["proxy-groups"]:
        for pname in g.get("use") or []:
            assert pname in providers, f"group {g['name']} references unknown provider {pname}"
        if g.get("type") == "url-test":
            assert g.get("empty-fallback") == "REJECT", f"url-test {g['name']} must fail closed, never COMPATIBLE"
            assert g.get("tolerance", 0) == 0, f"url-test {g['name']} must have tolerance 0"
            assert not g.get("fixed"), f"url-test {g['name']} must not have fixed pin"
            assert not g.get("proxies"), f"url-test {g['name']} must use bounded inline providers, not direct `proxies`"
            assert g.get("url") == TEST_URL, f"url-test {g['name']} must keep the provider/UI URL aligned"
            assert g.get("use"), f"url-test {g['name']} missing use"
            assert g.get("url") == TEST_URL and g.get("expected-status") == EXPECTED_STATUS, f"url-test {g['name']} must expose its explicit UI probe URL"
            assert int(g.get("interval", 0)) == INTERVAL, f"url-test {g['name']} must use the bounded 60-second interval"
            assert g.get("lazy") is False, f"url-test {g['name']} must actively refresh its selected leaf"
            assert 0 < int(g.get("timeout", 0)) <= PROBE_TIMEOUT_MS, f"url-test {g['name']} timeout must be 1..{PROBE_TIMEOUT_MS}"
            assert g.get("max-failed-times", 0) >= 50, f"url-test {g['name']} missing max-failed-times guard"
        elif g.get("type") == "select":
            assert not g.get("interval"), f"select {g['name']} must keep interval 0 (no background check loop)"
            assert 0 < int(g.get("timeout", 0)) <= PROBE_TIMEOUT_MS, f"select {g['name']} timeout must be 1..{PROBE_TIMEOUT_MS}"
    assert groups["🧭 节点总控"]["proxies"][0] == "🚀 自动选择"
    assert groups["🌍 全部节点"]["proxies"][0] == "🚀 自动选择"
    if groups["🏠 住宅"]["proxies"][0] != "🚀 自动选择":
        assert groups["🏠 住宅"]["proxies"][0] == "🏠 住宅 · 自动选择"
        assert groups["🏠 住宅 · 自动选择"]["type"] == "url-test"
    control = groups["🧭 节点总控"]["proxies"]
    assert not any("其他地区" in x for x in control), "其他地区 must not exist"
    assert len(control) == len(set(control))
    group_names = set(groups)
    for g in doc["proxy-groups"]:
        for p in g.get("proxies") or []:
            assert p in group_names or p in name_set or p in build.SPECIAL_REFS, (g["name"], "dangling group member", p)
    # Ordinary countries: Asia-Pacific first, auto first, auto pool is concrete [CC] leaf nodes (not sub-groups)
    # and its count of members matches the selector's tail so every node of that category is in the auto pool.
    ord_labels = [x for x in control if not x.startswith(("🚀", "🌍", "🏠"))]
    ord_codes = []
    for label in ord_labels:
        g = groups[label]
        assert g["type"] == "select"
        auto_name = g["proxies"][0]
        assert auto_name == f"{label} · 自动选择", (label, auto_name)
        auto = groups[auto_name]
        if auto["type"] == "select" and auto["proxies"] == ["REJECT"]:
            assert g["proxies"][1:], "unverified country keeps all manual nodes but cannot auto-route elsewhere"
            continue
        assert auto["type"] == "url-test" and auto.get("hidden") is True and auto["tolerance"] == 0
        assert auto.get("interval", 0) == INTERVAL
        code = next(c for c in BY_CODE if country_label(c, False) == label)
        # Check visible selector tail is all concrete [CC] nodes with zero loss of country nodes
        assert all(m in name_set and m.startswith(f"[{code}] ") for m in g["proxies"][1:]), (label, "visible country selector tail must be concrete [CC] nodes")
        assert len(g["proxies"][1:]) == len(set(g["proxies"][1:])), (label, "duplicate node in visible country selector")
        ord_codes.append(code)
    assert ord_codes == sort_country_codes(ord_codes), "ordinary countries not Asia-Pacific-first"
    if len(ord_codes) > 10:
        assert ord_codes[0] in {"CN", "TW", "HK", "MO", "JP", "KR", "SG", "MY", "TH", "VN"}
    # Top auto: visible url-test, no nested group names inside its provider pool
    top_auto = groups["🚀 自动选择"]
    if top_auto["type"] == "select":
        assert top_auto["proxies"] == ["REJECT"]
    else:
        assert not top_auto.get("hidden", False) and top_auto["tolerance"] == 0
    for pname in top_auto.get("use") or []:
        for item in providers[pname]["payload"]:
            assert " · 自动选择" not in item["name"], "TOP_AUTO pool must contain concrete nodes only"
    res_labels = [x for x in control if x.startswith("🏠 ") and x != "🏠 住宅"]
    res_codes = []
    for label in res_labels:
        g = groups[label]
        assert g["type"] == "select"
        assert g["proxies"][0] == f"{label} · 自动选择"
        auto = groups[g["proxies"][0]]
        assert auto["type"] in ("url-test", "select")
        if auto["type"] == "select":
            assert auto["proxies"] == ["REJECT"]
        else:
            assert auto["tolerance"] == 0
        code = next(c for c in BY_CODE if country_label(c, True) == label)
        assert all(m in name_set and m.startswith(f"🏠 [{code}] ") for m in g["proxies"][1:]), (label, "visible residential tail must be concrete 🏠 [CC] nodes")
        assert len(g["proxies"][1:]) == len(set(g["proxies"][1:])), (label, "duplicate node in visible residential selector")
        res_codes.append(code)
    assert res_codes == sort_country_codes(res_codes), "residential countries not Asia-Pacific-first"
    # Ordinary country groups must NEVER contain residential nodes
    for label in ord_labels:
        assert all(not m.startswith("🏠") for m in groups[label]["proxies"]), (label, "residential leak into ordinary")
    assert not any(g["name"].count(" · 自动选择") > 1 for g in doc["proxy-groups"])
    return {
        "total_inline_nodes": len(names),
        "ordinary_countries": len(ord_codes),
        "residential_countries": len(res_codes),
        "groups": len(doc["proxy-groups"]),
        "inline_providers": len(providers),
    }
def root_live_nodes() -> dict[str, dict]:
    """Read previous top-level signatures only; no subscription URLs are read."""
    path = Path(__file__).resolve().parent.parent / "cloud-aggregate.yaml"
    if not path.exists():
        return {}
    try:
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
        if doc.get("auto-health-refresh-contract") == AUTO_HEALTH_REFRESH_CONTRACT:
            # Remote shells contain no inline nodes, but the builder's previous
            # generation marker is enough to disable the optional live-probe
            # ordering overlay. Country/exit evidence remains authoritative.
            return {}
        previous_nodes = list(doc.get("proxies") or [])
        if not previous_nodes and (doc.get("proxy-providers") or {}):
            from remote_cloud_release import load_remote_provider_documents

            payloads = load_remote_provider_documents(path, doc)
            previous_nodes = [
                node
                for provider in payloads.values()
                for node in provider.get("proxies") or []
            ]
        return {str(n.get("name")): clean_base_node(n) for n in previous_nodes if isinstance(n, dict) and n.get("name")}
    except Exception:
        return {}
def build_from_documents(
    source_docs: list[tuple[dict, dict, str]],
    audit_rows: dict[str, dict],
    geo_cache_dir: Path | None = None,
    geoip_db: Path | None = None,
    *,
    now: float | None = None,
) -> dict:
    # All inline/remote gates for one release must evaluate the same evidence
    # snapshot. Otherwise an item can expire between the two audits and make
    # an otherwise unchanged transport look like a country-routing mismatch.
    evidence_now = time.time() if now is None else now
    geo_db = geoip_db or (Path(__file__).resolve().parent.parent / "GeoLite2-Country.mmdb")
    cache_file = (geo_cache_dir or (Path(__file__).resolve().parent.parent / ".cache")) / "cloud-geo-cache.json"
    geo = GeoClassifier(geo_db, cache_file)
    server_country_cache: dict[str, str] = {}
    try:
        all_hosts = {
            str(n.get("server"))
            for _src, doc, _tag in source_docs
            for n in (doc.get("proxies") or [])
            if isinstance(n, dict) and not is_info_entry(n) and n.get("server") and not is_loopback_server(n.get("server"))
        }
        geo.prepare(all_hosts)
        # Fresh live-probe overlay (probed with FlClashCore delay test within the last 6 hours):
        # Prevents a dead "historically alive" node from sitting at index 0 of an auto-select pool
        # (in Concord an untested url-test picks members.nodes().first()!).
        live_probe_by_name: dict[str, dict] = {}
        live_probe_by_key: dict[str, dict] = {}
        lp_file = Path(__file__).resolve().parent.parent / "live-probe-cache.json"
        if lp_file.exists():
            try:
                lp_doc = json.loads(lp_file.read_text(encoding="utf-8"))
                lp_ts = float(lp_doc.get("checked_at") or 0)
                if 0 < (evidence_now - lp_ts) <= LIVE_PROBE_TTL_SECONDS:
                    for _nm, _res in (lp_doc.get("results") or {}).items():
                        live_probe_by_name[_nm] = {
                            "checked_at": lp_ts,
                            "rtt_ms": int(_res) if isinstance(_res, (int, float)) and _res > 0 else 999999,
                            "alive": bool(isinstance(_res, (int, float)) and _res > 0),
                            "source": "live-probe-cache",
                        }
            except Exception:
                live_probe_by_name = {}
        previous_nodes = root_live_nodes()
        for nm, row in live_probe_by_name.items():
            if nm in previous_nodes:
                live_probe_by_key[build.node_key(previous_nodes[nm])] = row
        all_nodes: list[dict] = []
        meta_by_name: dict[str, tuple[bool, str, bool]] = {}
        node_stats: dict[str, tuple[bool, int]] = {}
        confirmed_dead: set[str] = set()
        fresh_alive: set[str] = set()
        auto_trusted: set[str] = set()
        for entry in source_docs:
            source, doc = entry[0], entry[1]
            key = source["key"]
            label = source.get("label", key)
            res_source = bool(source.get("residential")) if "residential" in source else is_residential(source)
            raw_nodes = doc.get("proxies") or []
            nodes, _map, src_meta = ingest_source_nodes(
                key, label, res_source, raw_nodes, audit_rows, geo, server_country_cache,
                now=evidence_now,
            )
            for n in nodes:
                meta_by_name[n["name"]] = src_meta[n["name"]]
                # Mark confirmed-dead ONLY when we have an explicit negative audit entry (not untested!)
                # Match by node connection signature (build.node_key) of the cleaned node:
                kh = build.node_key(n)
                arow = audit_rows.get(kh) or {}
                observed_cc = verified_exit_country(arow, now=evidence_now)
                auto_cc = verified_auto_country(arow, now=evidence_now)
                target_cc = src_meta[n["name"]][1]
                if auto_cc and auto_cc == target_cc:
                    auto_trusted.add(n["name"])
                if arow.get("alive") is False:
                    confirmed_dead.add(n["name"])
                alive_flag = bool(observed_cc and observed_cc == target_cc)
                try:
                    rtt_val = int(arow.get("rtt_ms") or 999999) if alive_flag else 999999
                except (TypeError, ValueError):
                    rtt_val = 999999
                node_stats[n["name"]] = (alive_flag, rtt_val)
                lp = live_probe_by_key.get(kh)
                if lp is not None and observed_cc and observed_cc == target_cc:
                    alive_flag = bool(lp["alive"])
                    rtt_val = int(lp["rtt_ms"]) if alive_flag else 999999
                    node_stats[n["name"]] = (alive_flag, rtt_val)
                    if not alive_flag:
                        confirmed_dead.add(n["name"])
                if alive_flag and observed_cc == target_cc:
                    fresh_alive.add(n["name"])
                all_nodes.append(n)
        global _CONFIRMED_DEAD_NAMES, _FRESH_ALIVE_NAMES, _AUTO_TRUSTED_NAMES
        _CONFIRMED_DEAD_NAMES = confirmed_dead
        _FRESH_ALIVE_NAMES = fresh_alive
        _AUTO_TRUSTED_NAMES = auto_trusted
    finally:
        geo.close()
    groups, proxy_providers = build_cloud_groups(all_nodes, meta_by_name, node_stats)
    cfg = {
        # Explicit generation marker, not runtime state. It lets the next local
        # watcher build adopt this health contract without needing to fetch the
        # previous generation's 148 remote providers just to read proxy names.
        "auto-health-refresh-contract": AUTO_HEALTH_REFRESH_CONTRACT,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "test-url": TEST_URL,
        "unified-delay": True,
        "tcp-concurrent": True,
        # Concord memory watchdog: releases shared buffers & resets sessions under memory pressure;
        # NEVER stops the engine, TUN or listeners (verified in concord crates/engine/src/oom/host.rs).
        "memory-limit": 3221225472,
        "memory-safety-margin": 536870912,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "proxy-providers": proxy_providers,
        "proxies": all_nodes,
        "proxy-groups": groups,
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            # Domestic routing must not depend on an automatic pool or a
            # manual health test.  Concord and Mihomo both support these
            # built-in GEOSITE/GEOIP matchers.  Keep the no-resolve flag on
            # IP-only rules so an unrelated foreign hostname does not trigger
            # a premature DNS lookup before its domain rule is considered.
            "GEOSITE,private,DIRECT",
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT,no-resolve",
            "MATCH,🧭 节点总控",
        ],
    }
    return cfg


def auto_trusted_names_for_build() -> frozenset[str]:
    """Return an immutable eligibility snapshot for this exact build.

    When this file runs as a script, Python also imports its public module for
    helpers. Passing this snapshot avoids consulting the other module instance's
    process-global set; it does not weaken the exit-country requirement.
    """
    return frozenset(_AUTO_TRUSTED_NAMES)


def build_input_manifest(
    source_docs: list[tuple[dict, dict, str]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Bind normalized source identities to this build, including distinct
    connection entries that happen to share a display name. No source URL is
    included in the manifest.
    """
    import verify_no_node_loss as nnl

    manifest_sources = []
    report_docs = []
    for source, doc, fetch_kind in source_docs:
        fingerprints = []
        seen: set[tuple[str, str]] = set()
        for raw in doc.get("proxies") or []:
            if is_info_entry(raw):
                continue
            name = build.clean_name(raw.get("name"))
            fingerprint = nnl.conn_sig(raw)
            pair = (name, fingerprint)
            if pair in seen:
                continue
            seen.add(pair)
            fingerprints.append(fingerprint)
        manifest_sources.append({
            "key": source["key"], "fetch_kind": fetch_kind,
            "fingerprints": sorted(fingerprints),
        })
        report_docs.append((source, {
            "proxies": [
                {"_manifest_fp": fingerprint, "name": f"manifest-item-{idx}-{fingerprint}"}
                for idx, fingerprint in enumerate(fingerprints)
            ],
        }, fetch_kind))
    return {"sources": manifest_sources}, report_docs
def load_audit_rows() -> dict[str, dict]:
    """Merge repo audit cache and local FlClash runtime audit caches."""
    root = Path(__file__).resolve().parent.parent
    rows: dict[str, dict] = {}
    audit_file = root / "exit-audit-cache.json"
    if audit_file.exists():
        try:
            data = json.loads(audit_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                rows.update({k: v for k, v in data.items() if isinstance(v, dict)})
        except Exception:
            pass
    extra_caches = [
        root / "local-runtime" / "cache" / "local-public-exit-audit.json",
        root.parent / "local-runtime" / "cache" / "local-public-exit-audit.json",
        root.parent / "local-runtime" / "cache" / "private-exit-audit.json",
    ]
    for extra in extra_caches:
        if extra.exists():
            try:
                data = json.loads(extra.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for k, v in data.items():
                        if not isinstance(v, dict):
                            continue
                        cur = rows.get(k)
                        if cur is None:
                            rows[k] = v
                        else:
                            vt = float(v.get("checked_at") or 0)
                            ct = float(cur.get("checked_at") or 0)
                            if vt > ct or (vt == ct and len(v.get("observations") or {}) > len(cur.get("observations") or {})):
                                rows[k] = v
            except Exception:
                pass
    return rows


def load_private_source_document(
    *,
    local_dir: Path | None,
    cache_file: Path,
    private_url: str,
    private_key: str = "01-source",
    use_cache_only: bool = False,
) -> tuple[dict, dict, str, dict] | None:
    """Resolve the private source without ever publishing its subscription URL.

    Fresh local snapshots win. A last-known-good node-only cache is preferred
    over a network retry (notably on GitHub, which cannot reach the private
    endpoint); the original URL is still tried when no cached nodes exist.
    """
    for path, fetch_kind in (
        ((local_dir / f"{private_key}.yaml") if local_dir is not None else None, "local-snapshot-private"),
        (cache_file, "local-cache-private"),
    ):
        if path is None or not path.exists():
            continue
        try:
            document = yaml.load(path.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
            nodes = [node for node in (document.get("proxies") or [])
                     if isinstance(node, dict) and not is_info_entry(node)]
            if nodes:
                source = {"key": private_key, "label": "私有源", "residential": False, "url": ""}
                return source, document, fetch_kind, {
                    "key": private_key, "fetch": fetch_kind,
                    "nodes": len(document.get("proxies") or []), "ok": True,
                }
        except Exception:
            pass
    if private_url.startswith(("http://", "https://")) and not use_cache_only:
        source = {"key": private_key, "label": "私有源", "url": private_url, "interval_seconds": 86400}
        document, status = build.load_source(source, None, None)
        count = len(document.get("proxies") or []) if document else 0
        stats = {"key": private_key, "fetch": status.get("fetch"), "nodes": count, "ok": status.get("ok")}
        if document.get("proxies"):
            build.atomic_write(cache_file, yaml.safe_dump(
                {"proxies": document["proxies"]}, allow_unicode=True, sort_keys=False, width=10_000,
            ))
            return source, document, str(status.get("fetch", "")), stats
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="cloud-aggregate.yaml")
    parser.add_argument("--stats-output", default="output/cloud-aggregate-stats.json")
    parser.add_argument("--local-snapshots-dir", default="", help="Directory containing <key>.yaml local snapshots from FlClash")
    parser.add_argument("--use-cache-only", action="store_true", help="Only read on-disk cache/snapshots, never fetch remote URLs")
    parser.add_argument("--audit-mihomo", default="", help="Isolated Mihomo binary for real-exit country checks")
    parser.add_argument("--audit-budget", type=int, default=3000)
    parser.add_argument("--audit-workers", type=int, default=64)
    parser.add_argument("--audit-cache", default="exit-audit-cache.json")
    parser.add_argument("--audit-only", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    sources = json.loads((root / "sources.json").read_text(encoding="utf-8"))
    cache_dir = root / ".cache" / "flclash-sources"
    local_dir = Path(args.local_snapshots_dir).resolve() if args.local_snapshots_dir else None
    fallbacks_file = root / "fallbacks-flclash.json"
    fallbacks = json.loads(fallbacks_file.read_text(encoding="utf-8")) if fallbacks_file.exists() else {}
    audit_rows = load_audit_rows()
    source_docs: list[tuple[dict, dict]] = []
    stats_sources = []
    for s in sources:
        key = s["key"]
        doc = None
        fetch_kind = ""
        # Prefer fresh local snapshot when present and non-empty
        if local_dir is not None and (local_dir / f"{key}.yaml").exists():
            try:
                cand = yaml.load((local_dir / f"{key}.yaml").read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
                nodes = [x for x in (cand.get("proxies") or []) if isinstance(x, dict) and not is_info_entry(x)]
                if nodes:
                    doc = cand
                    fetch_kind = "local-snapshot"
            except Exception:
                pass
        if doc is None:
            if args.use_cache_only:
                cf = cache_dir / f"{key}.yaml"
                if cf.exists():
                    doc = yaml.load(cf.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
                    fetch_kind = "local-cache-only"
                else:
                    doc, st = {}, {"ok": False, "fetch": "missing"}
            else:
                doc, st = build.load_source(s, cache_dir, fallbacks.get(key))
                fetch_kind = str(st.get("fetch", ""))
        cnt = len(doc.get("proxies") or []) if doc else 0
        stats_sources.append({"key": key, "fetch": fetch_kind, "nodes": cnt, "ok": bool(doc and doc.get("proxies"))})
        if doc.get("proxies"):
            source_docs.append((s, doc, fetch_kind))
    # Private source from environment variable (GitHub Secrets in CI, never hardcoded).
    priv_url = os.environ.get("PRIVATE_SOURCE_URL", "").strip()
    priv_key = os.environ.get("PRIVATE_SOURCE_KEY", "01-source").strip() or "01-source"
    priv_added = False
    private_cache = cache_dir / f"{priv_key}.yaml"
    private_result = load_private_source_document(
        local_dir=local_dir, cache_file=private_cache, private_url=priv_url,
        private_key=priv_key, use_cache_only=args.use_cache_only,
    )
    if private_result is not None:
        ps, doc, fetch_kind, stats = private_result
        source_docs.append((ps, doc, fetch_kind))
        stats_sources.append(stats)
        priv_added = True
    if args.audit_mihomo:
        audit_info = audit_source_documents(source_docs, mihomo_bin=Path(args.audit_mihomo), cache_file=root / args.audit_cache, budget=args.audit_budget, workers=args.audit_workers)
        print(json.dumps({"exit_audit": audit_info}, ensure_ascii=False), flush=True)
        audit_rows = load_audit_rows()
        if args.audit_only:
            return
    # Fresh evidence produced by the two audit rounds must not be compared to
    # a clock captured before those rounds started. Pin one post-audit clock
    # for every build and transport gate so no gate crosses a TTL boundary.
    evidence_now = time.time()
    cfg = build_from_documents(source_docs, audit_rows, now=evidence_now)
    info = validate_cloud_layout(cfg)
    expected_keys = {source["key"] for source in sources} | {priv_key}
    actual_keys = [source["key"] for source, _doc, _tag in source_docs]
    if len(actual_keys) != len(expected_keys) or set(actual_keys) != expected_keys:
        raise SystemExit(
            "refusing cloud release: incomplete source set; "
            + json.dumps({
                "expected": len(expected_keys), "actual": len(actual_keys),
                "missing": sorted(expected_keys - set(actual_keys)),
            }, ensure_ascii=False)
        )
    import verify_no_node_loss as nnl
    from verify_cloud_auto_pools import audit_auto_pools

    manifest, manifest_docs = build_input_manifest(source_docs)
    no_loss = nnl.audit_cloud_yaml(cfg, manifest_docs, audit_rows=audit_rows)
    if not no_loss["ok"] or no_loss["expected_distinct_named_nodes_sum"] < 100 or any(
        row["expected_distinct_named_nodes"] == 0 for row in no_loss["per_source"]
    ):
        raise SystemExit("refusing cloud release: source node audit failed or is vacuous")
    auto_report = audit_auto_pools(cfg, audit_rows, now=evidence_now)
    if not auto_report["passed"]:
        raise SystemExit("refusing cloud release: automatic-pool evidence audit failed: " + json.dumps({
            "groups_checked": auto_report["groups_checked"],
            "members_checked": auto_report["members_checked"],
            "errors": auto_report["errors"][:20],
        }, ensure_ascii=False))
    from remote_cloud_release import (
        remote_provider_documents, serialize_remote_providers,
        shell_with_provider_payloads, validate_remote_release,
    )

    shell, remote_payloads = remote_provider_documents(cfg)
    transport_info = validate_remote_release(
        shell, cfg, remote_payloads,
        auto_trusted_names=auto_trusted_names_for_build(),
    )
    remote_audit_cfg = shell_with_provider_payloads(shell, remote_payloads)
    remote_loss = nnl.audit_cloud_yaml(remote_audit_cfg, manifest_docs, audit_rows=audit_rows)
    remote_auto = audit_auto_pools(remote_audit_cfg, audit_rows, now=evidence_now)
    if not remote_loss["ok"] or not remote_auto["passed"]:
        raise SystemExit("refusing cloud release: remote transport changed source or automatic pools")
    build.atomic_write(root / args.output, yaml.safe_dump(shell, allow_unicode=True, sort_keys=False, width=10_000))
    for path, raw in serialize_remote_providers(remote_payloads).items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        build.atomic_write(target, raw.decode("utf-8"))
    no_loss = remote_loss
    auto_report = remote_auto
    info = {**info, **transport_info}
    manifest_sources = manifest["sources"]
    build.atomic_write(root / "output" / "build-input-manifest.json", json.dumps({"sources": manifest_sources}, ensure_ascii=False) + "\n")
    build.atomic_write(root / "output" / "node-loss-audit.json", json.dumps(no_loss, ensure_ascii=False, indent=2) + "\n")
    build.atomic_write(root / "output" / "auto-pool-evidence-audit.json", json.dumps(auto_report, ensure_ascii=False, indent=2) + "\n")
    stats = {"validation": info, "input_manifest": "output/build-input-manifest.json", "sources": stats_sources, "generated_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
    build.atomic_write(root / args.stats_output, json.dumps(stats, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(stats, ensure_ascii=False))
if __name__ == "__main__":
    main()
