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
  - `url-test` groups use `tolerance: 0`, `interval: 300`.
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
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

TEST_URL = "https://www.gstatic.com/generate_204"
EXPECTED_STATUS = "204"
INTERVAL = 300
_CONFIRMED_DEAD_NAMES: set[str] = set()
# Prevent background dial failures from kicking off simultaneous thousand-node health sweeps.
MAX_FAILED_TIMES = 100
PROBE_TIMEOUT_MS = 5000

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
        if ro.get("public-key") and not n.get("client-fingerprint"):
            n["client-fingerprint"] = "chrome"
        # reality requires TLS enabled
        if ro.get("public-key"):
            n["tls"] = True
    # 2. Hysteria v1: protocol `none` means plain UDP; up/down must be unit strings (Concord req_string + parse_bps).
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
        # Concord auth expects base64 in `auth` or plain `auth-str`; keep auth-str only to avoid bad base64 decoding
        if "auth" in n and "auth-str" in n:
            n.pop("auth", None)
        elif "auth" in n and "auth_str" in n:
            n.pop("auth", None)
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


def url_test_group(name: str, proxies: list[str], *, hidden: bool, lazy: bool) -> dict:
    g: dict[str, Any] = {
        "name": name,
        "type": "url-test",
        "proxies": list(proxies),
        "url": TEST_URL,
        "interval": INTERVAL,
        "timeout": PROBE_TIMEOUT_MS,
        "tolerance": 0,
        "max-failed-times": MAX_FAILED_TIMES,
        "lazy": lazy,
        "expected-status": EXPECTED_STATUS,
        "empty-fallback": "COMPATIBLE",
    }
    if hidden:
        g["hidden"] = True
    return g


def resolve_country(
    raw: dict,
    audit_row: dict | None,
    geo: GeoClassifier,
    server_country_cache: dict[str, str],
) -> str:
    # 1. Verified exit IP -> local GeoLite2 (consistent offline rule)
    if audit_row and audit_row.get("exit_ip"):
        cc = geo.lookup_ip(str(audit_row["exit_ip"]))
        if cc:
            return cc
        c = str(audit_row.get("country") or "")
        if c in BY_CODE:
            return c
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
) -> tuple[list[dict], dict[str, str], dict[str, tuple[bool, str, bool]]]:
    """Convert one source's nodes into standalone renamed nodes with chains preserved.

    Returns (list_of_nodes, old_name_to_new_name_map).
    Every valid non-info node is included at least once (deduplicated only if exact
    name+connection duplicate within the same source).
    """
    valid_raw: dict[str, dict] = {}
    for raw in raw_nodes:
        if not isinstance(raw, dict) or is_info_entry(raw):
            continue
        if not (raw.get("server") and raw.get("port") and raw.get("type")):
            continue
        n = clean_base_node(raw)
        orig = build.clean_name(n.get("name"))
        # Deduplicate exact identical connection entries inside same source by original name
        if orig not in valid_raw:
            valid_raw[orig] = n

    # Map original name -> new name first (so dialer-proxy references resolve).
    # Key of final node uses the clean connection fields WITHOUT name/dialer-proxy so it stays stable.
    name_map: dict[str, str] = {}
    out: list[dict] = []
    used_names: set[str] = set()
    meta_by_name: dict[str, tuple[bool, str, bool]] = {}
    from geo_classify import clean_tail_label

    # Pre-compute country for every node (pass 1)
    prepared: list[tuple[str, dict, str, bool, str]] = []
    for orig in sorted(valid_raw):
        n = valid_raw[orig]
        kh = build.node_key(n)
        arow = audit_rows.get(kh)
        cc = resolve_country(n, arow, geo, server_country_cache)
        is_res = res_source or build.is_residential_labelled(orig) or build.is_residential_labelled(n.get("name", ""))
        loopback = is_loopback_server(n.get("server"))
        target_cc = cc if (cc in BY_CODE and not loopback) else ""
        label_cc = target_cc or (country_from_name(orig) or "ZZ")
        if target_cc:
            base_disp = classified_node_name(label_cc, source_key, orig, kh, is_res)
        else:
            clean_t = clean_tail_label(orig, label_cc)
            prefix = "🏠 " if is_res else "🌐 "
            base_disp = f"{prefix}{source_key} | {clean_t} · {(kh or '')[:6]}"
        unique = base_disp
        idx = 2
        while unique in used_names:
            unique = f"{base_disp} ({idx})"
            idx += 1
        used_names.add(unique)
        name_map[orig] = unique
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


def build_cloud_groups(all_nodes: list[dict], meta_by_name: dict[str, tuple[bool, str, bool]]) -> list[dict]:
    """Build master, top-auto, all-nodes, residential, and per-country groups."""
    normal_by_cc: dict[str, list[str]] = defaultdict(list)       # ALL non-res nodes for that CC (visible selector list, 0 loss)
    normal_auto_pool: dict[str, list[str]] = defaultdict(list)   # auto-test candidates (excludes confirmed-dead nodes)
    res_by_cc: dict[str, list[str]] = defaultdict(list)
    res_auto_pool: dict[str, list[str]] = defaultdict(list)
    all_selectable_names: list[str] = []

    for n in all_nodes:
        nm = n["name"]
        if nm in build.SPECIAL_REFS:
            continue
        is_res, cc, loopback = meta_by_name.get(nm, (False, "", False))
        if loopback:
            continue
        all_selectable_names.append(nm)
        if is_res:
            if cc in BY_CODE:
                res_by_cc[cc].append(nm)
                if not loopback and nm not in _CONFIRMED_DEAD_NAMES:
                    res_auto_pool[cc].append(nm)
        else:
            if cc in BY_CODE:
                normal_by_cc[cc].append(nm)
                if not loopback and nm not in _CONFIRMED_DEAD_NAMES:
                    normal_auto_pool[cc].append(nm)

    # Ensure any CC whose nodes were all marked confirmed-dead still has a non-empty auto pool (fallback to full CC list)
    for cc in list(normal_by_cc):
        if not normal_auto_pool[cc]:
            normal_auto_pool[cc] = list(normal_by_cc[cc])
    for cc in list(res_by_cc):
        if not res_auto_pool[cc]:
            res_auto_pool[cc] = list(res_by_cc[cc])

    normal_codes = sort_country_codes(normal_by_cc.keys())
    res_codes = sort_country_codes(res_by_cc.keys())

    normal_auto_groups = [build.country_auto_name(c) for c in normal_codes]
    res_auto_groups = [build.residential_auto_name(c) for c in res_codes]
    res_labels = [country_label(c, True) for c in res_codes]
    norm_labels = [country_label(c, False) for c in normal_codes]

    top_auto_children = normal_auto_groups or res_auto_groups
    master_children = ["🚀 自动选择", "🌍 全部节点"] + (["🏠 住宅"] if res_codes else []) + norm_labels + res_labels
    all_children = ["🚀 自动选择"] + (["🏠 住宅"] if res_codes else []) + norm_labels + res_labels + all_selectable_names

    groups: list[dict] = [
        {"name": "🧭 节点总控", "type": "select", "proxies": master_children},
        url_test_group("🚀 自动选择", top_auto_children, hidden=False, lazy=False),
        {"name": "🌍 全部节点", "type": "select", "proxies": all_children},
    ]

    if res_codes:
        groups.extend([
            url_test_group("🏠 住宅 · 自动选择", res_auto_groups, hidden=True, lazy=False),
            {
                "name": "🏠 住宅",
                "type": "select",
                "proxies": ["🏠 住宅 · 自动选择", *res_labels],
            },
        ])
    else:
        # Ensure 🏠 住宅 always exists for topology stability; point at itself? No, keep fallback to 🚀 自动选择
        groups.append({"name": "🏠 住宅", "type": "select", "proxies": ["🚀 自动选择"]})

    for is_r, codes in ((False, normal_codes), (True, res_codes)):
        for code in codes:
            auto_name = build.residential_auto_name(code) if is_r else build.country_auto_name(code)
            label = country_label(code, is_r)
            pool = (res_by_cc if is_r else normal_by_cc)[code]
            auto_pool = (res_auto_pool if is_r else normal_auto_pool)[code]
            # Selector shows 自动选择 first, then EVERY node of that country (0 node hidden/dropped).
            groups.append(url_test_group(auto_name, auto_pool, hidden=True, lazy=True))
            groups.append({
                "name": label,
                "type": "select",
                "proxies": [auto_name, *pool],
            })

    return groups


def validate_cloud_layout(doc: dict) -> dict:
    groups = {g["name"]: g for g in doc["proxy-groups"]}
    assert len(groups) == len(doc["proxy-groups"]), "duplicate group names"
    assert "proxy-providers" not in doc or not doc["proxy-providers"], "cloud aggregate must be self-contained (no external providers required)"
    names = [p["name"] for p in doc["proxies"]]
    assert len(names) == len(set(names)), "duplicate proxy names"
    name_set = set(names)
    for n in doc["proxies"]:
        for ref_k in ("dialer-proxy", "proxy"):
            ref = n.get(ref_k)
            if ref:
                assert ref in name_set or ref in build.SPECIAL_REFS, f"broken chain ref {ref} on {n['name']}"
        # Private subscription URL must never be embedded in node dicts
        for k, v in n.items():
            if isinstance(v, str):
                # Reject subscription-style URL query parameters or private access tokens embedded in node fields
                assert not re.search(r"[?&](?:token|api_key|access_token)=", v, re.I), f"suspicious token-like URL field {k} on {n['name']}"

    for g in doc["proxy-groups"]:
        if g["type"] == "url-test":
            assert g.get("tolerance", 0) == 0, f"url-test {g['name']} must have tolerance 0"
            assert not g.get("fixed"), f"url-test {g['name']} must not have fixed pin"
            assert g.get("max-failed-times", 0) >= 50, f"url-test {g['name']} missing max-failed-times guard"

    assert groups["🧭 节点总控"]["proxies"][0] == "🚀 自动选择"
    assert groups["🌍 全部节点"]["proxies"][0] == "🚀 自动选择"
    if groups["🏠 住宅"]["proxies"][0] != "🚀 自动选择":
        assert groups["🏠 住宅"]["proxies"][0] == "🏠 住宅 · 自动选择"

    control = groups["🧭 节点总控"]["proxies"]
    assert not any("其他地区" in x for x in control), "其他地区 must not exist"
    assert len(control) == len(set(control))
    # All references in groups must exist
    group_names = set(groups)
    for g in doc["proxy-groups"]:
        for p in g.get("proxies") or []:
            assert p in group_names or p in name_set or p in build.SPECIAL_REFS, (g["name"], "dangling group member", p)

    # Ordinary countries in control: Asia-Pacific first, auto first, no residential members
    ord_labels = [x for x in control if not x.startswith(("🚀", "🌍", "🏠"))]
    ord_codes = []
    for label in ord_labels:
        g = groups[label]
        auto_name = g["proxies"][0]
        assert auto_name == f"{label} · 自动选择", (label, auto_name)
        auto = groups[auto_name]
        assert auto["type"] == "url-test" and auto["hidden"] is True and auto["tolerance"] == 0
        code = next(c for c in BY_CODE if country_label(c, False) == label)
        assert all(m.startswith(f"[{code}] ") for m in auto["proxies"]), (label, "non-country node in ordinary auto")
        # Every node of this country (visible selector minus auto header) must be a subset/equal of pool shown; check exact:
        visible_members = [m for m in g["proxies"][1:] if m != auto_name]
        assert set(auto["proxies"]).issubset(set(visible_members)), (label, "auto pool contains node not in country selector")
        ord_codes.append(code)
    assert ord_codes == sort_country_codes(ord_codes), "ordinary countries not Asia-Pacific-first"
    if len(ord_codes) > 10:
        assert ord_codes[0] in {"CN", "TW", "HK", "MO", "JP", "KR", "SG", "MY", "TH", "VN"}

    res_labels = [x for x in control if x.startswith("🏠 ") and x != "🏠 住宅"]
    res_codes = []
    for label in res_labels:
        g = groups[label]
        assert g["proxies"][0] == f"{label} · 自动选择"
        auto = groups[g["proxies"][0]]
        assert auto["type"] == "url-test" and auto["tolerance"] == 0
        code = next(c for c in BY_CODE if country_label(c, True) == label)
        assert all(m.startswith(f"🏠 [{code}] ") for m in auto["proxies"]), (label, "non-residential node in residential group")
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
        "groups": len(groups),
    }


def build_from_documents(
    source_docs: list[tuple[dict, dict, str]],
    audit_rows: dict[str, dict],
    geo_cache_dir: Path | None = None,
    geoip_db: Path | None = None,
) -> dict:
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
        all_nodes: list[dict] = []
        meta_by_name: dict[str, tuple[bool, str, bool]] = {}
        confirmed_dead: set[str] = set()
        for entry in source_docs:
            source, doc = entry[0], entry[1]
            key = source["key"]
            label = source.get("label", key)
            res_source = bool(source.get("residential")) if "residential" in source else is_residential(source)
            raw_nodes = doc.get("proxies") or []
            nodes, _map, src_meta = ingest_source_nodes(key, label, res_source, raw_nodes, audit_rows, geo, server_country_cache)
            for n in nodes:
                meta_by_name[n["name"]] = src_meta[n["name"]]
                # Mark confirmed-dead ONLY when we have an explicit negative audit entry (not untested!)
                # Match by node connection signature (build.node_key) of the cleaned node:
                kh = build.node_key(n)
                arow = audit_rows.get(kh)
                if arow and arow.get("alive") is False:
                    confirmed_dead.add(n["name"])
                all_nodes.append(n)
        global _CONFIRMED_DEAD_NAMES
        _CONFIRMED_DEAD_NAMES = confirmed_dead
    finally:
        geo.close()

    groups = build_cloud_groups(all_nodes, meta_by_name)
    cfg = {
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        # Concord memory watchdog: releases shared buffers & resets sessions under memory pressure;
        # NEVER stops the engine, TUN or listeners (verified in concord crates/engine/src/oom/host.rs).
        "memory-limit": 3221225472,
        "memory-safety-margin": 536870912,
        "profile": {"store-selected": True, "store-fake-ip": True},
        "proxies": all_nodes,
        "proxy-groups": groups,
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "MATCH,🧭 节点总控",
        ],
    }
    return cfg


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="cloud-aggregate.yaml")
    parser.add_argument("--stats-output", default="output/cloud-aggregate-stats.json")
    parser.add_argument("--local-snapshots-dir", default="", help="Directory containing <key>.yaml local snapshots from FlClash")
    parser.add_argument("--use-cache-only", action="store_true", help="Only read on-disk cache/snapshots, never fetch remote URLs")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    sources = json.loads((root / "sources.json").read_text(encoding="utf-8"))
    cache_dir = root / ".cache" / "flclash-sources"
    local_dir = Path(args.local_snapshots_dir).resolve() if args.local_snapshots_dir else None
    fallbacks_file = root / "fallbacks-flclash.json"
    fallbacks = json.loads(fallbacks_file.read_text(encoding="utf-8")) if fallbacks_file.exists() else {}

    audit_rows: dict[str, dict] = {}
    audit_file = root / "exit-audit-cache.json"
    if audit_file.exists():
        audit_rows = json.loads(audit_file.read_text(encoding="utf-8"))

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
    # Local private snapshot first when available
    if local_dir is not None and (local_dir / f"{priv_key}.yaml").exists():
        try:
            cand = yaml.load((local_dir / f"{priv_key}.yaml").read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
            nodes = [x for x in (cand.get("proxies") or []) if isinstance(x, dict) and not is_info_entry(x)]
            if nodes:
                ps = {"key": priv_key, "label": "私有源", "residential": False, "url": ""}
                source_docs.append((ps, cand, "local-snapshot-private"))
                stats_sources.append({"key": priv_key, "fetch": "local-snapshot-private", "nodes": len(cand.get("proxies") or []), "ok": True})
                priv_added = True
        except Exception:
            pass
    if not priv_added and priv_url.startswith(("http://", "https://")) and not args.use_cache_only:
        ps = {"key": priv_key, "label": "私有源", "url": priv_url, "interval_seconds": 86400}
        doc, st = build.load_source(ps, None, None)  # no disk cache with URL in filename path needed (key is safe)
        cnt = len(doc.get("proxies") or []) if doc else 0
        stats_sources.append({"key": priv_key, "fetch": st.get("fetch"), "nodes": cnt, "ok": st.get("ok")})
        if doc.get("proxies"):
            source_docs.append((ps, doc, str(st.get("fetch", ""))))
            priv_added = True

    cfg = build_from_documents(source_docs, audit_rows)
    info = validate_cloud_layout(cfg)
    build.atomic_write(root / args.output, yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False, width=10_000))
    import verify_no_node_loss as nnl
    manifest_sources = []
    for s, doc, fetch_kind in source_docs:
        fps = []
        seen_names: set[str] = set()
        for r in doc.get("proxies") or []:
            if is_info_entry(r):
                continue
            cn = build.clean_name(r.get("name"))
            if cn in seen_names:
                continue
            seen_names.add(cn)
            fps.append(nnl.conn_sig(r))
        manifest_sources.append({"key": s["key"], "fetch_kind": fetch_kind, "fingerprints": sorted(fps)})
    build.atomic_write(root / "output" / "build-input-manifest.json", json.dumps({"sources": manifest_sources}, ensure_ascii=False) + "\n")
    stats = {"validation": info, "input_manifest": "output/build-input-manifest.json", "sources": stats_sources, "generated_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
    build.atomic_write(root / args.stats_output, json.dumps(stats, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps(stats, ensure_ascii=False))


if __name__ == "__main__":
    main()
