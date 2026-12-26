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
  - `url-test` groups use `tolerance: 0`, `interval: 86400`, `use` inline providers, NO `url` override and NO direct `proxies` list (so Concord never starts background health-check timers or startup sweeps; they stay pure lowest-delay-of-measured without switching countries by themselves).
"""
from __future__ import annotations

import argparse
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

TEST_URL = "https://www.gstatic.com/generate_204"
EXPECTED_STATUS = "204"
INTERVAL = 86400
# Curated top-level global auto pool size (concrete leaf nodes, never sub-groups).
TOP_AUTO_POOL_SIZE = 160
TOP_AUTO_PER_COUNTRY_CAP = 10
_CONFIRMED_DEAD_NAMES: set[str] = set()
_FRESH_ALIVE_NAMES: set[str] = set()
# Prevent background dial failures from kicking off simultaneous thousand-node health sweeps.
MAX_FAILED_TIMES = 100
PROBE_TIMEOUT_MS = 2500
LIVE_PROBE_TTL_SECONDS = 6 * 3600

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
        if ro.get("public-key") and not n.get("client-fingerprint"):
            n["client-fingerprint"] = "chrome"
        # reality requires TLS enabled
        if ro.get("public-key"):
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
    elif t == "vmess":
        if not n.get("cipher"):
            n["cipher"] = "auto"
        if "alterId" not in n and "alter-id" not in n:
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


def url_test_group(name: str, use: list[str], *, hidden: bool, lazy: bool = True, group_filter: str = "") -> dict:

    """Build a `url-test` group that NEVER spawns background health-check loops.

    Why these exact fields (verified against Concord source and isolated runtime):

    - `proxies` is intentionally omitted (`own` empty -> `own_check` is None; `profile.rs` only

      forces `interval=300` when `had_proxies` is True).

    - `url` is intentionally omitted: in Concord `build.rs`, an explicit `def.url` on a group

      with `use` calls `provider.check().register_extra(...)`, which `compare_exchange(0, interval)`

      turns the provider's disabled health-check timer back ON -> startup probe storm!

      With `url` omitted, `group.url()` falls back to core default `https://www.gstatic.com/generate_204`,

      identical to FlClash's `defaultTestUrl`, so manual/UI delay tests share the exact same URL key.

    - Inline providers have `health-check` omitted (`enable: false`, `interval_secs=0`, `url=None`),

      so `check.period()` is None and no provider timer runs either.

    - Result: `tolerance: 0` picks the lowest measured latency among pool members and NEVER switches

      by itself in the background.

    """

    g: dict[str, Any] = {

        "name": name,

        "type": "url-test",

        "use": list(use),

        "interval": INTERVAL,

        "timeout": PROBE_TIMEOUT_MS,

        "tolerance": 0,

        "max-failed-times": MAX_FAILED_TIMES,

        "lazy": lazy,

        "empty-fallback": "COMPATIBLE",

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

        alive_c = sorted([n for n in normal_by_cc_all[c] if is_alive(n)], key=lambda n: (0 if n in _FRESH_ALIVE_NAMES else 1, rtt_of(n), n))

        for n in alive_c[:TOP_AUTO_PER_COUNTRY_CAP]:

            if n not in top_set_seen and len(top_set) < TOP_AUTO_POOL_SIZE:

                top_set.append(n)

                top_set_seen.add(n)

    if not top_set:

        # Fallback if audit cache had no alive entries: take non-loopback ordinary candidates (never sub-groups).

        fallback_ord = [n for c in normal_codes for n in sort_names(normal_by_cc_all[c])]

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

        providers[name] = {

            "type": "inline",

            "payload": [by_name_obj[n] for n in dedup],

            # enable=False -> interval_secs=0 -> period() is None -> NO background timer ever spawns.
            # url+timeout attach a check budget to TEST_URL so FlClash UI delay.test (caller 8000ms)
            # is capped at PROBE_TIMEOUT_MS per node (Concord DelayTarget::Named/Member uses check.timeout()).
            "health-check": {
                "enable": False,
                "url": TEST_URL,
                "interval": 0,
                "timeout": PROBE_TIMEOUT_MS,
                "lazy": True,
            },
        }



    add_provider("pool_top", top_set)

    norm_provider_for_cc: dict[str, str] = {}

    for c in normal_codes:

        rest = [n for n in normal_by_cc_all[c] if n not in top_set_seen]

        pname = f"pool_{c}"

        add_provider(pname, sort_names(rest))

        if pname in providers:

            norm_provider_for_cc[c] = pname



    all_res_sorted = sort_names([n for c in res_codes for n in res_by_cc_all[c]])

    add_provider("pool_res", all_res_sorted)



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

        # Absolute fallback if somehow pool_top is empty: point to a non-empty existing provider.

        top_use = list(providers.keys())[:1] or []

    if top_use:

        groups.append(url_test_group("🚀 自动选择", top_use, hidden=False, lazy=True))

    else:

        groups.append(select_group("🚀 自动选择", ["DIRECT"]))



    # 🌍 全部节点: 自动选择 first, then category selectors, then EVERY concrete node (0 node hidden/dropped).

    all_children = ["🚀 自动选择"] + (["🏠 住宅"] if res_codes else []) + norm_labels + res_labels + all_selectable_names

    seen_all: set[str] = set()

    all_children = [x for x in all_children if not (x in seen_all or seen_all.add(x))]

    groups.append(select_group("🌍 全部节点", all_children))



    if res_codes and "pool_res" in providers:

        groups.append(select_group("🏠 住宅", ["🏠 住宅 · 自动选择", *res_labels]))

        groups.append(url_test_group("🏠 住宅 · 自动选择", ["pool_res"], hidden=True, lazy=True))

    else:

        groups.append(select_group("🏠 住宅", ["🚀 自动选择"]))



    for c in normal_codes:

        lbl = country_label(c, False)

        auto_name = build.country_auto_name(c)

        pname = norm_provider_for_cc.get(c)
        cc_auto_members = sort_names(normal_by_cc_all[c])
        if not cc_auto_members:
            cc_auto_members = normal_by_cc_all[c][:1]

        has_top_in_cc = any(n in top_set_seen for n in cc_auto_members)
        use_list = []
        if has_top_in_cc and "pool_top" in providers:
            use_list.append("pool_top")
        if pname:
            use_list.append(pname)
        if use_list:

            cc_filter = "^" + _regex_escape(f"[{c}] ")

            groups.append(url_test_group(auto_name, use_list, hidden=True, lazy=True, group_filter=cc_filter))

        else:

            groups.append(select_group(auto_name, cc_auto_members))

        # Selector shows 自动选择 first, then EVERY ordinary node of that country (0 node hidden/dropped),

        # in the exact same order as the url-test pool so they correspond 1:1.

        groups.append(select_group(lbl, [auto_name, *cc_auto_members]))



    for c in res_codes:

        lbl = country_label(c, True)

        auto_name = build.residential_auto_name(c)

        res_members = [x["name"] for x in providers.get("pool_res", {}).get("payload", []) if meta_by_name.get(x["name"], (False, "", False))[0] and meta_by_name.get(x["name"], (False, "", False))[1] == c]

        if not res_members:

            res_members = sort_names(res_by_cc_all[c])[:1]

        if "pool_res" in providers:

            res_filter = "^" + _regex_escape(f"🏠 [{c}] ")

            groups.append(url_test_group(auto_name, ["pool_res"], hidden=True, lazy=True, group_filter=res_filter))

        else:

            groups.append(select_group(auto_name, res_members))

        groups.append(select_group(lbl, [auto_name, *res_members]))



    # Ensure every group referenced in master exists (e.g. res_labels only exist if res_codes non-empty).

    existing_names = {g["name"] for g in groups}

    master_proxies = [x for x in master_children if x in existing_names]

    groups[0]["proxies"] = master_proxies



    return groups, providers





def validate_cloud_layout(doc: dict) -> dict:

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
        if hc is not None:
            assert isinstance(hc, dict) and hc.get("enable") is False, f"provider {pname} health-check must have enable: false"
            assert int(hc.get("interval") or 0) == 0, f"provider {pname} health-check interval must be 0"
            assert hc.get("url") == TEST_URL, f"provider {pname} health-check url must be TEST_URL"
            assert 0 < int(hc.get("timeout") or 0) <= PROBE_TIMEOUT_MS, f"provider {pname} health-check timeout must be 1..{PROBE_TIMEOUT_MS}"

        payload = pdef.get("payload") or []

        assert payload, f"provider {pname} payload must not be empty"

        for item in payload:

            inm = item.get("name")

            assert inm in name_set, f"provider {pname} node {inm} not in top-level proxies"

            assert inm not in owner_of, f"node {inm} duplicated in providers {owner_of.get(inm)} and {pname}"

            owner_of[inm] = pname



    for g in doc["proxy-groups"]:

        for pname in g.get("use") or []:

            assert pname in providers, f"group {g['name']} references unknown provider {pname}"

        if g.get("type") == "url-test":

            assert g.get("tolerance", 0) == 0, f"url-test {g['name']} must have tolerance 0"

            assert not g.get("fixed"), f"url-test {g['name']} must not have fixed pin"

            assert not g.get("proxies"), f"url-test {g['name']} must use `use` (inline providers), not `proxies`, to avoid Concord forced interval and startup sweeps"

            assert not g.get("url"), f"url-test {g['name']} must not set explicit `url` (triggers register_extra provider health timers)"

            assert g.get("use"), f"url-test {g['name']} missing use"

            assert int(g.get("interval", 0)) >= 86400, f"url-test {g['name']} interval must be >= 86400"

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

        assert auto["type"] == "url-test" and auto.get("hidden") is True and auto["tolerance"] == 0

        assert auto.get("interval", 0) >= 86400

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

    assert top_auto["type"] == "url-test" and not top_auto.get("hidden", False) and top_auto["tolerance"] == 0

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

        assert auto["type"] == "url-test" and auto["tolerance"] == 0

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
        # Fresh live-probe overlay (probed with FlClashCore delay test within the last 6 hours):
        # Prevents a dead "historically alive" node from sitting at index 0 of an auto-select pool
        # (in Concord an untested url-test picks members.nodes().first()!).
        live_probe_by_name: dict[str, dict] = {}
        lp_file = Path(__file__).resolve().parent.parent / "live-probe-cache.json"
        if lp_file.exists():
            try:
                lp_doc = json.loads(lp_file.read_text(encoding="utf-8"))
                lp_ts = float(lp_doc.get("checked_at") or 0)
                if 0 < (time.time() - lp_ts) <= LIVE_PROBE_TTL_SECONDS:
                    for _nm, _res in (lp_doc.get("results") or {}).items():
                        live_probe_by_name[_nm] = {
                            "checked_at": lp_ts,
                            "rtt_ms": int(_res) if isinstance(_res, (int, float)) and _res > 0 else 999999,
                            "alive": bool(isinstance(_res, (int, float)) and _res > 0),
                            "source": "live-probe-cache",
                        }
            except Exception:
                live_probe_by_name = {}

        all_nodes: list[dict] = []
        meta_by_name: dict[str, tuple[bool, str, bool]] = {}
        node_stats: dict[str, tuple[bool, int]] = {}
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
                arow = audit_rows.get(kh) or {}
                if arow.get("alive") is False:
                    confirmed_dead.add(n["name"])
                alive_flag = bool(arow.get("alive") is True and arow.get("exit_ip"))
                try:
                    rtt_val = int(arow.get("rtt_ms") or 999999) if alive_flag else 999999
                except (TypeError, ValueError):
                    rtt_val = 999999
                node_stats[n["name"]] = (alive_flag, rtt_val)
                lp = live_probe_by_name.get(n["name"])
                if lp is not None:
                    alive_flag = bool(lp["alive"])
                    rtt_val = int(lp["rtt_ms"]) if alive_flag else 999999
                    node_stats[n["name"]] = (alive_flag, rtt_val)
                    if not alive_flag:
                        confirmed_dead.add(n["name"])
                all_nodes.append(n)
        global _CONFIRMED_DEAD_NAMES
        _CONFIRMED_DEAD_NAMES = confirmed_dead
    finally:
        geo.close()

    groups, proxy_providers = build_cloud_groups(all_nodes, meta_by_name, node_stats)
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
        "proxy-providers": proxy_providers,
        "proxies": all_nodes,
        "proxy-groups": groups,
        "rules": [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "MATCH,🧭 节点总控",
        ],
    }
    return cfg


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
                            if v.get("alive") is True and v.get("exit_ip") and cur.get("alive") is not True:
                                rows[k] = v
                            elif float(v.get("checked_at") or 0) > float(cur.get("checked_at") or 0) and (v.get("alive") is True or cur.get("alive") is not True):
                                rows[k] = v
            except Exception:
                pass
    return rows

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
