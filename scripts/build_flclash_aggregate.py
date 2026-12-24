#!/usr/bin/env python3
"""Build FlClash/Mihomo aggregation configs.

The dynamic output keeps one HTTP proxy-provider per source with a 24-hour
refresh interval. Original URL profiles remain intact and keep their own app
refresh settings. The flattened output is a portable snapshot for clients
that do not support providers.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from urllib.request import Request, urlopen

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from geo_classify import (  # noqa: E402
    BY_CODE,
    GeoClassifier,
    classified_node_name,
    country_filter,
    country_from_name,
    country_label,
    hint_code,
    is_residential,
    sort_country_codes,
)

TEST_URL = "https://www.gstatic.com/generate_204"
EXPECTED_STATUS = "204"
CHECK_TIMEOUT = 5000
NOISE_PATTERN = r"流量|剩余|过期|到期|有效期|官网|订阅|套餐|机场|公告|说明|官方电报|t\.me/|traffic|expire|expiration|website|subscribe|subscription|quota"
SPECIAL_REFS = {"DIRECT", "REJECT", "PASS", "GLOBAL", "COMPATIBILITY"}
KEY_FIELDS = ("server", "port", "type", "uuid", "password", "cipher", "tls", "sni", "servername", "network", "path", "host", "ws-opts", "grpc-opts", "alpn", "client-fingerprint", "flow", "plugin", "plugin-opts", "transport", "obfs", "obfs-host", "up", "down", "skip-cert-verify")


def clean_name(value: object) -> str:
    value = re.sub(r"\s+", " ", str(value or "").strip())
    return value[:180] or "node"


def normalize_node(raw: dict) -> dict:
    """Normalize YAML scalars without changing the node's connection data."""
    node = dict(raw)
    for field in ("username", "password"):
        if field in node:
            if node[field] is None:
                node.pop(field)
            elif not isinstance(node[field], str):
                node[field] = str(node[field])
    for field in ("uuid", "alterId", "alter-id", "servername", "sni", "cipher"):
        if field in node:
            if node[field] is None:
                node.pop(field)
            elif not isinstance(node[field], str):
                node[field] = str(node[field])
    return node


def source_code(raw: dict, source: dict, geo: GeoClassifier | None = None) -> str:
    return country_from_name(clean_name(raw.get("name"))) or hint_code(source) or (geo.country(str(raw.get("server", ""))) if geo else "")


def marker(code: str) -> str:
    return f"[{code}] " if code else ""


def residential_prefix(source: dict) -> str:
    return "🏠 " if is_residential(source) else ""


def classified_base_url() -> str:
    return "https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/classified-providers"


def fetch_bytes(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "FlClash-Aggregator/2.0"})
    with urlopen(request, timeout=18) as response:
        body = response.read()
        if len(body) < 32:
            raise ValueError(f"response too small: {len(body)} bytes")
        return body


def prefetch_sources(sources: list[dict], cache_dir: Path | None, fallbacks: dict[str, list[dict]]) -> None:
    """Fetch all sources concurrently up front so build_flattened never blocks serially."""
    if cache_dir is None:
        return
    cache_dir.mkdir(parents=True, exist_ok=True)

    def _one(source: dict) -> str:
        key = source["key"]
        doc, st = load_source(source, cache_dir, None)
        if not st.get("ok"):
            fb_nodes = fallbacks.get(key)
            if fb_nodes and not (cache_dir / f"{key}.yaml").exists():
                payload = yaml.safe_dump({"proxies": fb_nodes}, allow_unicode=True, sort_keys=False)
                atomic_write(cache_dir / f"{key}.yaml", payload)
                st["fetch"] = "embedded-fallback"
        return f"{key}:{st.get('fetch')}"

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, max(1, len(sources)))) as pool:
        list(pool.map(_one, sources))


def load_source_from_disk(source: dict, cache_dir: Path | None, fallback_nodes: list[dict] | None = None) -> tuple[dict, dict]:
    """Read pre-fetched source cache without any network I/O."""
    if cache_dir is not None:
        cache_path = cache_dir / f"{source['key']}.yaml"
        if cache_path.exists():
            try:
                doc = parse_document(cache_path.read_bytes())
                return doc, {"ok": True, "fetch": "cache", "url_used": str(cache_path), "errors": []}
            except Exception:
                pass
    if fallback_nodes:
        return {"proxies": fallback_nodes}, {"ok": True, "fetch": "payload", "url_used": "embedded-fallback", "errors": []}
    return {}, {"ok": False, "fetch": "failed", "url_used": "", "errors": ["prefetch-cache-miss"]}


def parse_document(body: bytes) -> dict:
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    data = yaml.load(body.decode("utf-8-sig", "replace"), Loader=loader)
    if isinstance(data, dict):
        proxies = data.get("proxies")
        if isinstance(proxies, list):
            return data
        raise ValueError("YAML has no proxies list")
    if isinstance(data, list):
        return {"proxies": data}
    raise ValueError("YAML root is not a mapping or list")


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8", newline="\n")
    temp.replace(path)


def source_urls(source: dict) -> list[tuple[str, str]]:
    urls = [("primary", source["url"])]
    fallback = source.get("fallback_url") or source.get("aggregate_url")
    if fallback and fallback != source["url"]:
        urls.append(("fallback", fallback))
    return urls


def load_source(source: dict, cache_dir: Path | None, fallback_nodes: list[dict] | None = None) -> tuple[dict, dict]:
    errors = []
    for kind, url in source_urls(source):
        try:
            body = fetch_bytes(url)
            document = parse_document(body)
            if source.get("aggregate_filter") and kind == "fallback":
                pattern = re.compile(source["aggregate_filter"], re.I)
                document["proxies"] = [x for x in document.get("proxies", []) if isinstance(x, dict) and pattern.search(clean_name(x.get("name")))]
            if source.get("fallback_filter") and kind == "fallback":
                pattern = re.compile(source["fallback_filter"], re.I)
                document["proxies"] = [x for x in document.get("proxies", []) if isinstance(x, dict) and pattern.search(clean_name(x.get("name")))]
            if not isinstance(document.get("proxies"), list) or not document["proxies"]:
                raise ValueError("empty proxies list")
            if cache_dir is not None:
                cache_path = cache_dir / f"{source['key']}.yaml"
                atomic_write(cache_path, body.decode("utf-8-sig", "replace"))
            return document, {"ok": True, "fetch": kind, "url_used": url, "errors": errors}
        except Exception as exc:
            errors.append(f"{kind}: {type(exc).__name__}: {exc}")
    if cache_dir is not None:
        cache_path = cache_dir / f"{source['key']}.yaml"
        if cache_path.exists():
            try:
                document = parse_document(cache_path.read_bytes())
                return document, {"ok": True, "fetch": "cache", "url_used": str(cache_path), "errors": errors}
            except Exception as exc:
                errors.append(f"cache: {type(exc).__name__}: {exc}")
    if fallback_nodes:
        return {"proxies": fallback_nodes}, {"ok": True, "fetch": "payload", "url_used": "embedded-fallback", "errors": errors}
    return {}, {"ok": False, "fetch": "failed", "url_used": "", "errors": errors}


def provider_url(source: dict) -> str:
    # Keep each original source independently refreshable by the proxy core.
    return source["url"]


def base_config() -> dict:
    return {
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "strict",
        "profile": {"store-selected": True, "store-fake-ip": True},
    }


def build_dynamic(
    sources: list[dict],
    fallbacks: dict[str, list[dict]] | None = None,
    classification: dict[str, dict] | None = None,
    embed_classified: bool = False,
) -> dict:
    fallbacks = fallbacks or {}
    classification = classification or {}
    providers = {}
    classified_providers = []
    normal_classified = []
    residential_classified = []
    for source in sources:
        key = source["key"]
        residential = is_residential(source)
        entry = {
            "type": "http",
            "url": provider_url(source),
            "interval": max(300, int(float(source.get("interval_seconds", 86400)))),
            "path": f"./providers/{key}.yaml",
            "health-check": {"enable": True, "url": TEST_URL, "interval": 300, "timeout": CHECK_TIMEOUT, "expected-status": EXPECTED_STATUS, "lazy": True},
            "override": {"additional-prefix": f"{residential_prefix(source)}{key} | "},
        }
        if source.get("aggregate_filter"):
            entry["filter"] = source["aggregate_filter"]
        providers[key] = entry
        classified_key = f"{key}-classified"
        classified = {
            "type": "http",
            "url": classification.get(key, {}).get("classified_url", f"{classified_base_url()}/{key}.yaml"),
            "interval": max(300, int(float(source.get("interval_seconds", 86400)))),
            "path": f"./providers/classified/{key}.yaml",
            "health-check": {"enable": True, "url": TEST_URL, "interval": 300, "timeout": CHECK_TIMEOUT, "expected-status": EXPECTED_STATUS, "lazy": True},
            "x-residential": residential,
        }
        providers[classified_key] = classified
        classified_providers.append(classified_key)
        (residential_classified if residential else normal_classified).append(classified_key)
    cfg = base_config()
    if embed_classified:
        # Local pre-release runtime verification. The published HTTP form
        # above remains the production configuration.
        for source in sources:
            key = source["key"]
            if classification.get(key, {}).get("classified_payload"):
                entry = dict(providers[f"{key}-classified"])
                entry["type"] = "inline"
                entry["payload"] = classification[key]["classified_payload"]
                for field in ("url", "interval", "path"):
                    entry.pop(field, None)
                providers[f"{key}-classified"] = entry
    cfg["proxy-providers"] = providers
    cfg["proxy-groups"] = make_groups(classified_providers, normal_classified, residential_classified, classification)
    cfg["proxy-groups"].append({
        "name": "_后台订阅刷新",
        "type": "select",
        "hidden": True,
        "use": [s["key"] for s in sources],
        "exclude-filter": ".*",
    })
    cfg["rules"] = ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,🧭 节点总控"]
    return cfg


def valid_node(raw: object) -> bool:
    if not isinstance(raw, dict):
        return False
    if not raw.get("name") or not raw.get("server") or not raw.get("port") or not raw.get("type"):
        return False
    return not re.search(NOISE_PATTERN, clean_name(raw.get("name")), re.I)


def node_key(node: dict) -> str:
    selected = {k: node.get(k) for k in KEY_FIELDS if k in node}
    return hashlib.sha256(json.dumps(selected, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()[:20]


def rename_ref(value: object, node_map: dict[str, str], group_map: dict[str, str]) -> object:
    if not isinstance(value, str):
        return value
    if value in SPECIAL_REFS:
        return value
    return node_map.get(value, group_map.get(value, value))


def transform_source_groups(source: dict, raw_groups: object, node_map: dict[str, str], group_names: set[str]) -> list[dict]:
    if not isinstance(raw_groups, list):
        return []
    group_map = {name: f"{source['key']} | {name}" for name in group_names if name not in SPECIAL_REFS}
    result = []
    for raw in raw_groups:
        if not isinstance(raw, dict) or not raw.get("name"):
            continue
        item = dict(raw)
        original_name = str(item["name"])
        item["name"] = group_map.get(original_name, original_name)
        if isinstance(item.get("proxies"), list):
            item["proxies"] = [rename_ref(x, node_map, group_map) for x in item["proxies"]]
        item.pop("use", None)
        item.pop("filter", None)
        item.pop("exclude-filter", None)
        if isinstance(item.get("proxies"), list) and item["proxies"]:
            result.append(item)
    return result


def exact_names_filter(names: list[str]) -> str:
    return "^(?:" + "|".join(re.escape(name) for name in sorted(set(names))) + ")$"


def country_auto_name(code: str) -> str:
    return f"{country_label(code)} · 自动选择"


def residential_auto_name(code: str | None = None) -> str:
    return f"{country_label(code, True) if code else '🏠 住宅'} · 自动选择"


def make_groups(
    classified_providers: list[str],
    normal_classified: list[str],
    residential_classified: list[str],
    classification: dict[str, dict],
    country_pools: dict[tuple[bool, str], list[str]] | None = None,
) -> list[dict]:
    """Build stable groups where auto-selection is always first and category-scoped.

    When ``country_pools`` is supplied (keyed by ``(is_residential, code)``), each
    country group and its hidden ``· 自动选择`` url-test group reference that
    fixed pool list (or ``normal``/``res`` pools for 🏠 住宅). This keeps provider
    membership static across routine refreshes: refreshing a pool only changes
    node entries inside that file, never the group's provider topology.
    """
    non_empty_normal = [
        p for p in normal_classified
        if classification.get(p.removesuffix("-classified"), {}).get("country_codes")
    ]
    non_empty_res = [
        p for p in residential_classified
        if classification.get(p.removesuffix("-classified"), {}).get("country_codes")
    ]
    # country_codes in ``classification`` keys is per-source; build set of active codes.
    normal_code_set = {
        code
        for p in non_empty_normal
        for code in classification.get(p.removesuffix("-classified"), {}).get("country_codes", [])
    }
    res_code_set = {
        code
        for p in non_empty_res
        for code in classification.get(p.removesuffix("-classified"), {}).get("country_codes", [])
    }
    if country_pools is not None:
        normal_code_set |= {code for (is_r, code), pools in country_pools.items() if not is_r and pools}
        res_code_set |= {code for (is_r, code), pools in country_pools.items() if is_r and pools}

    country_codes = sort_country_codes(normal_code_set)
    residential_codes = sort_country_codes(res_code_set)

    # Each top-level auto-test points at the per-category auto-test groups, so
    # testing never expands into thousands of duplicate raw leaves at once.
    normal_auto_children = [country_auto_name(c) for c in country_codes]
    res_auto_children = [residential_auto_name(c) for c in residential_codes]
    master_top = ["🚀 自动选择", "🌍 全部节点"] + (["🏠 住宅"] if residential_codes or non_empty_res else []) + country_codes_labels(country_codes) + country_codes_labels(residential_codes, True)
    all_top = ["🚀 自动选择"] + (["🏠 住宅"] if residential_codes or non_empty_res else []) + country_codes_labels(country_codes) + country_codes_labels(residential_codes, True)
    groups = [
        {
            "name": "🧭 节点总控",
            "type": "select",
            "proxies": master_top,
        },
        {
            "name": "🚀 自动选择",
            "type": "url-test",
            "proxies": normal_auto_children,
            "url": TEST_URL,
            "interval": 300,
            "tolerance": 0,
            "expected-status": EXPECTED_STATUS,
            "empty-fallback": "REJECT",
        },
        {
            "name": "🌍 全部节点",
            "type": "select",
            "proxies": all_top,
            "use": list(dict.fromkeys(non_empty_normal + non_empty_res)),
            "empty-fallback": "REJECT",
        },
        {
            "name": residential_auto_name(),
            "type": "url-test",
            "hidden": True,
            "proxies": res_auto_children,
            "url": TEST_URL,
            "interval": 300,
            "tolerance": 0,
            "expected-status": EXPECTED_STATUS,
            "empty-fallback": "REJECT",
        },
        {
            "name": "🏠 住宅",
            "type": "select",
            "proxies": ([residential_auto_name(), *country_codes_labels(residential_codes, True)] if (residential_codes or non_empty_res) else ["🚀 自动选择"]),
            "use": non_empty_res if non_empty_res else [],
            "filter": r"^🏠 \[",
            "empty-fallback": "REJECT",
        },
    ]
    for residential, codes in [(False, country_codes), (True, residential_codes)]:
        for code in codes:
            if country_pools is not None and (residential, code) in country_pools:
                use = list(country_pools[(residential, code)])
            else:
                src_pools = non_empty_res if residential else non_empty_normal
                use = [
                    name for name in src_pools
                    if code in classification.get(name.removesuffix("-classified"), {}).get("country_codes", [])
                ]
            if not use:
                continue
            common = {
                "use": use,
                "url": TEST_URL,
                "interval": 300,
                "tolerance": 0,
                "expected-status": EXPECTED_STATUS,
                "empty-fallback": "REJECT",
                "filter": country_filter(code, residential),
            }
            auto_name = residential_auto_name(code) if residential else country_auto_name(code)
            groups.append({
                "name": auto_name,
                "type": "url-test",
                "hidden": True,
                **common,
            })
            groups.append({
                "name": country_label(code, residential),
                "type": "select",
                "proxies": [auto_name],
                "use": use,
                "filter": country_filter(code, residential),
                "empty-fallback": "REJECT",
            })
    present_names = {g["name"] for g in groups}
    auto_names = {country_auto_name(c) for c in BY_CODE} | {residential_auto_name(c) for c in BY_CODE}
    for g in groups:
        if g.get("name") in {"🧭 节点总控", "🚀 自动选择", "🌍 全部节点", residential_auto_name(), "🏠 住宅"}:
            g["proxies"] = [p for p in g["proxies"] if p not in auto_names or p in present_names]
    return groups


def country_codes_labels(codes: list[str], residential: bool = False) -> list[str]:
    return [country_label(c, residential) for c in codes]


def is_residential_labelled(name: str) -> bool:
    return bool(re.search(r"家宽|家寬|住宅", name))


def build_flattened(
    sources: list[dict],
    cache_dir: Path | None,
    fallbacks: dict[str, list[dict]] | None = None,
    geo: GeoClassifier | None = None,
    audit_results: dict[str, dict] | None = None,
    require_verified: bool = False,
    use_prefetched_cache: bool = False,
    preserved_payloads: dict[str, list[dict]] | None = None,
) -> tuple[dict, list[dict], dict[str, dict]]:
    fallbacks = fallbacks or {}
    preserved_payloads = preserved_payloads or {}
    nodes: list[dict] = []
    classified_nodes: dict[str, list[dict]] = defaultdict(list)
    status: list[dict] = []
    classification: dict[str, dict] = {}

    # Nodes labelled 住宅/家宽 from ordinary sources are unified into this
    # residential provider so they never pollute ordinary country pools.
    residential_house_key: str | None = None
    if audit_results is not None:
        residential_house_key = next(
            (s["key"] for s in sources if s["key"] == "46-vpn-gate" and is_residential(s)),
            next((s["key"] for s in sources if is_residential(s)), None),
        )

    deferred_residential: list[tuple[str, str, str, dict]] = []  # (origin_key, original, code, node)
    seen: set[str] = set()

    for source in sources:
        key_src = source["key"]
        res_source = is_residential(source)
        if use_prefetched_cache:
            document, fetch_status = load_source_from_disk(source, cache_dir, fallbacks.get(key_src))
        else:
            document, fetch_status = load_source(source, cache_dir, fallbacks.get(key_src))
        row = {
            "key": key_src,
            "url": source["url"],
            "aggregate_url": source.get("aggregate_url", ""),
            "nodes": 0,
            "candidate_nodes": 0,
            "skipped_invalid": 0,
            "skipped_dependencies": 0,
            "skipped_dead_exit": 0,
            "skipped_unverified": 0,
            "verified_exit_nodes": 0,
            "residential": res_source,
            "country_counts": {},
            "unresolved_without_country": 0,
            **fetch_status,
        }
        info = {
            "source": source, "residential": res_source,
            "name_codes": [], "country_codes": [], "by_code": {},
            "geo_names": [], "unresolved_names": [],
        }
        classification[key_src] = info
        if not fetch_status["ok"]:
            row["error"] = "; ".join(fetch_status.get("errors", []))[-1000:]
            status.append(row)
            continue

        seen.clear()  # dedup per source (same server may appear in multiple sources independently)
        all_doc_proxies = document.get("proxies", [])
        raw_nodes = [x for x in all_doc_proxies if valid_node(x)]
        row["candidate_nodes"] = len(raw_nodes)
        row["skipped_invalid"] = len(all_doc_proxies) - len(raw_nodes)
        candidate_names = {clean_name(x.get("name")) for x in raw_nodes}

        def _emit(node_base: dict, original: str, code: str, target_key: str, target_res: bool, key_hex: str | None = None) -> None:
            nonlocal seen
            final = classified_node_name(code, target_key, original, key_hex or node_key(node_base), target_res)
            used = {n["name"] for n in classified_nodes[target_key]}
            suffix = 2
            unique_final = final
            while unique_final in used:
                unique_final = f"{final} ({suffix})"
                suffix += 1
            nn = dict(node_base)
            nn["name"] = unique_final
            nodes.append(nn)
            classified_nodes[target_key].append(dict(nn))
            tinfo = classification[target_key]
            tinfo["country_codes"].append(code)
            tinfo["by_code"].setdefault(code, []).append(original)

        if audit_results is not None:
            if key_src in preserved_payloads:
                row["preserved_from_previous"] = True
                for nd in preserved_payloads[key_src]:
                    m = re.match(r"^(🏠 )?\[([A-Z]{2})\] ", nd.get("name", ""))
                    if m:
                        nodes.append(dict(nd))
                        classified_nodes[key_src].append(dict(nd))
                        info["country_codes"].append(m.group(2))
                        row["nodes"] += 1
            else:
                by_kh: dict[str, list[tuple[str, dict]]] = {}
                for raw in raw_nodes:
                    node = normalize_node(raw)
                    node.pop("dialer-proxy", None)
                    node.pop("proxy", None)
                    by_kh.setdefault(node_key(node), []).append((clean_name(raw.get("name")), node))
                for key_hex in sorted(by_kh):
                    original, node = by_kh[key_hex][0]
                    arow = audit_results.get(key_hex)
                    if not arow or not arow.get("alive"):
                        row["skipped_dead_exit" if arow is not None else "skipped_unverified"] += len(by_kh[key_hex])
                        continue
                    code = arow.get("country")
                    if arow.get("exit_ip") and geo is not None:
                        mm_cc = geo.lookup_ip(str(arow["exit_ip"]))
                        if mm_cc:
                            code = mm_cc
                    if code not in BY_CODE:
                        row["skipped_unverified"] += len(by_kh[key_hex])
                        continue
                    row["verified_exit_nodes"] += 1
                    if not res_source and is_residential_labelled(original) and residential_house_key and residential_house_key != key_src:
                        deferred_residential.append((key_src, original, code, dict(node, _kh=key_hex)))
                    else:
                        _emit(node, original, code, key_src, res_source, key_hex)
            row["nodes"] = len(classified_nodes[key_src])
            info["country_codes"] = sorted(set(info["country_codes"]))
            row["country_counts"] = {c: len(set(info["by_code"].get(c, []))) for c in info["country_codes"]}
            status.append(row)
            continue

        # Legacy name/hint/geo classification (kept for default callers & unit tests).
        if geo:
            geo.prepare({str(x.get("server", "")) for x in raw_nodes if not source_code(x, source)})
        for raw in raw_nodes:
            code = source_code(raw, source, geo)
            if not code or code not in BY_CODE:
                info["unresolved_names"].append(clean_name(raw.get("name")))
                continue
            info["country_codes"].append(code)
            if hint_code(source) or country_from_name(clean_name(raw.get("name"))):
                info["name_codes"].append(code)
            else:
                info["by_code"].setdefault(code, []).append(clean_name(raw.get("name")))
                info["geo_names"].append(clean_name(raw.get("name")))
        row["unresolved_without_country"] = len(info["unresolved_names"])
        for k2 in ("country_codes", "name_codes", "geo_names", "unresolved_names"):
            info[k2] = sorted(set(info[k2]))
        row["country_counts"] = {c: len(info["by_code"].get(c, [])) for c in info["country_codes"]}

        raw_groups = document.get("proxy-groups", [])
        group_names = {str(x.get("name")) for x in raw_groups if isinstance(x, dict) and x.get("name")}
        accepted_raw = []
        for raw in raw_nodes:
            if clean_name(raw.get("name")) in info["unresolved_names"]:
                continue
            refs = [raw.get("dialer-proxy"), raw.get("proxy")]
            missing = [x for x in refs if isinstance(x, str) and x not in SPECIAL_REFS and x not in candidate_names]
            if missing:
                row["skipped_dependencies"] += 1
                continue
            accepted_raw.append(raw)

        node_map: dict[str, str] = {}
        used_names: set[str] = set()
        for raw in accepted_raw:
            original = clean_name(raw.get("name"))
            node = normalize_node(raw)
            current_code = source_code(raw, source, geo)
            final = classified_node_name(current_code, key_src, original, node_key(node), res_source)
            suffix = 2
            unique_final = final
            while unique_final in used_names:
                unique_final = f"{final} ({suffix})"
                suffix += 1
            used_names.add(unique_final)
            node_map.setdefault(original, unique_final)
            node["name"] = unique_final
            for field in ("dialer-proxy", "proxy"):
                if field in node:
                    node[field] = rename_ref(node[field], node_map, {n: f"{key_src} | {n}" for n in group_names if n not in SPECIAL_REFS})
            if node_key(node) in seen:
                continue
            seen.add(node_key(node))
            nodes.append(node)
            classified_nodes[key_src].append(dict(node))
            row["nodes"] += 1
        status.append(row)

    # Emit deferred residential-labelled nodes from ordinary sources into the
    # designated residential provider (using their true origin key in the label).
    if deferred_residential and residential_house_key:
        used = {n["name"] for n in classified_nodes[residential_house_key]}
        for origin_key, original, code, node in deferred_residential:
            kh = node.pop("_kh", None) or node_key(node)
            final = classified_node_name(code, origin_key, original, kh, True)
            suffix = 2
            unique_final = final
            while unique_final in used:
                unique_final = f"{final} ({suffix})"
                suffix += 1
            used.add(unique_final)
            nn = dict(node)
            nn["name"] = unique_final
            nodes.append(nn)
            classified_nodes[residential_house_key].append(dict(nn))
            classification[residential_house_key]["by_code"].setdefault(code, []).append(original)
        for srow in status:
            if srow["key"] == residential_house_key:
                srow["nodes"] = len(classified_nodes[residential_house_key])
                srow["verified_exit_nodes"] = srow.get("verified_exit_nodes", 0) + len(deferred_residential)

    if audit_results is not None:
        for s in sources:
            k = s["key"]
            codes = {
                m.group(1)
                for nd in classified_nodes[k]
                if (m := re.match(r"^(?:🏠 )?\[([A-Z]{2})\] ", nd["name"]))
            }
            classification[k]["country_codes"] = sorted(codes)

    by_country: dict[tuple[str, bool], list[str]] = defaultdict(list)
    for nd in nodes:
        m = re.match(r"^(🏠 )?\[([A-Z]{2})\] ", nd["name"])
        if m:
            cc = m.group(2)
            is_res = bool(m.group(1))
            by_country[(cc, is_res)].append(nd["name"])
        else:
            # Legacy non-marker fallback
            for code in BY_CODE:
                if f"[{code}] " in nd["name"]:
                    is_res = nd["name"].startswith("🏠 ")
                    by_country[(code, is_res)].append(nd["name"])
                    break

    all_names = [n["name"] for n in nodes]
    normal_names = [n["name"] for n in nodes if not n["name"].startswith("🏠 ")]
    residential_names = [n["name"] for n in nodes if n["name"].startswith("🏠 ")]
    country_codes = sort_country_codes(code for code, residential in by_country if not residential)
    residential_codes = sort_country_codes(code for code, residential in by_country if residential)
    residential_auto = residential_auto_name()
    groups = []
    normal_auto_children = [country_auto_name(c) for c in country_codes if by_country.get((c, False))]
    res_auto_children = [residential_auto_name(c) for c in residential_codes if by_country.get((c, True))]
    res_labels = [country_label(c, True) for c in residential_codes if by_country.get((c, True))]
    n_labels = [country_label(c) for c in country_codes if by_country.get((c, False))]
    top_children = ["🚀 自动选择", "🌍 全部节点"] + (["🏠 住宅"] if res_labels else []) + n_labels + res_labels
    all_flat_children = ["🚀 自动选择"] + (["🏠 住宅"] if res_labels else []) + n_labels + res_labels
    all_auto_children = normal_auto_children + res_auto_children
    groups.extend([
        {"name": "🧭 节点总控", "type": "select", "proxies": top_children},
        {"name": "🚀 自动选择", "type": "url-test", "proxies": normal_auto_children or res_auto_children, "url": TEST_URL, "interval": 300, "tolerance": 0, "expected-status": EXPECTED_STATUS, "empty-fallback": "REJECT"},
        {"name": "🌍 全部节点", "type": "select", "proxies": [*all_flat_children, *all_names]},
        {"name": residential_auto, "type": "url-test", "hidden": True, "proxies": res_auto_children, "url": TEST_URL, "interval": 300, "tolerance": 0, "expected-status": EXPECTED_STATUS, "empty-fallback": "REJECT"},
        {"name": "🏠 住宅", "type": "select", "proxies": ([residential_auto, *res_labels] if res_labels else ["🚀 自动选择"]), "empty-fallback": "REJECT"},
    ])
    for residential, codes in [(False, country_codes), (True, residential_codes)]:
        for code in codes:
            if not by_country.get((code, residential)):
                continue
            auto_name = residential_auto_name(code) if residential else country_auto_name(code)
            pool = by_country[(code, residential)]
            groups.append({"name": auto_name, "type": "url-test", "hidden": True, "proxies": pool, "url": TEST_URL, "interval": 300, "tolerance": 0, "expected-status": EXPECTED_STATUS, "empty-fallback": "REJECT"})
            groups.append({"name": country_label(code, residential), "type": "select", "proxies": [auto_name, *pool]})
    cfg = base_config()
    cfg["proxies"] = nodes
    cfg["proxy-groups"] = groups
    cfg["rules"] = ["MATCH,🧭 节点总控"]
    cfg["classified-providers"] = {source["key"]: classified_nodes[source["key"]] for source in sources}
    for key, info in classification.items():
        info["country_codes"] = sorted({
            m.group(1)
            for nd in cfg["classified-providers"][key]
            if (m := re.match(r"^(?:🏠 )?\[([A-Z]{2})\] ", nd["name"]))
        })
    return cfg, status, classification


def collect_audit_candidates(
    sources: list[dict],
    cache_dir: Path | None,
    fallbacks: dict[str, list[dict]] | None = None,
) -> list[tuple[str, dict]]:
    """Collect deduplicated (node_key, normalized_node) across all sources for auditing."""
    fallbacks = fallbacks or {}
    unique: dict[str, dict] = {}
    for source in sources:
        document, fetch_status = load_source(source, cache_dir, fallbacks.get(source["key"]))
        if not fetch_status.get("ok"):
            continue
        for raw in document.get("proxies", []):
            if not valid_node(raw):
                continue
            node = normalize_node(raw)
            node.pop("dialer-proxy", None)
            node.pop("proxy", None)
            key = node_key(node)
            if key not in unique:
                unique[key] = node
    return list(unique.items())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sources", default="sources.json")
    parser.add_argument("--dynamic-output", default="flclash-aggregate.yaml")
    parser.add_argument("--static-output", default="output/flclash-aggregate.yaml")
    parser.add_argument("--status-output", default="output/flclash-aggregate-status.json")
    parser.add_argument("--cache-dir", default=".cache/flclash-sources")
    parser.add_argument("--fallbacks", default="fallbacks-flclash.json")
    parser.add_argument("--geoip-database", default="GeoLite2-Country.mmdb")
    parser.add_argument("--geo-cache", default=".cache/flclash-geo.json")
    parser.add_argument("--classified-base-url", default="https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/classified-providers")
    parser.add_argument("--min-nodes", type=int, default=200)
    parser.add_argument("--exit-audit-cache", default="exit-audit-cache.json")
    parser.add_argument("--audit-mihomo", default="", help="Optional mihomo binary path for live incremental exit audit")
    parser.add_argument("--audit-budget", type=int, default=0, help="Max new nodes to probe live in this build (0 = cache only)")
    parser.add_argument("--audit-workers", type=int, default=64)
    parser.add_argument("--require-verified", action="store_true")
    parser.add_argument("--skip-prefetch", action="store_true", help="Use already-cached source YAMLs without network prefetch")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    source_file = (root / args.sources).resolve()
    sources = json.loads(source_file.read_text(encoding="utf-8"))
    fallback_path = (root / args.fallbacks).resolve() if args.fallbacks else None
    fallbacks = json.loads(fallback_path.read_text(encoding="utf-8")) if fallback_path and fallback_path.exists() else {}
    cache_dir = (root / args.cache_dir).resolve() if args.cache_dir else None
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)

    geo = GeoClassifier((root / args.geoip_database).resolve(), (root / args.geo_cache).resolve())
    if not args.skip_prefetch:
        prefetch_sources(sources, cache_dir, fallbacks)
    audit_results = None
    if args.exit_audit_cache:
        audit_path = (root / args.exit_audit_cache).resolve()
        audit_results = {}
        if audit_path.exists():
            try:
                loaded = json.loads(audit_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    audit_results = {k: v for k, v in loaded.items() if isinstance(v, dict)}
            except Exception as exc:
                print(f"warning: failed to read audit cache {audit_path}: {exc}", file=sys.stderr)
        if args.audit_mihomo and args.audit_budget > 0:
            from exit_audit import ExitAuditor
            auditor = ExitAuditor(
                (root / args.audit_mihomo).resolve() if not Path(args.audit_mihomo).is_absolute() else Path(args.audit_mihomo),
                cache_file=audit_path,
                workers=args.audit_workers,
                cache_ttl=72 * 3600,
                negative_ttl=12 * 3600,
            )
            # Make sure in-memory cache reflects anything loaded from disk.
            auditor.cache = dict(audit_results)
            candidates = collect_audit_candidates(sources, cache_dir, fallbacks)
            auditor.audit(candidates, force=False, max_new=args.audit_budget)
            audit_results = auditor.cache
            auditor.save_cache()
    preserved_payloads: dict[str, list[dict]] = {}
    if audit_results is not None:
        for source in sources:
            key = source["key"]
            out_file = root / "classified-providers" / f"{key}.yaml"
            if out_file.exists():
                try:
                    old = parse_document(out_file.read_bytes())
                    if old.get("proxies"):
                        # Mark as candidate; only preserved if fresh verified result is empty.
                        preserved_payloads[key] = old["proxies"]
                except Exception:
                    pass

    def _run_flatten(preserved: dict[str, list[dict]]):
        return build_flattened(
            sources, cache_dir, fallbacks, geo,
            audit_results=audit_results,
            require_verified=args.require_verified,
            use_prefetched_cache=True,
            preserved_payloads=preserved,
        )

    try:
        # First pass without preservation to see which sources genuinely lack verified nodes.
        flattened, status, classification = _run_flatten({})
        empty_keys = {s["key"] for s in status if s.get("ok") and s.get("nodes", 0) == 0 and s["key"] in preserved_payloads}
        if empty_keys:
            keep_only = {k: v for k, v in preserved_payloads.items() if k in empty_keys}
            flattened, status, classification = _run_flatten(keep_only)
            print(f"preserved previous classified payloads for {len(empty_keys)} empty sources: {sorted(empty_keys)}", file=sys.stderr)
    finally:
        geo.close()
    classification_views = flattened.pop("classified-providers")
    for source in sources:
        key = source["key"]
        info = classification[key]
        info["classified_payload"] = classification_views[key]
        info["classified_url"] = f"{args.classified_base_url.rstrip('/')}/{key}.yaml"
        payload_nodes = classification_views[key]
        out_file = root / "classified-providers" / f"{key}.yaml"
        atomic_write(out_file, yaml.safe_dump({"proxies": payload_nodes}, allow_unicode=True, sort_keys=False))
    dynamic = build_dynamic(sources, fallbacks, classification)
    status_payload = {
        "generated_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "source_count": len(sources),
        "successful_sources": sum(1 for row in status if row.get("ok")),
        "failed_sources": sum(1 for row in status if not row.get("ok")),
        "primary_sources": sum(1 for row in status if row.get("fetch") == "primary"),
        "payload_fallback_sources": sum(1 for row in status if row.get("fetch") == "payload"),
        "cache_fallback_sources": sum(1 for row in status if row.get("fetch") == "cache"),
        "node_count": len(flattened.get("proxies", [])),
        "country_counts": {
            group["name"]: len(group.get("proxies", []))
            for group in flattened["proxy-groups"]
            if group.get("type") == "url-test" and group["name"] not in {"🚀 自动选择"}
        },
        "residential_countries": [group["name"] for group in flattened["proxy-groups"] if group["name"].startswith("🏠 ")],
        "unresolved_without_country": sum(row.get("unresolved_without_country", 0) for row in status),
        "sources": status,
    }
    atomic_write(root / args.status_output, json.dumps(status_payload, ensure_ascii=False, indent=2) + "\n")
    if len(flattened.get("proxies", [])) < args.min_nodes:
        raise SystemExit(f"refusing to replace outputs: only {len(flattened.get('proxies', []))} nodes, minimum is {args.min_nodes}")
    atomic_write(root / args.dynamic_output, yaml.safe_dump(dynamic, allow_unicode=True, sort_keys=False))
    atomic_write(root / args.static_output, yaml.safe_dump(flattened, allow_unicode=True, sort_keys=False))
    print(json.dumps(status_payload, ensure_ascii=False))


if __name__ == "__main__":
    main()

