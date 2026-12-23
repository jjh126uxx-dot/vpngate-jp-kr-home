#!/usr/bin/env python3
"""Build FlClash/Mihomo aggregation configs.

The dynamic output keeps one HTTP proxy-provider per source with a 24-hour
refresh interval. Original URL profiles remain intact and keep their own app
refresh settings. The flattened output is a portable snapshot for clients
that do not support providers.
"""
from __future__ import annotations

import argparse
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
    country_filter,
    country_from_name,
    country_label,
    hint_code,
    is_residential,
    sort_country_codes,
)

TEST_URL = "https://www.gstatic.com/generate_204"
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
    return hint_code(source) or country_from_name(clean_name(raw.get("name"))) or (geo.country(str(raw.get("server", ""))) if geo else "")


def marker(code: str) -> str:
    return f"[{code}] " if code else ""


def residential_prefix(source: dict) -> str:
    return "🏠 " if is_residential(source) else ""


def classified_base_url() -> str:
    return "https://raw.githubusercontent.com/jjh126uxx-dot/vpngate-jp-kr-home/main/classified-providers"


def fetch_bytes(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "FlClash-Aggregator/2.0"})
    with urlopen(request, timeout=45) as response:
        body = response.read()
        if len(body) < 32:
            raise ValueError(f"response too small: {len(body)} bytes")
        return body


def parse_document(body: bytes) -> dict:
    data = yaml.safe_load(body.decode("utf-8-sig", "replace"))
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


def make_groups(provider_names: list[str]) -> list[dict]:
    groups = [
        {
            "name": "🚀 自动选择",
            "type": "url-test",
            "use": provider_names,
            "url": TEST_URL,
            "interval": 300,
            "tolerance": 50,
            "exclude-filter": NOISE_PATTERN,
        },
        {
            "name": "🌍 全部节点",
            "type": "select",
            "proxies": ["🚀 自动选择"],
            "use": provider_names,
            "exclude-filter": NOISE_PATTERN,
        },
    ]
    country_names = []
    for label, pattern in COUNTRIES:
        country_names.append(label)
        groups.append({
            "name": label,
            "type": "url-test",
            "use": provider_names,
            "filter": pattern,
            "exclude-filter": NOISE_PATTERN,
            "url": TEST_URL,
            "interval": 300,
            "tolerance": 50,
        })
    groups.append({
        "name": "🌐 其他地区",
        "type": "url-test",
        "use": provider_names,
        "exclude-filter": f"(?:{NOISE_PATTERN})|(?:{'|'.join(p for _, p in COUNTRIES)})",
        "url": TEST_URL,
        "interval": 300,
        "tolerance": 50,
    })
    groups.insert(0, {
        "name": "🧭 节点总控",
        "type": "select",
        "proxies": ["🚀 自动选择", "🌍 全部节点", *country_names, "🌐 其他地区"],
    })
    return groups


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
            "health-check": {"enable": True, "url": TEST_URL, "interval": 300},
            "override": {"additional-prefix": f"{residential_prefix(source)}{key} | "},
        }
        if source.get("aggregate_filter"):
            entry["filter"] = source["aggregate_filter"]
        if fallbacks.get(key):
            entry["payload"] = fallbacks[key]
        providers[key] = entry
        classified_key = f"{key}-classified"
        classified = {
            "type": "http",
            "url": classification.get(key, {}).get("classified_url", f"{classified_base_url()}/{key}.yaml"),
            "interval": max(300, int(float(source.get("interval_seconds", 86400)))),
            "path": f"./providers/classified/{key}.yaml",
            "health-check": {"enable": True, "url": TEST_URL, "interval": 300},
        }
        payload = classification.get(key, {}).get("classified_payload")
        if payload:
            classified["payload"] = payload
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
    cfg["rules"] = ["GEOIP,CN,DIRECT", "MATCH,🧭 节点总控"]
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
) -> list[dict]:
    def providers_for_country(providers: list[str], code: str) -> list[str]:
        """Keep each country group scoped to sources that actually contain it."""
        return [
            name
            for name in providers
            if code in classification.get(name.removesuffix("-classified"), {}).get("country_codes", [])
        ]

    groups = [
        {"name": "🚀 自动选择", "type": "url-test", "use": normal_classified, "url": TEST_URL, "interval": 300, "tolerance": 50, "exclude-filter": NOISE_PATTERN},
        {"name": "🌍 全部节点", "type": "select", "proxies": ["🚀 自动选择", "🏠 住宅"], "use": classified_providers, "exclude-filter": NOISE_PATTERN},
    ]
    country_codes = sort_country_codes(code for source in classification.values() for code in source.get("country_codes", []))
    residential_codes = sorted({code for key, source in classification.items() if source.get("residential") for code in source.get("country_codes", [])}, key=lambda code: country_label(code, True))
    residential_auto = residential_auto_name()
    groups.extend([{
        "name": residential_auto,
        "type": "url-test",
        "hidden": True,
        "use": residential_classified,
        "url": TEST_URL,
        "interval": 300,
        "tolerance": 50,
        "exclude-filter": NOISE_PATTERN,
    }, {
        "name": "🏠 住宅",
        "type": "select",
        "use": residential_classified,
        "proxies": [residential_auto, *[country_label(code, True) for code in residential_codes]],
        "exclude-filter": NOISE_PATTERN,
    }])
    for residential, codes in [(False, country_codes), (True, residential_codes)]:
        for code in codes:
            use = providers_for_country(residential_classified if residential else normal_classified, code)
            if not use:
                continue
            common = {
                "use": use,
                "url": TEST_URL,
                "interval": 300,
                "tolerance": 50,
                "exclude-filter": NOISE_PATTERN,
                "filter": country_filter(code),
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
                "exclude-filter": NOISE_PATTERN,
                "filter": country_filter(code),
            })
    groups.insert(0, {
        "name": "🧭 节点总控",
        "type": "select",
        "proxies": ["🚀 自动选择", "🌍 全部节点", "🏠 住宅", *[country_label(code) for code in country_codes], *[country_label(code, True) for code in residential_codes]],
    })
    return groups


def build_flattened(
    sources: list[dict],
    cache_dir: Path | None,
    fallbacks: dict[str, list[dict]] | None = None,
    geo: GeoClassifier | None = None,
) -> tuple[dict, list[dict], dict[str, dict]]:
    fallbacks = fallbacks or {}
    nodes: list[dict] = []
    classified_nodes: dict[str, list[dict]] = defaultdict(list)
    status: list[dict] = []
    by_country: dict[tuple[str, bool], list[str]] = defaultdict(list)
    classification: dict[str, dict] = {}

    for source in sources:
        document, fetch_status = load_source(source, cache_dir, fallbacks.get(source["key"]))
        row = {
            "key": source["key"],
            "url": source["url"],
            "aggregate_url": source.get("aggregate_url", ""),
            "nodes": 0,
            "candidate_nodes": 0,
            "skipped_invalid": 0,
            "skipped_dependencies": 0,
            "residential": is_residential(source),
            "country_counts": {},
            "unresolved_without_country": 0,
            **fetch_status,
        }
        classification[source["key"]] = {"source": source, "residential": is_residential(source), "name_codes": [], "country_codes": [], "by_code": {}, "geo_names": [], "unresolved_names": []}
        if not fetch_status["ok"]:
            row["error"] = "; ".join(fetch_status["errors"])[-1000:]
            status.append(row)
            continue

        # Keep independently managed subscriptions independent. The same
        # proxy can occur in multiple sources without erasing a whole source.
        seen: set[str] = set()
        raw_nodes = [x for x in document.get("proxies", []) if valid_node(x)]
        if geo:
            geo.prepare({str(x.get("server", "")) for x in raw_nodes if not source_code(x, source)})
        info = classification[source["key"]]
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
        for key in ("country_codes", "name_codes"):
            info[key] = sorted(set(info[key]))
        for key in ("geo_names", "unresolved_names"):
            info[key] = sorted(set(info[key]))
        row["country_counts"] = {code: info["by_code"].get(code, []).__len__() for code in info["country_codes"]}
        row["candidate_nodes"] = len(raw_nodes)
        row["skipped_invalid"] = len(document.get("proxies", [])) - len(raw_nodes)
        raw_groups = document.get("proxy-groups", [])
        group_names = {str(x.get("name")) for x in raw_groups if isinstance(x, dict) and x.get("name")}
        candidate_names = {clean_name(x.get("name")) for x in raw_nodes}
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
            final = f"{residential_prefix(source)}{marker(current_code)}{source['key']} | {original}"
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
                    node[field] = rename_ref(node[field], node_map, {n: f"{source['key']} | {n}" for n in group_names if n not in SPECIAL_REFS})
            key = node_key(node)
            if key in seen:
                continue
            seen.add(key)
            nodes.append(node)
            classified_node = dict(node)
            classified_nodes[source["key"]].append(classified_node)
            by_country[(current_code, is_residential(source))].append(node["name"])
            row["nodes"] += 1

        status.append(row)

    all_names = [n["name"] for n in nodes]
    normal_names = [n["name"] for n in nodes if not n["name"].startswith("🏠 ")]
    residential_names = [n["name"] for n in nodes if n["name"].startswith("🏠 ")]
    country_codes = sort_country_codes(code for code, residential in by_country if not residential)
    residential_codes = sorted({code for code, residential in by_country if residential}, key=lambda code: country_label(code, True))
    residential_auto = residential_auto_name()
    groups = [
        {"name": "🧭 节点总控", "type": "select", "proxies": ["🚀 自动选择", "🌍 全部节点", "🏠 住宅", *[country_label(code) for code in country_codes], *[country_label(code, True) for code in residential_codes]]},
        {"name": "🚀 自动选择", "type": "url-test", "proxies": normal_names, "url": TEST_URL, "interval": 300, "tolerance": 50},
        {"name": "🌍 全部节点", "type": "select", "proxies": ["🚀 自动选择", "🏠 住宅", *all_names]},
        {"name": residential_auto, "type": "url-test", "hidden": True, "proxies": residential_names, "url": TEST_URL, "interval": 300, "tolerance": 50},
        {"name": "🏠 住宅", "type": "select", "proxies": [residential_auto, *[country_label(code, True) for code in residential_codes], *residential_names]},
    ]
    for residential, codes in [(False, country_codes), (True, residential_codes)]:
        for code in codes:
            auto_name = residential_auto_name(code) if residential else country_auto_name(code)
            groups.append({"name": auto_name, "type": "url-test", "hidden": True, "proxies": by_country[(code, residential)], "url": TEST_URL, "interval": 300, "tolerance": 50})
            groups.append({"name": country_label(code, residential), "type": "select", "proxies": [auto_name, *by_country[(code, residential)]]})
    cfg = base_config()
    cfg["proxies"] = nodes
    cfg["proxy-groups"] = groups
    cfg["rules"] = ["GEOIP,CN,DIRECT", "MATCH,🧭 节点总控"]
    cfg["classified-providers"] = {source["key"]: classified_nodes[source["key"]] for source in sources}
    for key, source in classification.items():
        source["country_codes"] = sorted({
            match.group(1)
            for node in cfg["classified-providers"][key]
            if (match := re.match(r"^(?:🏠 )?\[([A-Z]{2})\] ", node["name"]))
        })
    return cfg, status, classification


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
    try:
        flattened, status, classification = build_flattened(sources, cache_dir, fallbacks, geo)
    finally:
        geo.close()
    classification_views = flattened.pop("classified-providers")
    for source in sources:
        key = source["key"]
        info = classification[key]
        info["classified_payload"] = classification_views[key]
        if key not in fallbacks:
            info["classified_url"] = f"{args.classified_base_url.rstrip('/')}/{key}.yaml"
        document = {"proxies": classification_views[key]}
        atomic_write(root / "classified-providers" / f"{key}.yaml", yaml.safe_dump(document, allow_unicode=True, sort_keys=False))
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

