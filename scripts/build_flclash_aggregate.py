#!/usr/bin/env python3
"""Build FlClash/Mihomo aggregation configs.

The dynamic output keeps one proxy-provider per source. In FlClash, provider URLs
that already exist as URL profiles are resolved to the app's local profile files,
so the original 24-hour profile refresh remains authoritative. The flattened
output is a portable snapshot for clients that do not support providers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.request import Request, urlopen

import yaml

TEST_URL = "https://www.gstatic.com/generate_204"
NOISE_PATTERN = r"流量|剩余|过期|到期|有效期|官网|订阅|套餐|机场|公告|说明|traffic|expire|expiration|website|subscribe|subscription|quota"
COUNTRIES = [
    ("🇭🇰 香港", r"香港|Hong[ _-]?Kong|🇭🇰|(^|[^A-Za-z])HK([^A-Za-z]|$)"),
    ("🇹🇼 台湾", r"台湾|Taiwan|🇹🇼|(^|[^A-Za-z])TW([^A-Za-z]|$)"),
    ("🇯🇵 日本", r"日本|Japan|🇯🇵|(^|[^A-Za-z])JP([^A-Za-z]|$)"),
    ("🇸🇬 新加坡", r"新加坡|Singapore|🇸🇬|(^|[^A-Za-z])SG([^A-Za-z]|$)"),
    ("🇰🇷 韩国", r"韩国|South[ _-]?Korea|Korea|🇰🇷|(^|[^A-Za-z])KR([^A-Za-z]|$)"),
    ("🇺🇸 美国", r"美国|United[ _-]?States|USA|🇺🇸|(^|[^A-Za-z])US([^A-Za-z]|$)"),
    ("🇬🇧 英国", r"英国|United[ _-]?Kingdom|🇬🇧|(^|[^A-Za-z])UK([^A-Za-z]|$)|(^|[^A-Za-z])GB([^A-Za-z]|$)"),
    ("🇩🇪 德国", r"德国|Germany|🇩🇪|(^|[^A-Za-z])DE([^A-Za-z]|$)"),
    ("🇫🇷 法国", r"法国|France|🇫🇷|(^|[^A-Za-z])FR([^A-Za-z]|$)"),
    ("🇳🇱 荷兰", r"荷兰|Netherlands|🇳🇱|(^|[^A-Za-z])NL([^A-Za-z]|$)"),
    ("🇨🇦 加拿大", r"加拿大|Canada|🇨🇦|(^|[^A-Za-z])CA([^A-Za-z]|$)"),
    ("🇦🇺 澳大利亚", r"澳大利亚|Australia|🇦🇺|(^|[^A-Za-z])AU([^A-Za-z]|$)"),
    ("🇷🇺 俄罗斯", r"俄罗斯|Russia|🇷🇺|(^|[^A-Za-z])RU([^A-Za-z]|$)"),
    ("🇮🇳 印度", r"印度|India|🇮🇳|(^|[^A-Za-z])IN([^A-Za-z]|$)"),
    ("🇻🇳 越南", r"越南|Vietnam|🇻🇳|(^|[^A-Za-z])VN([^A-Za-z]|$)"),
    ("🇹🇭 泰国", r"泰国|Thailand|🇹🇭|(^|[^A-Za-z])TH([^A-Za-z]|$)"),
    ("🇲🇾 马来西亚", r"马来西亚|Malaysia|🇲🇾|(^|[^A-Za-z])MY([^A-Za-z]|$)"),
    ("🇵🇭 菲律宾", r"菲律宾|Philippines|🇵🇭|(^|[^A-Za-z])PH([^A-Za-z]|$)"),
    ("🇮🇩 印尼", r"印度尼西亚|Indonesia|🇮🇩|(^|[^A-Za-z])ID([^A-Za-z]|$)"),
    ("🇮🇱 以色列", r"以色列|Israel|🇮🇱|(^|[^A-Za-z])IL([^A-Za-z]|$)"),
    ("🇹🇷 土耳其", r"土耳其|Turkey|🇹🇷|(^|[^A-Za-z])TR([^A-Za-z]|$)"),
    ("🇸🇪 瑞典", r"瑞典|Sweden|🇸🇪|(^|[^A-Za-z])SE([^A-Za-z]|$)"),
    ("🇨🇭 瑞士", r"瑞士|Switzerland|🇨🇭|(^|[^A-Za-z])CH([^A-Za-z]|$)"),
    ("🇮🇹 意大利", r"意大利|Italy|🇮🇹|(^|[^A-Za-z])IT([^A-Za-z]|$)"),
    ("🇪🇸 西班牙", r"西班牙|Spain|🇪🇸|(^|[^A-Za-z])ES([^A-Za-z]|$)"),
    ("🇵🇱 波兰", r"波兰|Poland|🇵🇱|(^|[^A-Za-z])PL([^A-Za-z]|$)"),
    ("🇦🇹 奥地利", r"奥地利|Austria|🇦🇹|(^|[^A-Za-z])AT([^A-Za-z]|$)"),
    ("🇧🇪 比利时", r"比利时|Belgium|🇧🇪|(^|[^A-Za-z])BE([^A-Za-z]|$)"),
    ("🇨🇿 捷克", r"捷克|Czech|🇨🇿|(^|[^A-Za-z])CZ([^A-Za-z]|$)"),
    ("🇫🇮 芬兰", r"芬兰|Finland|🇫🇮|(^|[^A-Za-z])FI([^A-Za-z]|$)"),
    ("🇺🇦 乌克兰", r"乌克兰|Ukraine|🇺🇦|(^|[^A-Za-z])UA([^A-Za-z]|$)"),
    ("🇭🇷 克罗地亚", r"克罗地亚|Croatia|🇭🇷|(^|[^A-Za-z])HR([^A-Za-z]|$)"),
    ("🇱🇹 立陶宛", r"立陶宛|Lithuania|🇱🇹|(^|[^A-Za-z])LT([^A-Za-z]|$)"),
]
SPECIAL_REFS = {"DIRECT", "REJECT", "PASS", "GLOBAL", "COMPATIBILITY"}
KEY_FIELDS = ("server", "port", "type", "uuid", "password", "cipher", "tls", "sni", "servername", "network", "path", "host", "ws-opts", "grpc-opts", "alpn", "client-fingerprint", "flow", "plugin", "plugin-opts", "transport", "obfs", "obfs-host", "up", "down", "skip-cert-verify")


def clean_name(value: object) -> str:
    value = re.sub(r"\s+", " ", str(value or "").strip())
    return value[:180] or "node"


def country_group(name: str, hint: str = "") -> str:
    haystack = f"{hint} | {name}" if hint else name
    for label, pattern in COUNTRIES:
        if re.search(pattern, haystack, re.I):
            return label
    return "🌐 其他地区"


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
    # Keep the original URL in dynamic FlClash output so existing URL profiles
    # are resolved to their local cached files and keep their own update cycle.
    return source["url"]


def provider_prefix(source: dict) -> str:
    hint = source.get("country_hint")
    return f"{source['key']} | {hint} | " if hint else f"{source['key']} | "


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


def build_dynamic(sources: list[dict], fallbacks: dict[str, list[dict]] | None = None) -> dict:
    fallbacks = fallbacks or {}
    providers = {}
    for source in sources:
        entry = {
            "type": "http",
            "url": provider_url(source),
            "interval": max(300, int(float(source.get("interval_seconds", 86400)))),
            "path": f"./providers/{source['key']}.yaml",
            "health-check": {"enable": True, "url": TEST_URL, "interval": 300},
            "override": {"additional-prefix": provider_prefix(source)},
        }
        if source.get("aggregate_filter"):
            entry["filter"] = source["aggregate_filter"]
        if fallbacks.get(source["key"]):
            entry["payload"] = fallbacks[source["key"]]
        providers[source["key"]] = entry
    cfg = base_config()
    cfg["proxy-providers"] = providers
    cfg["proxy-groups"] = make_groups(list(providers))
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


def build_flattened(sources: list[dict], cache_dir: Path | None, fallbacks: dict[str, list[dict]] | None = None) -> tuple[dict, list[dict]]:
    fallbacks = fallbacks or {}
    nodes: list[dict] = []
    status: list[dict] = []
    seen: set[str] = set()
    by_country: dict[str, list[str]] = defaultdict(list)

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
            **fetch_status,
        }
        if not fetch_status["ok"]:
            row["error"] = "; ".join(fetch_status["errors"])[-1000:]
            status.append(row)
            continue

        raw_nodes = [x for x in document.get("proxies", []) if valid_node(x)]
        row["candidate_nodes"] = len(raw_nodes)
        row["skipped_invalid"] = len(document.get("proxies", [])) - len(raw_nodes)
        raw_groups = document.get("proxy-groups", [])
        group_names = {str(x.get("name")) for x in raw_groups if isinstance(x, dict) and x.get("name")}
        candidate_names = {clean_name(x.get("name")) for x in raw_nodes}
        accepted_raw = []
        for raw in raw_nodes:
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
            final = f"{source['key']} | {original}"
            if final in used_names:
                suffix = 2
                while f"{final} ({suffix})" in used_names:
                    suffix += 1
                final = f"{final} ({suffix})"
            used_names.add(final)
            node_map.setdefault(original, final)

        for raw in accepted_raw:
            original = clean_name(raw.get("name"))
            node = dict(raw)
            node["name"] = node_map[original]
            for field in ("dialer-proxy", "proxy"):
                if field in node:
                    node[field] = rename_ref(node[field], node_map, {n: f"{source['key']} | {n}" for n in group_names if n not in SPECIAL_REFS})
            key = node_key(node)
            if key in seen:
                continue
            seen.add(key)
            nodes.append(node)
            by_country[country_group(node["name"], source.get("country_hint", ""))].append(node["name"])
            row["nodes"] += 1

        status.append(row)

    all_names = [n["name"] for n in nodes]
    groups = [
        {"name": "🧭 节点总控", "type": "select", "proxies": ["🚀 自动选择", "🌍 全部节点", *[x[0] for x in COUNTRIES], "🌐 其他地区"]},
        {"name": "🚀 自动选择", "type": "url-test", "proxies": all_names, "url": TEST_URL, "interval": 300, "tolerance": 50, "exclude-filter": NOISE_PATTERN},
        {"name": "🌍 全部节点", "type": "select", "proxies": ["🚀 自动选择", *all_names]},
    ]
    for label, _ in COUNTRIES:
        groups.append({"name": label, "type": "url-test", "proxies": by_country.get(label, []), "url": TEST_URL, "interval": 300, "tolerance": 50})
    groups.append({"name": "🌐 其他地区", "type": "url-test", "proxies": by_country.get("🌐 其他地区", []), "url": TEST_URL, "interval": 300, "tolerance": 50})
    cfg = base_config()
    cfg["proxies"] = nodes
    cfg["proxy-groups"] = groups
    cfg["rules"] = ["GEOIP,CN,DIRECT", "MATCH,🧭 节点总控"]
    return cfg, status


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sources", default="sources.json")
    parser.add_argument("--dynamic-output", default="flclash-aggregate.yaml")
    parser.add_argument("--static-output", default="output/flclash-aggregate.yaml")
    parser.add_argument("--status-output", default="output/flclash-aggregate-status.json")
    parser.add_argument("--cache-dir", default=".cache/flclash-sources")
    parser.add_argument("--fallbacks", default="fallbacks-flclash.json")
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

    dynamic = build_dynamic(sources, fallbacks)
    flattened, status = build_flattened(sources, cache_dir, fallbacks)
    status_payload = {
        "generated_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "source_count": len(sources),
        "successful_sources": sum(1 for row in status if row.get("ok")),
        "failed_sources": sum(1 for row in status if not row.get("ok")),
        "primary_sources": sum(1 for row in status if row.get("fetch") == "primary"),
        "payload_fallback_sources": sum(1 for row in status if row.get("fetch") == "payload"),
        "cache_fallback_sources": sum(1 for row in status if row.get("fetch") == "cache"),
        "node_count": len(flattened.get("proxies", [])),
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

