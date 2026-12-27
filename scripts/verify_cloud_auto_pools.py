#!/usr/bin/env python3
"""Verify every concrete automatic-pool member against its exact evidence.

Run this gate on the generation being published, before any network mutation.
A country name, a GeoIP label, or an old single lucky observation is not
sufficient automatic-routing evidence. Empty pools are handled separately by
the layout builder and fail closed with REJECT; manual nodes stay untouched.
"""
from __future__ import annotations

import argparse
import json
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

import build_cloud_aggregate as bca
from exit_consensus import dynamic_exit_ip
from geo_classify import BY_CODE, country_label


KNOWN_DYNAMIC_EXIT_KEYS = {"cceae2d5456d6ee4dd81"}


def audit_auto_pools(
    doc: dict[str, Any], rows: dict[str, dict], *, now: float | None = None
) -> dict[str, Any]:
    countries = {country_label(cc, False): cc for cc in BY_CODE}
    countries.update({country_label(cc, True): cc for cc in BY_CODE})
    residential_countries = {country_label(cc, True): cc for cc in BY_CODE}
    providers = doc.get("proxy-providers") or {}
    groups: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    members_checked = 0
    for group in doc.get("proxy-groups") or []:
        name = str(group.get("name") or "")
        base_name = name.removesuffix(" · 自动选择")
        expected = "GLOBAL" if name == "🚀 自动选择" else (
            "RESIDENTIAL" if name == "🏠 住宅 · 自动选择" else countries.get(base_name, "")
        )
        is_residential_group = base_name in residential_countries or expected == "RESIDENTIAL"
        if not expected or group.get("type") != "url-test":
            continue
        pattern = re.compile(group["filter"]) if group.get("filter") else None
        count = 0
        for provider_name in group.get("use") or []:
            provider = providers.get(provider_name)
            if not isinstance(provider, dict):
                errors.append({"group": name, "provider": provider_name, "reason": "missing_provider"})
                continue
            provider_nodes = provider.get("payload")
            if provider_nodes is None:
                if provider.get("type") == "http":
                    raise AssertionError(f"provider {provider_name} has no fetched payload")
                provider_nodes = []
            for node in provider_nodes:
                if pattern is not None and not pattern.search(str(node.get("name") or "")):
                    continue
                count += 1
                members_checked += 1
                key = bca.build.node_key(bca.clean_base_node(node))
                row = rows.get(key) or {}
                actual = bca.verified_auto_country(row, now=now)
                exit_ip = str(row.get("exit_ip") or "")
                if key in KNOWN_DYNAMIC_EXIT_KEYS or dynamic_exit_ip(exit_ip) or not actual:
                    errors.append({
                        "group": name, "node": node.get("name"), "key": key,
                        "exit_ip": exit_ip, "actual": actual,
                        "reason": "unverified_or_dynamic",
                    })
                elif expected not in {"GLOBAL", "RESIDENTIAL"} and actual != expected:
                    errors.append({
                        "group": name, "node": node.get("name"), "key": key,
                        "exit_ip": exit_ip, "actual": actual,
                        "expected": expected, "reason": "wrong_country",
                    })
                elif expected == "GLOBAL" and str(node.get("name") or "").startswith("🏠 "):
                    errors.append({
                        "group": name, "node": node.get("name"), "key": key,
                        "reason": "residential_in_global_auto_pool",
                    })
        groups.append({"group": name, "expected": expected, "count": count})
    return {
        "passed": bool(groups) and not errors,
        "checked_at": time.time() if now is None else now,
        "groups_checked": len(groups),
        "members_checked": members_checked,
        "groups": groups,
        "errors": errors,
        "error_groups": dict(Counter(x["group"] for x in errors if x.get("group"))),
    }


def load_and_verify(yaml_path: Path, evidence_path: Path, *, now: float | None = None) -> dict[str, Any]:
    doc = yaml.load(
        yaml_path.read_text(encoding="utf-8"),
        Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader),
    ) or {}
    if not (doc.get("proxies") or []):
        from remote_cloud_release import load_remote_provider_documents

        payloads = load_remote_provider_documents(yaml_path, doc)
        for name, document in payloads.items():
            doc["proxy-providers"][name]["payload"] = document["proxies"]
    rows = json.loads(evidence_path.read_text(encoding="utf-8"))
    return audit_auto_pools(doc, rows, now=now)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("cloud_yaml", type=Path)
    parser.add_argument("evidence_json", type=Path)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--provider-dir", type=Path, default=None,
                        help="Actual fetched provider YAMLs for a remote shell")
    args = parser.parse_args()
    if args.provider_dir:
        doc = yaml.load(args.cloud_yaml.read_text(encoding="utf-8"),
                        Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) or {}
        for name, provider in (doc.get("proxy-providers") or {}).items():
            provider_doc = yaml.load((args.provider_dir / f"{name}.yaml").read_text(encoding="utf-8"),
                                     Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
            provider["payload"] = provider_doc["proxies"]
        report = audit_auto_pools(doc, json.loads(args.evidence_json.read_text(encoding="utf-8")))
    else:
        report = load_and_verify(args.cloud_yaml, args.evidence_json)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(text)
    if not report["passed"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
