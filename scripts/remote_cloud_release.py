#!/usr/bin/env python3
"""Keep the three public shell URLs stable while node pools refresh over RAW.

jsDelivr branch responses can remain on independent edge caches for hours.
The shell is small and stable; every concrete node lives in a same-generation
RAW provider.  No original pool is merged or reordered.  Extra providers cover
nodes which were not in an automatic/country provider in the inline release.
"""
from __future__ import annotations

import copy
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from geo_classify import BY_CODE, country_label
from build_cloud_aggregate import (
    HEALTH_CHECK_INTERVAL,
    INTERVAL,
    TEST_URL,
)


PROVIDER_BASE_URL = (
    "https://raw.githubusercontent.com/jjh126uxx-dot/"
    "vpngate-jp-kr-home/main/providers"
)
REMOTE_PROVIDER_INTERVAL = 3600
REST_PROVIDER = "pool_all_rest"
RESIDENTIAL_REST_PROVIDER = "pool_res_extra"


def _countries() -> dict[str, str]:
    labels = {country_label(code, False): code for code in BY_CODE}
    labels.update({country_label(code, True): code for code in BY_CODE})
    return labels


def _filter_for(code: str, residential: bool) -> str:
    return "^" + re.escape(("🏠 " if residential else "") + f"[{code}] ")


def _classified_residential_names(full_doc: dict[str, Any]) -> set[str]:
    labels = {country_label(code, True) for code in BY_CODE}
    result: set[str] = set()
    for group in full_doc.get("proxy-groups") or []:
        if group.get("name") in labels:
            result.update((group.get("proxies") or [])[1:])
    return result


def _member_names(group: dict, payloads: dict[str, dict]) -> list[str]:
    pattern = re.compile(group["filter"]) if group.get("filter") else None
    result: list[str] = []
    seen: set[str] = set()
    for provider_name in group.get("use") or []:
        provider = payloads.get(provider_name) or {}
        for node in provider.get("proxies") or []:
            name = str(node.get("name") or "")
            if name in seen or (pattern is not None and not pattern.search(name)):
                continue
            seen.add(name)
            result.append(name)
    return result


def remote_provider_documents(
    full_doc: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, dict]]:
    """Convert a validated inline generation without changing any pool boundary.

    The original automatic groups keep their exact `use` and `filter`.  Manual
    country selectors expose the same concrete nodes through those same pools.
    `pool_all_rest` and `pool_res_extra` only cover otherwise unowned nodes;
    neither can add a member to an existing automatic pool.
    """
    payloads: dict[str, dict] = {}
    for name, provider in (full_doc.get("proxy-providers") or {}).items():
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise AssertionError(f"unsafe provider name: {name}")
        payloads[name] = {"proxies": copy.deepcopy(provider.get("payload") or [])}

    by_name = {node["name"]: node for node in full_doc.get("proxies") or []}
    owned = {
        node["name"]
        for document in payloads.values()
        for node in document["proxies"]
    }
    unowned = [name for name in by_name if name not in owned]
    # Fill only the *manual* country pools.  Existing url-test use/filter are
    # immutable, so adding these providers cannot widen automatic routing.
    source_groups_for_fill = {g["name"]: g for g in full_doc.get("proxy-groups") or []}
    countries_for_fill = _countries()
    for label, code in countries_for_fill.items():
        group = source_groups_for_fill.get(label)
        if not group:
            continue
        for name in (group.get("proxies") or [])[1:]:
            if name not in owned:
                owned.add(name)
                provider_name = f"pool_manual_{code}_{'res' if label.startswith('🏠 ') else 'std'}"
                document = payloads.setdefault(provider_name, {"proxies": []})
                document["proxies"].append(copy.deepcopy(by_name[name]))
    residential_rest = [name for name in unowned if name.startswith("🏠 ")]
    if residential_rest:
        payloads[RESIDENTIAL_REST_PROVIDER] = {
            "proxies": [copy.deepcopy(by_name[name]) for name in residential_rest]
        }
    rest = [name for name in unowned if not name.startswith("🏠 ")]
    if rest:
        payloads[REST_PROVIDER] = {
            "proxies": [copy.deepcopy(by_name[name]) for name in rest]
        }

    shell = copy.deepcopy(full_doc)
    shell["proxies"] = []
    shell["proxy-providers"] = {}
    source_providers = full_doc.get("proxy-providers") or {}
    for name in payloads:
        source = source_providers.get(name) or payloads[name]
        health_check = copy.deepcopy(source.get("health-check") or {
            "enable": False,
            "url": TEST_URL,
            "expected-status": "204",
            "interval": 0,
            "timeout": 5000,
            "lazy": True,
        })
        health_check["lazy"] = False
        # Preserve the deliberate automatic/manual boundary from the builder.
        # A blanket disable here would silently remove stale-node failover.
        shell["proxy-providers"][name] = {
            "type": "http",
            "url": f"{PROVIDER_BASE_URL}/{name}.yaml",
            "interval": REMOTE_PROVIDER_INTERVAL,
            "proxy": "DIRECT",
            "health-check": health_check,
        }

    source_groups = {group["name"]: group for group in full_doc["proxy-groups"]}
    group_names = set(source_groups)
    countries = _countries()
    for group in shell["proxy-groups"]:
        name = group["name"]
        original = source_groups[name]
        if name == "🌍 全部节点":
            # Keep automatic/category entries in the UI, while every concrete
            # node is supplied by the complete set of disjoint remote pools.
            group["proxies"] = [
                item for item in original.get("proxies") or [] if item in group_names
            ]
            group["use"] = list(payloads)
            continue
        code = countries.get(name)
        if not code:
            # Master, residential parent, and all automatic groups stay exact.
            continue
        residential = name.startswith("🏠 ")
        auto_name = original["proxies"][0]
        auto = source_groups[auto_name]
        group["proxies"] = [auto_name]
        # The automatic pool is intentionally narrower than the visible
        # country pool.  Attach every original manual provider as well as the
        # auto providers; filters keep each country disjoint.
        if auto.get("type") == "url-test":
            group["use"] = list(auto.get("use") or [])
        else:
            group["use"] = []
        if residential:
            candidates = ["pool_res_auto", "pool_res", RESIDENTIAL_REST_PROVIDER]
        else:
            candidates = ["pool_top", f"pool_auto_{code}", f"pool_{code}", REST_PROVIDER]
        group["use"].extend(item for item in candidates if item in payloads and item not in group["use"])
        manual_provider = f"pool_manual_{code}_{'res' if residential else 'std'}"
        if manual_provider in payloads:
            group["use"].append(manual_provider)
        group["filter"] = _filter_for(code, residential)
    return shell, payloads


def validate_remote_cloud_layout(
    shell: dict[str, Any], payloads: dict[str, dict]
) -> dict[str, Any]:
    """Validate a fetched shell and its *actual* fetched provider documents."""
    assert shell.get("proxies") == [], "remote shell must not hide inline nodes"
    providers = shell.get("proxy-providers") or {}
    assert providers and set(providers) == set(payloads), "provider set mismatch"
    all_nodes: list[dict] = []
    for name, provider in providers.items():
        assert provider.get("type") == "http"
        assert provider.get("proxy") == "DIRECT"
        assert int(provider.get("interval") or 0) >= 300
        assert provider.get("url") == f"{PROVIDER_BASE_URL}/{name}.yaml"
        assert "payload" not in provider, "runtime payload must not be serialized in shell"
        health_check = provider.get("health-check") or {}
        automatic_provider = name == "pool_top" or name.startswith("pool_auto_") or name == "pool_res_auto"
        assert health_check.get("enable") is automatic_provider
        assert int(health_check.get("interval") or 0) == (HEALTH_CHECK_INTERVAL if automatic_provider else 0)
        assert health_check.get("url") == TEST_URL
        assert health_check.get("expected-status") == "204"
        document = payloads[name]
        assert set(document) == {"proxies"}, f"unexpected fields in provider {name}"
        assert isinstance(document["proxies"], list) and document["proxies"]
        all_nodes.extend(document["proxies"])
    names = [str(node.get("name") or "") for node in all_nodes]
    assert all(names) and len(names) == len(set(names)), "duplicate/unnamed remote node"

    groups = {group["name"]: group for group in shell.get("proxy-groups") or []}
    assert len(groups) == len(shell.get("proxy-groups") or [])
    countries = _countries()
    auto_names = {
        group["proxies"][0]
        for label, group in groups.items()
        if label in countries and group.get("proxies")
    }
    for name, auto_name in ((name, groups[name]["proxies"][0]) for name in countries if name in groups):
        group = groups[name]
        auto = groups[auto_name]
        code = countries[name]
        residential = name.startswith("🏠 ")
        prefix = ("🏠 " if residential else "") + f"[{code}] "
        assert group["type"] == "select" and group["proxies"] == [auto_name]
        assert group.get("filter") == _filter_for(code, residential)
        actual = _member_names(group, payloads)
        assert actual and len(actual) == len(set(actual)), f"empty/duplicate country selector {name}"
        expected = {node["name"] for node in all_nodes if node["name"].startswith(prefix)}
        assert set(actual) == expected, f"country selector membership mismatch: {name}"
        if auto.get("type") == "url-test":
            expected_use = list(auto.get("use") or [])
            candidates = (["pool_res_auto", "pool_res", RESIDENTIAL_REST_PROVIDER]
                          if residential else
                          ["pool_top", f"pool_auto_{code}", f"pool_{code}", REST_PROVIDER])
            expected_use.extend(item for item in candidates if item in payloads and item not in expected_use)
            manual_provider = f"pool_manual_{code}_{'res' if residential else 'std'}"
            if manual_provider in payloads:
                expected_use.append(manual_provider)
            assert group.get("use") == expected_use, f"manual/auto pool boundary changed: {name}"
            assert auto.get("tolerance") == 0 and not auto.get("fixed")
            assert auto.get("empty-fallback") == "REJECT"
            assert int(auto.get("interval") or 0) == INTERVAL
            assert not auto.get("proxies")
            assert auto.get("url") == TEST_URL
        else:
            assert auto.get("proxies") == ["REJECT"] or auto.get("proxies")
    for auto_name in auto_names:
        auto = groups[auto_name]
        if auto.get("type") == "url-test":
            assert auto.get("use"), f"empty automatic provider list: {auto_name}"
            assert _member_names(auto, payloads), f"empty fetched automatic pool: {auto_name}"
    top = groups["🚀 自动选择"]
    assert top.get("type") == "url-test" and top.get("use") == ["pool_top"]
    assert top.get("tolerance") == 0 and not top.get("fixed")
    assert top.get("empty-fallback") == "REJECT"
    all_group = groups["🌍 全部节点"]
    assert all_group.get("use") == list(providers)
    assert all_group.get("proxies", [None])[0] == "🚀 自动选择"
    master = groups["🧭 节点总控"]
    assert master["proxies"][:3] == ["🚀 自动选择", "🌍 全部节点", "🏠 住宅"]
    # Unclassified residential nodes stay in ALL/rest, never in an ordinary
    # country or an automatic global pool merely to satisfy a non-empty file.
    for node in payloads.get(REST_PROVIDER, {}).get("proxies", []):
        assert not str(node.get("name") or "").startswith("🏠 ")
    for group in shell["proxy-groups"]:
        for provider_name in group.get("use") or []:
            assert provider_name in providers
        if group.get("type") == "url-test":
            assert group.get("lazy") is False, f"automatic group must actively refresh: {group['name']}"
            assert group.get("url") == TEST_URL
            assert group.get("expected-status") == "204"
    return {
        "total_inline_nodes": len(all_nodes),
        "shell_inline_nodes": 0,
        "remote_providers": len(providers),
        "groups": len(groups),
        "transport": "raw-remote-providers",
    }


def validate_remote_release(
    shell: dict[str, Any], full_doc: dict[str, Any], payloads: dict[str, dict],
    *, auto_trusted_names: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Prove that the transport conversion did not alter the generated release."""
    import build_cloud_aggregate as bca

    # Script execution can create distinct __main__ and named-module instances.
    # Carry the built generation's eligibility explicitly rather than reading a
    # different module instance's empty global set. None remains fail-closed for
    # independent callers; they must provide a real audited snapshot.
    if auto_trusted_names is None:
        auto_trusted_names = bca.auto_trusted_names_for_build()
    bca.validate_cloud_layout(full_doc, auto_trusted_names=set(auto_trusted_names))
    info = validate_remote_cloud_layout(shell, payloads)
    source_nodes = full_doc.get("proxies") or []
    remote_nodes = [node for document in payloads.values() for node in document["proxies"]]
    assert Counter(node["name"] for node in source_nodes) == Counter(node["name"] for node in remote_nodes)
    source_by_name = {node["name"]: node for node in source_nodes}
    for node in remote_nodes:
        assert node == source_by_name[node["name"]], f"node changed during conversion: {node['name']}"
    source_groups = {group["name"]: group for group in full_doc["proxy-groups"]}
    assert [group["name"] for group in shell["proxy-groups"]] == list(source_groups)
    for group in shell["proxy-groups"]:
        original = source_groups[group["name"]]
        for key in set(group) | set(original):
            if key in {"proxies", "use", "filter"}:
                continue
            assert group.get(key) == original.get(key), (group["name"], key)
        if group["name"] not in _countries() and group["name"] != "🌍 全部节点":
            assert group.get("proxies") == original.get("proxies")
            assert group.get("use") == original.get("use")
            assert group.get("filter") == original.get("filter")
        elif group["name"] in _countries():
            actual = _member_names(group, payloads)
            # Provider filters enforce country labels.  Core-side name lookup
            # keeps the one shared Leaf per concrete node; payload order is
            # not a UI ordering contract and must never decide the url-test.
            assert set(actual) == set(original["proxies"][1:]), f"visible membership changed: {group['name']}"
    return info


def shell_with_provider_payloads(shell: dict[str, Any], payloads: dict[str, dict]) -> dict[str, Any]:
    """Attach actual provider nodes in memory for the existing strict gates."""
    result = copy.deepcopy(shell)
    for name, document in payloads.items():
        result["proxy-providers"][name]["payload"] = copy.deepcopy(document["proxies"])
    return result


def serialize_remote_providers(payloads: dict[str, dict]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for name, document in payloads.items():
        text = yaml.safe_dump(document, allow_unicode=True, sort_keys=False, width=10_000)
        # Round-trip before any byte is committed; preserve numeric passwords
        # and other normalized connection fields exactly.
        parsed = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        assert parsed == document, f"provider round-trip changed: {name}"
        result[f"providers/{name}.yaml"] = text.encode("utf-8")
    return result


def load_remote_provider_documents(
    shell_path: Path, shell: dict[str, Any], *, allow_network: bool = True
) -> dict[str, dict]:
    """Load the complete provider set for independent node-loss/evidence gates."""
    import urllib.request

    result: dict[str, dict] = {}
    for name, provider in (shell.get("proxy-providers") or {}).items():
        if provider.get("type") != "http":
            continue
        local = shell_path.parent / "providers" / f"{name}.yaml"
        if local.exists():
            raw = local.read_bytes()
        elif allow_network:
            request = urllib.request.Request(
                provider["url"], headers={"User-Agent": "FlClash-Remote-Release-Audit"}
            )
            with urllib.request.urlopen(request, timeout=90) as response:
                raw = response.read()
        else:
            raise AssertionError(f"missing provider document: {local}")
        document = yaml.load(raw, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        assert isinstance(document, dict) and isinstance(document.get("proxies"), list)
        result[name] = document
    return result
