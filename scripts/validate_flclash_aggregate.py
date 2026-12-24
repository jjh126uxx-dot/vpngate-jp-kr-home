#!/usr/bin/env python3
"""Validate generated country/residential groups before release."""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import yaml

from geo_classify import BY_CODE, country_filter, country_label, sort_country_codes


def validate_country_layout(config: dict) -> None:
    groups = {group["name"]: group for group in config["proxy-groups"]}
    assert len(groups) == len(config["proxy-groups"]), "duplicate group names"
    control = groups["🧭 节点总控"]["proxies"]
    assert control[0] == "🚀 自动选择", "top auto-selection must be first in master control"
    assert len(control) == len(set(control)), "node control contains duplicate groups"
    assert groups["🌍 全部节点"]["proxies"][0] == "🚀 自动选择"
    assert "其他地区" not in " ".join(control), "other-regions group is not allowed"
    if "🏠 住宅" in groups and groups["🏠 住宅"]["proxies"][0] == "🏠 住宅 · 自动选择":
        assert groups["🏠 住宅"]["proxies"][0] == "🏠 住宅 · 自动选择"
    residential_auto = groups["🏠 住宅 · 自动选择"]
    assert residential_auto["type"] == "url-test"
    assert residential_auto["tolerance"] == 0 and residential_auto["interval"] == 300
    providers = config.get("proxy-providers", {})

    def _pool_is_res(name: str) -> bool:
        p = providers.get(name, {})
        if p.get("x-residential") is True:
            return True
        if name.startswith("pool-r-") or name.startswith("🏠") or name.startswith("res-"):
            return True
        return str(p.get("override", {}).get("additional-prefix", "")).startswith("🏠 ")

    for name in residential_auto.get("use", []):
        assert _pool_is_res(name), f"{name} in residential auto-selection is not residential"
    ordinary = [name for name in control if not name.startswith(("🚀", "🌍", "🏠"))]
    assert ordinary, "ordinary country categories must not be empty"
    codes = []
    for name in ordinary:
        group = groups[name]
        assert group["type"] == "select", (name, group["type"])
        assert group["proxies"][0] == f"{name} · 自动选择", (name, group["proxies"][0])
        auto = groups[group["proxies"][0]]
        assert auto["type"] == "url-test" and auto["hidden"] is True, name
        assert auto["interval"] == 300 and auto["tolerance"] == 0, name
        if "filter" in group:
            assert auto.get("filter") == group["filter"], name
            match = re.search(r"\\\[([A-Z]{2})\\\]", group["filter"])
            assert match, name
            code = match.group(1)
            assert group["filter"] == country_filter(code, False), (name, group["filter"])
            if "use" in group:
                assert group.get("use") == auto.get("use"), (name, "selector/auto use mismatch")
                for u in group.get("use") or []:
                    assert not _pool_is_res(u), (name, "residential pool in normal group", u)
        else:
            assert auto.get("proxies"), name
            assert auto["proxies"] == group["proxies"][1:], name
            code = next(code for code in BY_CODE if country_label(code) == name)
            assert all(x.startswith(f"[{code}] ") for x in group["proxies"][1:]), name
        assert name == country_label(code), name
        codes.append(code)
    assert codes == sort_country_codes(codes), "ordinary countries are not in Asia-Pacific-first order"
    assert codes[0] in {"CN", "TW", "HK", "MO", "JP", "KR", "KP", "SG", "MY", "TH", "VN", "PH", "ID", "BN", "KH", "LA", "MM", "TL", "IN", "LK", "BD", "NP", "BT", "MV", "PK", "AF", "MN", "KZ", "KG", "TJ", "TM", "UZ", "AU", "NZ"}
    assert groups["🚀 自动选择"]["tolerance"] == 0
    assert residential_auto["interval"] == 300 and residential_auto["tolerance"] == 0
    residential_codes = []
    for name in control:
        if not name.startswith("🏠 ") or name == "🏠 住宅":
            continue
        group = groups[name]
        assert group["type"] == "select", (name, group["type"])
        assert group["proxies"][0] == f"{name} · 自动选择", name
        auto = groups[group["proxies"][0]]
        assert auto["type"] == "url-test" and auto["hidden"] is True, name
        assert auto["interval"] == 300 and auto["tolerance"] == 0, name
        if "use" in group:
            assert auto.get("use") == group["use"], name
            for u in group.get("use") or []:
                assert _pool_is_res(u), (name, "non-residential pool in residential country", u)
        else:
            assert auto.get("proxies") == group["proxies"][1:], name
        assert auto.get("filter") == group.get("filter"), name
        if "filter" in group:
            code = next(code for code in BY_CODE if country_label(code, True) == name)
            assert group["filter"] == country_filter(code, True), name
        else:
            code = next(code for code in BY_CODE if country_label(code, True) == name)
            expected = [proxy for proxy in config["proxies"] if proxy["name"].startswith(f"🏠 [{code}] ")]
            assert [proxy["name"] for proxy in expected] == group["proxies"][1:], name
        residential_codes.append(code)
    assert residential_codes == sort_country_codes(residential_codes), "residential countries are not in Asia-Pacific-first order"
    # Residential countries in master control must follow ordinary countries and keep Asia-Pacific-first order.
    res_labels_in_master = [n for n in control if n.startswith("🏠 ") and n != "🏠 住宅"]
    if res_labels_in_master:
        assert control.index("🏠 住宅") < control.index(res_labels_in_master[0]) or "🏠 住宅" not in control
        expected_prefix = [country_label(c, True) for c in residential_codes]
        assert res_labels_in_master == expected_prefix, (res_labels_in_master, expected_prefix)
    assert not any(group["name"].count(" · 自动选择") > 1 for group in config["proxy-groups"]), "nested automatic-selection groups are not allowed"


def validate_dynamic(path: Path) -> dict:
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    providers = config["proxy-providers"]
    groups = {group["name"]: group for group in config["proxy-groups"]}
    assert "🏠 住宅" in groups
    assert not any("其他地区" in name for name in groups)
    assert not any(name.startswith("🇸🇸") for name in groups)
    for name, provider in providers.items():
        assert provider["type"] == "http", (name, provider.get("type"))
        assert provider["interval"] == 86400, (name, provider.get("interval"))
        assert not provider.get("payload"), (name, "HTTP provider must not carry a static payload that overrides HTTP refresh")
    for group in config["proxy-groups"]:
        if "filter" in group:
            re.compile(group["filter"])
            assert "\\[" in group["filter"], group["name"]
    validate_country_layout(config)
    return {"groups": len(groups), "providers": len(providers), "residential_countries": [name for name in groups if name.startswith("🏠 ")]}


def validate_local(path: Path) -> dict:
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    providers = config["proxy-providers"]
    groups = {group["name"]: group for group in config["proxy-groups"]}
    assert "🏠 住宅" in groups or groups["🧭 节点总控"]["proxies"][0] == "🚀 自动选择"
    assert not any("其他地区" in name for name in groups)
    for name, provider in providers.items():
        assert provider["type"] in {"http", "file"}, (name, provider.get("type"))
        if provider["type"] == "http":
            assert provider["interval"] == 86400, (name, provider.get("interval"))
        if name.startswith("pool-r-"):
            assert provider.get("x-residential") is True, name
    for group in config["proxy-groups"]:
        if "filter" in group:
            re.compile(group["filter"])
            assert group["filter"].startswith("^"), (group["name"], group["filter"])
            assert "\\[" in group["filter"], group["name"]
        assert len(group.get("use", [])) == len(set(group.get("use", []))), group["name"]
    validate_country_layout(config)
    return {"groups": len(groups), "providers": len(providers), "provider_refs": sum(len(group.get("use", [])) for group in config["proxy-groups"])}


def validate_flat(path: Path) -> dict:
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    groups = {group["name"]: group for group in config["proxy-groups"]}
    assert "🏠 住宅" in groups
    assert not any("其他地区" in name for name in groups)
    validate_country_layout(config)
    assert all(name.startswith("🏠 ") for name in groups["🏠 住宅 · 自动选择"]["proxies"]), "residential auto-selection must contain only residential nodes"
    for name, group in groups.items():
        if name.startswith("🏠 ") and name not in {"🏠 住宅", "🏠 住宅 · 自动选择"} and " · 自动选择" not in name:
            assert len(group["proxies"]) >= 2, name
            assert group["proxies"][0] == f"{name} · 自动选择", name
            assert all(proxy.startswith("🏠 [") for proxy in group["proxies"][1:]), name
        if group.get("filter"):
            match = re.search(r"\\\[([A-Z]{2})\\\]", group["filter"])
            if match:
                code = match.group(1)
                if group["type"] == "select":
                    assert all(proxy.startswith(f"[{code}] ") for proxy in group["proxies"][1:] if not proxy.startswith("🏠 ")), name
                    assert all(proxy.startswith(f"🏠 [{code}] ") for proxy in group["proxies"][1:] if proxy.startswith("🏠 ")), name
    names = [node["name"] for node in config["proxies"]]
    assert len(names) == len(set(names)), "duplicate flattened proxy names"
    return {"groups": len(groups), "nodes": len(names)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dynamic", type=Path)
    parser.add_argument("flat", type=Path, nargs="?")
    parser.add_argument("--local", action="store_true")
    args = parser.parse_args()
    if args.local:
        print("local:", validate_local(args.dynamic))
    else:
        assert args.flat, "the flattened output path is required"
        print("dynamic:", validate_dynamic(args.dynamic))
        print("flat:", validate_flat(args.flat))


if __name__ == "__main__":
    main()
