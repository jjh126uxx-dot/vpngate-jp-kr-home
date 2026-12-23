#!/usr/bin/env python3
"""Validate generated country/residential groups before release."""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import yaml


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
    for group in config["proxy-groups"]:
        if "filter" in group:
            re.compile(group["filter"])
            assert "\\[" in group["filter"], group["name"]
    return {"groups": len(groups), "providers": len(providers), "residential_countries": [name for name in groups if name.startswith("🏠 ")]}


def validate_flat(path: Path) -> dict:
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    groups = {group["name"]: group for group in config["proxy-groups"]}
    assert "🏠 住宅" in groups
    assert not any("其他地区" in name for name in groups)
    for name, group in groups.items():
        if name.startswith("🏠 ") and name != "🏠 住宅":
            assert group["proxies"], name
            assert all(proxy.startswith("🏠 [") for proxy in group["proxies"]), name
    names = [node["name"] for node in config["proxies"]]
    assert len(names) == len(set(names)), "duplicate flattened proxy names"
    return {"groups": len(groups), "nodes": len(names)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("dynamic", type=Path)
    parser.add_argument("flat", type=Path)
    args = parser.parse_args()
    print("dynamic:", validate_dynamic(args.dynamic))
    print("flat:", validate_flat(args.flat))


if __name__ == "__main__":
    main()
