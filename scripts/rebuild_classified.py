#!/usr/bin/env python3
"""Rebuild classified views from validated source cache without new fetches."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_flclash_aggregate as build  # noqa: E402
from geo_classify import GeoClassifier  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sources", default="sources.json")
    parser.add_argument("--cache-dir", default=".cache/flclash-sources")
    parser.add_argument("--embedded-output", default="")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    sources = json.loads((root / args.sources).read_text(encoding="utf-8"))
    fallbacks = json.loads((root / "fallbacks-flclash.json").read_text(encoding="utf-8"))
    documents = {}
    for source in sources:
        path = root / args.cache_dir / f"{source['key']}.yaml"
        if path.exists():
            documents[source["key"]] = build.parse_document(path.read_bytes())
        else:
            documents[source["key"]] = {"proxies": fallbacks.get(source["key"], [])}
    original_load = build.load_source
    build.load_source = lambda source, cache, fallback: (
        documents[source["key"]], {"ok": True, "fetch": "cached-rebuild", "url_used": source["url"], "errors": []}
    )
    geo = GeoClassifier(root / "GeoLite2-Country.mmdb", root / ".cache/flclash-geo.json")
    try:
        flattened, status, classification = build.build_flattened(sources, None, fallbacks, geo)
    finally:
        build.load_source = original_load
        geo.close()
    views = flattened.pop("classified-providers")
    for source in sources:
        key = source["key"]
        classification[key]["classified_payload"] = views[key]
        if key not in fallbacks:
            classification[key]["classified_url"] = f"{build.classified_base_url()}/{key}.yaml"
        build.atomic_write(root / "classified-providers" / f"{key}.yaml", yaml.safe_dump({"proxies": views[key]}, allow_unicode=True, sort_keys=False))
    build.atomic_write(root / "flclash-aggregate.yaml", yaml.safe_dump(build.build_dynamic(sources, fallbacks, classification), allow_unicode=True, sort_keys=False))
    build.atomic_write(root / "output/flclash-aggregate.yaml", yaml.safe_dump(flattened, allow_unicode=True, sort_keys=False))
    if args.embedded_output:
        embedded = build.build_dynamic(sources, fallbacks, classification, embed_classified=True)
        build.atomic_write((root / args.embedded_output).resolve(), yaml.safe_dump(embedded, allow_unicode=True, sort_keys=False))
    print(json.dumps({"sources": len(sources), "nodes": len(flattened["proxies"]), "groups": len(flattened["proxy-groups"])}, ensure_ascii=False))


if __name__ == "__main__":
    main()
