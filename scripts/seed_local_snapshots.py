#!/usr/bin/env python3
"""Seed fresh local subscription snapshots into .cache/flclash-sources (nodes only)."""
from __future__ import annotations

import argparse
import json
import shutil
import time
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--snapshots-dir", default="/tmp/local-snaps/snapshots")
    parser.add_argument("--cache-dir", default=".cache/flclash-sources")
    parser.add_argument("--max-age-hours", type=float, default=20.0)
    args = parser.parse_args()

    src_dir = Path(args.snapshots_dir)
    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    meta_file = src_dir / "meta.json"
    meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
    now = time.time()
    seeded = []
    for f in sorted(src_dir.glob("*.yaml")):
        key = f.stem
        info = meta.get(key) or {}
        lud = info.get("last_update_epoch") or 0
        age = now - float(lud)
        if lud and age <= args.max_age_hours * 3600:
            shutil.copy2(f, cache_dir / f.name)
            seeded.append({"key": key, "age_hours": round(age / 3600, 2)})
    print(json.dumps({"seeded_count": len(seeded), "seeded": seeded}, ensure_ascii=False))


if __name__ == "__main__":
    main()
