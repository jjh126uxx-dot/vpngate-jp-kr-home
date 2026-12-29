#!/usr/bin/env python3
"""Audit that NO real proxy node from any input source is missing from `cloud-aggregate.yaml`.

Checks:
1. Every non-banner, real connection node from every input source document is present in
   top-level `proxies` of the cloud YAML (matched by source key + connection signature).
2. No top-level proxy name is duplicated, and all `proxy-groups` references resolve.
3. Every non-loopback ordinary/residential node that has a verified country appears in its
   category selector group; residential nodes NEVER appear in ordinary country groups.
4. Every category's auto-select group is first in its selector and `tolerance: 0` with no `fixed`.
5. Private subscription token / domain keywords never leak into the output.

Exit code 1 on any discrepancy (used as a CI gate before pushing `cloud-aggregate.yaml`).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import build_cloud_aggregate as bca  # noqa: E402
import build_flclash_aggregate as build  # noqa: E402
from geo_classify import BY_CODE, country_label, is_residential  # noqa: E402


def conn_sig(n: dict) -> str:
    """Stable connection signature after `clean_base_node` normalization."""
    if isinstance(n, dict) and "_manifest_fp" in n:
        return n["_manifest_fp"]
    cleaned = bca.clean_base_node(n)
    # Use all connection-bearing fields except display name and chain pointers.
    skip = {"name", "dialer-proxy", "proxy", "sub_tag", "country", "delay", "x-residential"}
    return json.dumps(
        {k: v for k, v in cleaned.items() if k not in skip and v is not None},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )


def audit_cloud_yaml(
    cloud_doc: dict,
    source_docs: list[tuple[dict, dict, str]],
    audit_rows: dict[str, dict] | None = None,
    evidence_now: float | None = None,
) -> dict:
    assert "proxies" in cloud_doc and isinstance(cloud_doc["proxies"], list), "cloud yaml missing `proxies`"
    if cloud_doc["proxies"]:
        top_proxies = cloud_doc["proxies"]
    else:
        # A remote shell deliberately has no inline nodes.  The no-loss gate
        # must receive the fetched provider documents explicitly; it never
        # invents nodes or assumes a URL returned the expected content.
        providers = cloud_doc.get("proxy-providers") or {}
        if providers and all(
            isinstance(p, dict) and p.get("type") == "http" and "payload" not in p
            for p in providers.values()
        ):
            raise AssertionError(
                "remote provider documents are not loaded; refusing an empty/vacuous node-loss audit"
            )
        seen_names: set[str] = set()
        top_proxies = []
        for provider in providers.values():
            for node in provider.get("payload") or []:
                name = node.get("name")
                if name in seen_names:
                    continue
                seen_names.add(name)
                top_proxies.append(node)
        if not top_proxies:
            raise AssertionError("cloud yaml contains neither inline nodes nor provider payloads")
    names = [p["name"] for p in top_proxies]
    dup_names = [k for k, v in Counter(names).items() if v > 1]
    assert not dup_names, f"duplicate node names in cloud yaml: {dup_names[:5]}"

    # Index cloud nodes by (source_key extracted from name) and by global connection signature.
    sig_counts_in_cloud = Counter(conn_sig(p) for p in top_proxies)

    per_source_report = []
    total_expected_instances = 0
    missing_details: list[dict] = []

    for entry in source_docs:
        source, doc = entry[0], entry[1]
        skey = source["key"]
        raw_nodes = doc.get("proxies") or []
        expected_sigs: Counter = Counter()
        raw_valid = 0
        excluded_banner = 0
        seen_connections: set[tuple[str, str]] = set()
        for r in raw_nodes:
            if isinstance(r, dict) and "_manifest_fp" in r:
                expected_sigs[r["_manifest_fp"]] += 1
                raw_valid += 1
                continue
            if bca.is_info_entry(r):
                excluded_banner += 1
                continue
            if not isinstance(r, dict):
                continue
            raw_valid += 1
            clean_name = build.clean_name(r.get("name"))
            fingerprint = conn_sig(r)
            pair = (clean_name, fingerprint)
            if pair in seen_connections:
                # Only exact same-name + same-connection duplicates collapse.
                continue
            seen_connections.add(pair)
            expected_sigs[fingerprint] += 1

        # Match expected instances for THIS source against cloud nodes belonging to this source
        # (identified by ` <source_key> | ` inside the bracketed/unbracketed prefix).
        src_cloud_sigs: Counter = Counter()
        marker = f" {skey} | "
        for p in top_proxies:
            nm = p.get("name", "")
            if marker in nm:
                src_cloud_sigs[conn_sig(p)] += 1

        missing_cnt = 0
        for sig, need in expected_sigs.items():
            have = src_cloud_sigs.get(sig, 0)
            if have < need:
                diff = need - have
                missing_cnt += diff
                if len(missing_details) < 30:
                    missing_details.append({"source": skey, "sig_short": sig[:160], "missing_instances": diff})
        total_expected_instances += sum(expected_sigs.values())
        per_source_report.append({
            "key": skey,
            "raw_entries": len(raw_nodes),
            "excluded_pure_banners": excluded_banner,
            "expected_distinct_named_nodes": len(expected_sigs),
            "found_in_cloud_for_source": sum(min(v, src_cloud_sigs.get(k, 0)) for k, v in expected_sigs.items()),
            "missing": missing_cnt,
        })

    groups = {g["name"]: g for g in cloud_doc.get("proxy-groups") or []}
    if audit_rows is None:
        # Standalone CLI/workflow audits also receive the same paired evidence
        # as the builder.  Independent callers with synthetic or partial rows
        # must pass them explicitly so this gate cannot silently trust a
        # different generation or an empty global set.
        audit_rows = bca.load_audit_rows()
    trusted_names = {
        node["name"] for node in top_proxies
        if bca.verified_auto_country(
            audit_rows.get(bca.build.node_key(bca.clean_base_node(node))), now=evidence_now,
        )
    }
    if top_proxies is cloud_doc["proxies"]:
        bca.validate_cloud_layout(cloud_doc, auto_trusted_names=trusted_names)
    else:
        # Transport-only URL fields are validated separately.  The original
        # strict country/auto invariants still run against fetched payloads.
        inline = dict(cloud_doc)
        inline["proxies"] = top_proxies
        inline["proxy-providers"] = {
            name: {**provider, "type": "inline", "payload": list(provider.get("payload") or [])}
            for name, provider in (cloud_doc.get("proxy-providers") or {}).items()
            if provider.get("payload")
        }
        import copy as _copy
        from geo_classify import country_label as _country_label
        remote_labels = {
            _country_label(code, residential)
            for code in BY_CODE for residential in (False, True)
        }
        inline_groups = []
        for original_group in inline.get("proxy-groups") or []:
            group = _copy.deepcopy(original_group)
            if group.get("type") == "select" and group.get("use"):
                if group.get("name") in remote_labels:
                    # Rebuild only the in-memory audit representation from the
                    # already validated remote selector.  The actual shell is
                    # never rewritten here.
                    group["proxies"] = [
                        group["proxies"][0],
                        *[
                            node["name"]
                            for provider_name in group.get("use") or []
                            for node in inline["proxy-providers"][provider_name]["payload"]
                            if not group.get("filter")
                            or __import__("re").search(group["filter"], node.get("name", ""))
                        ],
                    ]
                group["use"] = []
            inline_groups.append(group)
        inline["proxy-groups"] = inline_groups
        bca.validate_cloud_layout(inline, auto_trusted_names=trusted_names)

    raw_text = yaml.safe_dump(cloud_doc, allow_unicode=True)
    for bad in (("spin" + "plus"),):
        assert bad not in raw_text.lower(), f"private keyword {bad} leaked into cloud yaml"

    return {
        "ok": not missing_details,
        "cloud_inline_nodes": len(top_proxies),
        "storage": "inline" if cloud_doc["proxies"] else "fetched-remote-providers",
        "expected_distinct_named_nodes_sum": total_expected_instances,
        "sources_count": len(per_source_report),
        "missing_details_sample": missing_details,
        "per_source": per_source_report,
    }


def load_sources_for_cli(cloud_path: Path, snapshots_dir: Path | None, cache_dir: Path) -> list[tuple[dict, dict, str]]:
    root = SCRIPT_DIR.parent
    sources = json.loads((root / "sources.json").read_text(encoding="utf-8"))
    fallbacks_file = root / "fallbacks-flclash.json"
    fallbacks = json.loads(fallbacks_file.read_text(encoding="utf-8")) if fallbacks_file.exists() else {}
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    out: list[tuple[dict, dict, str]] = []
    for s in sources:
        key = s["key"]
        doc = None
        tag = ""
        if snapshots_dir is not None and (snapshots_dir / f"{key}.yaml").exists():
            cand = yaml.load((snapshots_dir / f"{key}.yaml").read_text(encoding="utf-8"), Loader=loader) or {}
            if cand.get("proxies"):
                doc = cand
                tag = "local-snapshot"
        if doc is None and (cache_dir / f"{key}.yaml").exists():
            doc = yaml.load((cache_dir / f"{key}.yaml").read_text(encoding="utf-8"), Loader=loader) or {}
            tag = "repo-cache"
        if doc is None:
            doc, st = build.load_source(s, cache_dir, fallbacks.get(key))
            tag = str(st.get("fetch", "fetch"))
        if doc.get("proxies"):
            out.append((s, doc, tag))

    priv_key = os.environ.get("PRIVATE_SOURCE_KEY", "01-source").strip() or "01-source"
    priv_url = os.environ.get("PRIVATE_SOURCE_URL", "").strip()
    if snapshots_dir is not None and (snapshots_dir / f"{priv_key}.yaml").exists():
        cand = yaml.load((snapshots_dir / f"{priv_key}.yaml").read_text(encoding="utf-8"), Loader=loader) or {}
        if cand.get("proxies"):
            out.append(({"key": priv_key, "label": "私有源", "residential": False}, cand, "local-snapshot-private"))
    if not any(s["key"] == priv_key for s, _d, _t in out) and priv_url.startswith(("http://", "https://")):
        ps = {"key": priv_key, "label": "私有源", "url": priv_url, "interval_seconds": 86400}
        doc, st = build.load_source(ps, None, None)
        if doc.get("proxies"):
            out.append((ps, doc, str(st.get("fetch", "fetch"))))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cloud-yaml", default="cloud-aggregate.yaml")
    ap.add_argument("--snapshots-dir", default="")
    ap.add_argument("--cache-dir", default="")
    ap.add_argument("--manifest", default="", help="Path to output/build-input-manifest.json from build_cloud_aggregate.py")
    ap.add_argument("--evidence", default="", help="Paired exit evidence JSON")
    ap.add_argument("--evidence-audit", default="", help="Paired auto-pool audit containing checked_at")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    root = SCRIPT_DIR.parent
    cloud_path = Path(args.cloud_yaml)
    if not cloud_path.is_absolute():
        cloud_path = root / cloud_path
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    cloud_doc = yaml.load(cloud_path.read_text(encoding="utf-8"), Loader=loader)
    if not (cloud_doc.get("proxies") or []):
        from remote_cloud_release import load_remote_provider_documents

        payloads = load_remote_provider_documents(cloud_path, cloud_doc)
        for name, document in payloads.items():
            cloud_doc["proxy-providers"][name]["payload"] = document["proxies"]
    snapshots_dir = Path(args.snapshots_dir).resolve() if args.snapshots_dir else None
    cache_dir = Path(args.cache_dir).resolve() if args.cache_dir else root / ".cache" / "flclash-sources"

    manifest_path = Path(args.manifest) if args.manifest else (root / "output" / "build-input-manifest.json")
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        # Reconstruct synthetic node dicts carrying the exact connection fingerprints.
        source_docs = []
        for srow in manifest["sources"]:
            pseudo_nodes = []
            for idx, fp in enumerate(srow["fingerprints"]):
                d = {"_manifest_fp": fp, "name": f"manifest-item-{idx}-{fp}"}
                pseudo_nodes.append(d)
            source_docs.append(({"key": srow["key"], "label": srow["key"]}, {"proxies": pseudo_nodes}, srow.get("fetch_kind", "manifest")))
        # For manifest fingerprints, clean_base_node is idempotent on already-cleaned dicts, and `name` is stripped by conn_sig.
        # Replay the same immutable release evidence; do not compare a
        # published generation against the verifier process's current clock.
        evidence_path = Path(args.evidence) if args.evidence else root / "exit-audit-cache.json"
        evidence_audit = Path(args.evidence_audit) if args.evidence_audit else root / "output" / "auto-pool-evidence-audit.json"
        paired_now = float(json.loads(evidence_audit.read_text(encoding="utf-8"))["checked_at"]) if evidence_audit.exists() else None
        paired_rows = json.loads(evidence_path.read_text(encoding="utf-8"))
        report = audit_cloud_yaml(cloud_doc, source_docs, audit_rows=paired_rows, evidence_now=paired_now)
        report["mode"] = "build-input-manifest"
    else:
        source_docs = load_sources_for_cli(cloud_path, snapshots_dir, cache_dir)
        report = audit_cloud_yaml(cloud_doc, source_docs)
        report["mode"] = "independent-source-snapshots"
    print(json.dumps({k: v for k, v in report.items() if k != "per_source"}, ensure_ascii=False, indent=2))
    for row in report["per_source"]:
        print(f"  source {row['key']}: expected={row['expected_distinct_named_nodes']} found={row['found_in_cloud_for_source']} missing={row['missing']} (banners_only={row['excluded_pure_banners']})")
    if args.json_out:
        outp = Path(args.json_out)
        outp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    # Anti-vacuous-pass guard: a real subscription pool audit must never trivially pass with 0 expected nodes.
    if report["expected_distinct_named_nodes_sum"] < 100 or any(
        row["expected_distinct_named_nodes"] == 0 for row in report["per_source"]
    ):
        print("FAIL: manifest/source audit produced 0 expected nodes for one or more sources (refusing vacuous pass)!", file=sys.stderr)
        report["ok"] = False
    if not report["ok"]:
        print("FAIL: some real nodes were not found in cloud yaml for their source!", file=sys.stderr)
        return 1
    print("PASS: 0 real nodes lost across all input sources.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
