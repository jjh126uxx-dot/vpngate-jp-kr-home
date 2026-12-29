#!/usr/bin/env python3
"""Local -> Cloud synchronizer for FlClash aggregation.

What this script does (and never does):
- READ-ONLY on FlClash's local subscription files (`profiles/<id>.yaml` and DB row metadata).
  Never modifies original subscriptions' URLs, `auto_update`, 24h interval, or `last_update_date`.
  Never sends `updateProfiles` or `start` hotkeys, never writes SQLite.
- Combines:
  1) Local FlClash snapshot for each of the 46 subscriptions (where local has non-empty nodes),
  2) On-disk repo cache / fallbacks for sources whose local snapshot is temporarily 0,
  3) Private source nodes (never prints or embeds its URL in any committed file).
- Builds a small `cloud-aggregate.yaml` shell plus complete `providers/*.yaml` (0 dropped).
- Pushes the shell, complete node pools, and same-generation audit evidence to `main` (so `https://raw.githubusercontent.com/.../main/cloud-aggregate.yaml`
  updates within seconds, and FlClash's native URL updater pulls it on schedule).
- Pushes node-only snapshots (NO URLs!) to branch `local-snapshots` and dispatches `repository_dispatch`
  so GitHub Actions can independently refresh and validate them without replacing the local audited release.

Authentication: uses `git credential fill` for github.com (never hardcodes tokens).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import base64
import hashlib
import importlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

SCRIPT_DIR = Path(__file__).resolve().parent
REPO = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import build_cloud_aggregate as bca  # noqa: E402
import remote_cloud_release as remote_release  # noqa: E402
import verify_no_node_loss as nnl  # noqa: E402
import native_core_audit as native_audit  # noqa: E402
from verify_cloud_auto_pools import audit_auto_pools  # noqa: E402
from remote_cloud_release import (  # noqa: E402
    remote_provider_documents,
    serialize_remote_providers,
    shell_with_provider_payloads,
    validate_remote_release,
)

_loaded_release_input_stamp: tuple | None = None


def source_nodes_sha256(document: dict) -> str:
    """Bind a dry-run to exact source nodes without publishing source URLs."""
    raw = json.dumps(
        document.get("proxies") or [], ensure_ascii=False,
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def audit_rows_sha256(audit_rows: dict) -> str:
    raw = json.dumps(audit_rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def restore_dry_run_source_order(
    source_docs: list[tuple[dict, dict, str]], state: dict,
) -> list[tuple[dict, dict, str]]:
    """Restore the exact input order used by an immutable dry-run generation."""
    by_key = {source["key"]: (source, document) for source, document, _tag in source_docs}
    rows = state.get("sources") or []
    if len(rows) != len(source_docs) or len(by_key) != len(source_docs):
        raise AssertionError("dry-run source count or duplicate keys changed")
    ordered = []
    for row in rows:
        key = row["key"]
        if key not in by_key:
            raise AssertionError(f"dry-run source disappeared: {key}")
        source, document = by_key[key]
        if source_nodes_sha256(document) != row.get("nodes_sha256"):
            raise AssertionError(f"dry-run source nodes changed: {key}")
        ordered.append((source, document, str(row["fetch"])))
    if {source["key"] for source, _doc, _tag in ordered} != set(by_key):
        raise AssertionError("dry-run source set changed")
    return ordered


def reload_release_inputs_if_changed() -> None:
    """Reload our builder between cloud builds, never the FlClash core.

    The watcher already reloads this synchronizer. Builder/transport edits also
    need to take effect there; otherwise the next hourly source update could
    replace a fixed public release with the previous probe configuration.
    """
    global bca, remote_release, nnl, native_audit, _loaded_release_input_stamp
    global remote_provider_documents, serialize_remote_providers
    global shell_with_provider_payloads, validate_remote_release
    paths = (
        Path(bca.__file__).resolve(), Path(remote_release.__file__).resolve(),
        Path(nnl.__file__).resolve(), Path(native_audit.__file__).resolve(),
    )
    stamp = tuple((path.stat().st_mtime_ns, path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest()) for path in paths)
    if stamp == _loaded_release_input_stamp:
        return
    bca = importlib.reload(bca)
    remote_release = importlib.reload(remote_release)
    nnl = importlib.reload(nnl)
    native_audit = importlib.reload(native_audit)
    remote_provider_documents = remote_release.remote_provider_documents
    serialize_remote_providers = remote_release.serialize_remote_providers
    shell_with_provider_payloads = remote_release.shell_with_provider_payloads
    validate_remote_release = remote_release.validate_remote_release
    _loaded_release_input_stamp = stamp
    log("release builder/transport reloaded between builds; FlClash UI/core untouched")


def legacy_entry_aliases(yaml_text: str, provider_files: dict[str, bytes]) -> dict[str, bytes]:
    """Publish the same repaired full aggregate at both old entry paths.

    Their former independent builder retained another classification and pool
    layout. Byte-identical aliases keep old shared URLs working without that
    second implementation. The small VPN Gate-only subscription stays separate.
    """
    raw = yaml_text.encode("utf-8")
    parsed = yaml.load(raw, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    assert parsed.get("proxies") == []
    assert (parsed.get("proxy-providers") or {}), "aliases require complete remote pools"
    assert (parsed.get("rules") or [])[-1] == "MATCH,🧭 节点总控"
    groups = {group.get("name"): group for group in parsed.get("proxy-groups") or []}
    assert "🇸🇬 新加坡" in groups and "🏠 住宅" in groups
    assert all(group.get("type") != "url-test" or not group.get("fixed")
               for group in groups.values())
    assert len(provider_files) == len(parsed["proxy-providers"])
    return {
        "flclash-aggregate.yaml": raw,
        "output/flclash-aggregate.yaml": raw,
    }

DATA = Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming"))) / "com.follow" / "clash"
REPO_OWNER = "jjh126uxx-dot"
REPO_NAME = "vpngate-jp-kr-home"
CLOUD_URL = f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/main/cloud-aggregate.yaml"
STATE_FILE = Path(__file__).resolve().parent / ".cloud-sync-state.json"


def log(msg: str) -> None:
    line = f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {msg}"
    print(line, flush=True)
    log_file = os.environ.get("CLOUD_SYNC_LOG")
    if log_file:
        try:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass


def github_token() -> str:
    env_tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if env_tok:
        return env_tok.strip()
    p = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        capture_output=True, text=True, timeout=15,
    )
    for line in p.stdout.splitlines():
        if line.startswith("password="):
            return line[len("password="):].strip()
    raise RuntimeError("no GitHub token found via env or git credential")


def gh_api(method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, Any]:
    tok = token or github_token()
    url = f"https://api.github.com{path}" if path.startswith("/") else path
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": f"token {tok}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "FlClash-Cloud-Sync",
    }
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=payload, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
        status = r.status
    if not raw:
        return status, None
    try:
        return status, json.loads(raw.decode("utf-8"))
    except Exception:
        return status, raw.decode("utf-8", errors="replace")


def read_local_source_snapshots() -> tuple[list[tuple[dict, dict, str]], dict[str, dict]]:
    """Return (source_docs, snapshots_for_branch). Reads FlClash DB read-only."""
    import sqlite3

    db_uri = (DATA / "database.sqlite").resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(db_uri, uri=True, timeout=5)
    try:
        rows = conn.execute(
            "SELECT id, label, url, last_update_date FROM profiles "
            "WHERE type='url' AND auto_update=1 AND auto_update_duration_millis=86400000 ORDER BY id"
        ).fetchall()
    finally:
        conn.close()

    sources = json.loads((REPO / "sources.json").read_text(encoding="utf-8"))
    src_by_url = {s["url"]: s for s in sources}

    source_docs: list[tuple[dict, dict, str]] = []
    branch_snaps: dict[str, dict] = {}  # key -> {"doc": ..., "last_update_epoch": ..., "meta": ...}
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    cache_dir = REPO / ".cache" / "flclash-sources"

    # The same private subscription can appear in several FlClash profiles.
    # They are one original source, not extra node pools. Prefer a non-empty
    # local snapshot over an empty duplicate, then process each source once.
    prepared_rows: dict[str, tuple[dict, str, int, dict | None]] = {}
    for pid, label, url, lud in rows:
        pf = DATA / "profiles" / f"{pid}.yaml"
        doc = None
        if pf.exists():
            try:
                cand = yaml.load(pf.read_text(encoding="utf-8"), Loader=loader) or {}
                valid = [x for x in (cand.get("proxies") or []) if isinstance(x, dict) and not bca.is_info_entry(x) and x.get("server") and x.get("port")]
                if valid:
                    doc = cand
            except Exception:
                doc = None

        if url in src_by_url:
            s = src_by_url[url]
        else:
            # Private source (自用机场) — key is fixed and contains NO url
            s = {"key": "01-source", "label": "私有源", "residential": False}
        key = s["key"]
        previous = prepared_rows.get(key)
        if previous is None or (previous[3] is None and doc is not None):
            prepared_rows[key] = (s, str(url or ""), int(lud or 0), doc)

    for key, (s, url, lud, doc) in prepared_rows.items():
        if doc is not None:
            source_docs.append((s, doc, "flclash-local-snapshot"))
            branch_snaps[key] = {
                "doc": {"proxies": [bca.clean_base_node(n) for n in doc.get("proxies") or [] if isinstance(n, dict) and n.get("server")]},
                "last_update_epoch": int(lud or 0),
                "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            bca.build.atomic_write(cache_dir / f"{key}.yaml", yaml.safe_dump(
                {"proxies": branch_snaps[key]["doc"]["proxies"]},
                allow_unicode=True, sort_keys=False, width=10_000,
            ))
        else:
            # Local snapshot empty/missing: pull upstream directly into OUR build cache (never touches FlClash DB).
            # The private source has no publishable/public `url` in `s`. Passing
            # this URL-less descriptor to load_source raises KeyError and makes
            # every hourly cloud build abort before it can publish anything.
            # Use its node-only last-known-good snapshot first; only when no
            # cached nodes exist may the original private URL be retried locally.
            fresh_doc = {}
            st = {"fetch": "missing"}
            if key == "01-source":
                private_result = bca.load_private_source_document(
                    local_dir=None,
                    cache_file=cache_dir / f"{key}.yaml",
                    private_url=str(url or ""),
                    private_key=key,
                )
                if private_result is not None:
                    s, fresh_doc, private_fetch_kind, private_stats = private_result
                    st = {**private_stats, "fetch": private_fetch_kind}
            else:
                fresh_doc, st = bca.build.load_source(s, cache_dir, None)
            cnt = len(fresh_doc.get("proxies") or []) if fresh_doc else 0
            log(f"source {key} local snapshot empty; fetched upstream directly for cloud build: {st.get('fetch')} nodes={cnt}")
            if fresh_doc and fresh_doc.get("proxies"):
                source_docs.append((s, fresh_doc, f"direct-upstream-fallback-{st.get('fetch')}"))
            else:
                # Fall back to local repo cache if still empty
                cf = cache_dir / f"{key}.yaml"
                if cf.exists():
                    try:
                        cand = bca.build.parse_document(cf.read_bytes())
                    except Exception:
                        cand = {}
                    if cand.get("proxies"):
                        source_docs.append((s, cand, "repo-cache-fallback"))
                if not any(src["key"] == key for src, _doc, _tag in source_docs):
                    fallbacks_file = REPO / "fallbacks-flclash.json"
                    fallbacks = json.loads(fallbacks_file.read_text(encoding="utf-8")) if fallbacks_file.exists() else {}
                    if fallbacks.get(key):
                        source_docs.append((s, {"proxies": fallbacks[key]}, "embedded-node-fallback"))

        # Preserve a last-known-good node-only snapshot even when the current
        # FlClash file and its upstream are both temporarily empty. The next
        # run still retries the original URL; this is not a freeze or a new
        # subscription mechanism.
        if key not in branch_snaps:
            fallback_doc = next((doc for src, doc, _tag in source_docs if src["key"] == key), None)
            if fallback_doc is not None:
                branch_snaps[key] = {
                    "doc": {"proxies": [bca.clean_base_node(n) for n in fallback_doc.get("proxies") or []
                                        if isinstance(n, dict) and not bca.is_info_entry(n)]},
                    "last_update_epoch": int(lud or 0),
                    "updated_at_utc": datetime.now(timezone.utc).isoformat(),
                }

    return source_docs, branch_snaps


def require_complete_sources(source_docs: list[tuple[dict, dict, str]]) -> None:
    """Fail closed instead of silently removing a source after one bad fetch."""
    expected = {s["key"] for s in json.loads((REPO / "sources.json").read_text(encoding="utf-8"))}
    expected.add("01-source")
    actual = [source["key"] for source, _doc, _tag in source_docs]
    if len(actual) != len(expected) or set(actual) != expected:
        raise AssertionError("refusing to publish an incomplete aggregate: " + json.dumps({
            "expected_sources": len(expected), "actual_sources": len(actual),
            "missing": sorted(expected - set(actual)),
            "duplicates": sorted(key for key in set(actual) if actual.count(key) > 1),
        }, ensure_ascii=False))
    empty = [source["key"] for source, doc, _tag in source_docs if not any(
        isinstance(raw, dict) and not bca.is_info_entry(raw) for raw in doc.get("proxies") or []
    )]
    if empty:
        raise AssertionError("refusing to publish sources without real nodes: " + json.dumps(empty))


def push_snapshots_branch(branch_snaps: dict[str, dict]) -> None:
    """Push node-only snapshots to orphan branch `local-snapshots` (no URLs anywhere)."""
    tmp = Path(tempfile.mkdtemp(prefix="snap-branch-", dir=r"I:\flclash-tmp" if Path(r"I:\flclash-tmp").exists() else None))
    try:
        # Use GitHub Git Data API to create tree/commit/ref directly on local-snapshots branch (no local git branch switch needed!)
        tok = github_token()
        api_base = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}"
        tree_items = []
        meta_out = {}
        for key, info in sorted(branch_snaps.items()):
            # Only the inline node document is stored. Source URLs and their
            # tokens never enter this dictionary; connection passwords (even
            # 32 hex characters or URL-shaped strings) must remain unchanged.
            text = yaml.safe_dump(info["doc"], allow_unicode=True, sort_keys=False, width=10_000)
            bca.build.parse_document(text.encode("utf-8"))
            import base64
            tree_items.append({
                "path": f"snapshots/{key}.yaml",
                "mode": "100644",
                "type": "blob",
                "content": text,
                "encoding": "utf-8",
            })
            meta_out[key] = {"last_update_epoch": info["last_update_epoch"], "updated_at_utc": info["updated_at_utc"]}

        meta_text = json.dumps(meta_out, ensure_ascii=False, indent=2)
        import base64
        tree_items.append({
            "path": "snapshots/meta.json",
            "mode": "100644",
            "type": "blob",
            "content": meta_text,
            "encoding": "utf-8",
        })
        last_error = ""
        for attempt in range(5):
            try:
                parent_sha = None
                base_tree = None
                try:
                    st, ref_data = gh_api("GET", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/ref/heads/local-snapshots", token=tok)
                    parent_sha = ref_data["object"]["sha"]
                    _status, parent = gh_api("GET", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/commits/{parent_sha}", token=tok)
                    base_tree = parent["tree"]["sha"]
                except Exception:
                    pass
                tree_body = {"tree": tree_items}
                if base_tree:
                    tree_body["base_tree"] = base_tree
                st, tree_resp = gh_api("POST", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/trees", tree_body, token=tok)
                body = {"message": "chore: update local subscription node snapshots (nodes only)", "tree": tree_resp["sha"]}
                if parent_sha:
                    body["parents"] = [parent_sha]
                st, commit_resp = gh_api("POST", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/commits", body, token=tok)
                commit_sha = commit_resp["sha"]
                if parent_sha:
                    gh_api("PATCH", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/refs/heads/local-snapshots", {"sha": commit_sha, "force": False}, token=tok)
                else:
                    gh_api("POST", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/refs", {"ref": "refs/heads/local-snapshots", "sha": commit_sha}, token=tok)
                break
            except Exception as exc:
                last_error = str(exc)
                if attempt == 4:
                    raise RuntimeError("snapshot update failed without force-pushing: " + last_error) from exc
                time.sleep(2 + attempt * 2)
        log(f"pushed {len(branch_snaps)} local snapshots (nodes only) to branch local-snapshots")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def trigger_cloud_action(reason: str = "local-subscriptions-updated") -> None:
    try:
        gh_api("POST", f"/repos/{REPO_OWNER}/{REPO_NAME}/dispatches", {
            "event_type": "sync-local-subscriptions",
            "client_payload": {"reason": reason, "triggered_at": datetime.now(timezone.utc).isoformat()},
        })
        log("dispatched GitHub Action sync-local-subscriptions")
    except Exception as exc:
        log(f"dispatch failed (non-fatal): {exc}")


MIHOMO_PRECHECK_BINARIES = [
    Path('I:/flclash-tmp/mihomo-v1.19.35/mihomo-windows-amd64.exe'),
    Path('C:/Users/Administrator/Documents/Codex/2026-12-23/socks5-30-https-raw-githubusercontent-com-2/radarhub-import/mihomo/mihomo-windows-amd64.exe'),
]


class StaleReleaseSnapshot(RuntimeError):
    """A moved main ref requires rebuilding, never replaying old artifacts."""


def local_mihomo_precheck(yaml_text: str) -> None:
    exe = next((p for p in MIHOMO_PRECHECK_BINARIES if p.exists()), None)
    if exe is None:
        return
    tmp_dir = Path(tempfile.mkdtemp(prefix='mihomo-gate-', dir='I:/flclash-tmp' if Path('I:/flclash-tmp').exists() else None))
    try:
        cfg_path = tmp_dir / 'config.yaml'
        cfg_path.write_text(yaml_text, encoding='utf-8')
        proc = subprocess.run([str(exe), '-t', '-d', str(tmp_dir), '-f', str(cfg_path)], capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise AssertionError('local mihomo -t precheck FAILED; refusing push: ' + proc.stdout[-600:] + proc.stderr[-300:])
        log('local mihomo -t precheck PASS')
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def push_atomic_release(
    yaml_text: str,
    audit_rows: dict[str, dict],
    info: dict,
    manifest: dict,
    node_loss_report: dict,
    auto_pool_report: dict,
    provider_files: dict[str, bytes] | None = None,
    extra_files: dict[str, bytes] | None = None,
    expected_base_sha: str | None = None,
    stats_document: dict | None = None,
) -> str:
    """Publish YAML, its exact exit evidence and its no-loss proof atomically.

    A pair of Contents API updates would create an intermediate revision whose
    YAML and audit cache disagree. Build one Git tree instead, and use a
    non-forced ref update so a concurrent CI release is never overwritten.
    """
    token = github_token()
    evidence_text = json.dumps(audit_rows, ensure_ascii=False, separators=(",", ":"))
    payloads = {
        "cloud-aggregate.yaml": yaml_text.encode("utf-8"),
        "output/cloud-aggregate-stats.json": (
            json.dumps(info if stats_document is None else stats_document, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8"),
        "exit-audit-cache.json": evidence_text.encode("utf-8"),
        "output/build-input-manifest.json": (
            json.dumps(manifest, ensure_ascii=False) + "\n"
        ).encode("utf-8"),
        "output/node-loss-audit.json": (
            json.dumps(node_loss_report, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8"),
        "output/auto-pool-evidence-audit.json": (
            json.dumps(auto_pool_report, ensure_ascii=False, indent=2) + "\n"
        ).encode("utf-8"),
    }
    assert provider_files, "remote release requires actual fetched-node provider files"
    payloads.update(provider_files)
    payloads.update(legacy_entry_aliases(yaml_text, provider_files))
    if extra_files:
        for path, data in extra_files.items():
            assert path and not path.startswith(("/", "\\")) and ".." not in Path(path).parts
            assert path not in payloads, f"extra release file collides with generated artifact: {path}"
            payloads[path] = data
    api_base = f"/repos/{REPO_OWNER}/{REPO_NAME}"
    blobs: dict[str, str] = {}
    for path, data in payloads.items():
        status, response = gh_api("POST", f"{api_base}/git/blobs", {
            "content": base64.b64encode(data).decode("ascii"),
            "encoding": "base64",
        }, token=token)
        if status not in (200, 201) or not isinstance(response, dict) or not response.get("sha"):
            raise RuntimeError(f"failed to create release blob for {path}: HTTP {status}")
        blobs[path] = response["sha"]
    last_error = ""
    for attempt in range(5):
        try:
            _status, ref = gh_api("GET", f"{api_base}/git/ref/heads/main", token=token)
            parent_sha = ref["object"]["sha"]
            if attempt == 0 and expected_base_sha and parent_sha != expected_base_sha:
                raise StaleReleaseSnapshot(
                    "release base changed; refusing to retry this stale generated snapshot: "
                    f"expected={expected_base_sha} actual={parent_sha}"
                )
            if attempt > 0 and expected_base_sha:
                raise StaleReleaseSnapshot(
                    "concurrent main update requires a fresh audited build, not a stale-artifact retry"
                )
            _status, parent = gh_api("GET", f"{api_base}/git/commits/{parent_sha}", token=token)
            _status, tree = gh_api("POST", f"{api_base}/git/trees", {
                "base_tree": parent["tree"]["sha"],
                "tree": [
                    {"path": path, "mode": "100644", "type": "blob", "sha": sha}
                    for path, sha in sorted(blobs.items())
                ],
            }, token=token)
            _status, commit = gh_api("POST", f"{api_base}/git/commits", {
                "message": f"chore: sync cloud aggregate and paired exit evidence ({info['total_inline_nodes']} nodes)",
                "tree": tree["sha"],
                "parents": [parent_sha],
                "committer": {"name": "jjh126uxx-dot", "email": "41898282+github-actions[bot]@users.noreply.github.com"},
            }, token=token)
            gh_api("PATCH", f"{api_base}/git/refs/heads/main", {
                "sha": commit["sha"], "force": False,
            }, token=token)
            return commit["sha"]
        except StaleReleaseSnapshot:
            raise
        except Exception as exc:
            last_error = str(exc)
            if attempt == 4:
                break
            time.sleep(2 + attempt * 2)
    raise RuntimeError(f"atomic cloud release failed without overwriting concurrent main: {last_error}")


def public_cache_status() -> dict[str, dict[str, Any]]:
    """Observe all three fixed public URLs after a release.

    A successful purge request does not prove jsDelivr's testing-only
    Cloudflare hostname invalidated its independent cached copy. Persist the
    bytes and caching headers instead of claiming that all three are current.
    This is a bounded best-effort observation, not a second publishing step.
    """
    urls = {
        "raw": CLOUD_URL,
        "cdn": f"https://cdn.jsdelivr.net/gh/{REPO_OWNER}/{REPO_NAME}@main/cloud-aggregate.yaml",
        "testingcf": f"https://testingcf.jsdelivr.net/gh/{REPO_OWNER}/{REPO_NAME}@main/cloud-aggregate.yaml",
    }
    observed: dict[str, dict[str, Any]] = {}
    for name, url in urls.items():
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "FlClash-Cloud-Sync"})
            with urllib.request.urlopen(request, timeout=60) as response:
                payload = response.read()
                headers = response.headers
            observed[name] = {
                "url": url,
                "reachable": True,
                "bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "age": headers.get("Age"),
                "cf_cache_status": headers.get("cf-cache-status"),
                "cache_status_known_only": True,
            }
        except Exception as exc:
            observed[name] = {"url": url, "reachable": False, "error": str(exc)[:300]}
    return observed


def sync_cloud(dry_run: bool = False, force_push: bool = False) -> dict:
    started = time.time()
    reload_release_inputs_if_changed()
    expected_base_sha = None
    if not dry_run:
        _status, ref = gh_api("GET", f"/repos/{REPO_OWNER}/{REPO_NAME}/git/ref/heads/main")
        expected_base_sha = ref["object"]["sha"]
    source_docs, branch_snaps = read_local_source_snapshots()
    require_complete_sources(source_docs)
    audit_rows = bca.load_audit_rows()
    # Refresh uncached/stale connections in an isolated local core. This writes
    # only our audit cache, never original profiles, DB, TUN, or active core.
    if os.environ.get("SKIP_LOCAL_EXIT_AUDIT") != "1":
        unique: dict[str, dict] = {}
        for _source, doc, _tag in source_docs:
            for raw in doc.get("proxies") or []:
                if not isinstance(raw, dict) or bca.is_info_entry(raw):
                    continue
                node = bca.clean_base_node(raw)
                unique.setdefault(bca.build.node_key(node), node)
        ordered = sorted(unique.items(), key=lambda kv: bca.audit_candidate_sort_key(kv, audit_rows))
        runtime = REPO.parent / "local-runtime"
        sys.path.insert(0, str(runtime))
        import pool_engine as pe
        refreshed = pe._run_native_audit(
            ordered, pe.PUBLIC_AUDIT_CACHE, pe.PUBLIC_DNS_CACHE,
            budget=int(os.environ.get("LOCAL_EXIT_AUDIT_BUDGET", "3000")),
            consensus=True,
        )
        # A separated second pass upgrades only unchanged country/IP routes.
        # Dynamic or changed exits stay visible manually but cannot auto-route.
        wait_seconds = max(60, int(os.environ.get("LOCAL_STABILITY_WAIT_SECONDS", "65")))
        log(f"stability round 2 waits {wait_seconds}s; primary FlClash/TUN/system proxy remain untouched")
        time.sleep(wait_seconds)
        audit_rows = bca.load_audit_rows()
        ordered = sorted(unique.items(), key=lambda kv: bca.audit_candidate_sort_key(kv, audit_rows))
        refreshed = pe._run_native_audit(
            ordered, pe.PUBLIC_AUDIT_CACHE, pe.PUBLIC_DNS_CACHE,
            budget=int(os.environ.get("LOCAL_EXIT_AUDIT_BUDGET", "3000")),
            consensus=True,
        )
        bca.merge_audit_cache(REPO / "exit-audit-cache.json", audit_rows, refreshed)
        audit_rows = bca.load_audit_rows()
    # Use the same post-audit clock for inline and remote-provider gates. A
    # pre-audit timestamp incorrectly expires the evidence just measured and
    # can turn all valid automatic pools into empty REJECT groups.
    evidence_now = time.time()
    cfg = bca.build_from_documents(
        source_docs, audit_rows, geo_cache_dir=REPO / ".cache", now=evidence_now,
    )
    info = bca.validate_cloud_layout(cfg)
    auto_report = audit_auto_pools(cfg, audit_rows, now=evidence_now)
    result_auto = {
        "groups_checked": auto_report["groups_checked"],
        "members_checked": auto_report["members_checked"],
        "errors": auto_report["errors"][:20],
    }
    assert auto_report["passed"], (
        "refusing to publish an unverified or wrong-country automatic pool: "
        + json.dumps(result_auto, ensure_ascii=False)
    )
    log(
        f"automatic-pool evidence gate PASS: groups={auto_report['groups_checked']} "
        f"members={auto_report['members_checked']}"
    )
    # Hard gate: verify NO real node from any of the source snapshots is missing in cloud yaml.
    nn_report = nnl.audit_cloud_yaml(cfg, source_docs, audit_rows=audit_rows)
    assert nn_report["ok"], f"node loss detected in local sync before push: {nn_report['missing_details_sample']}"
    log(f"node-loss audit PASS: cloud={nn_report['cloud_inline_nodes']} expected_sum={nn_report['expected_distinct_named_nodes_sum']} across {nn_report['sources_count']} sources")
    manifest, manifest_docs = bca.build_input_manifest(source_docs)
    manifest_report = nnl.audit_cloud_yaml(cfg, manifest_docs, audit_rows=audit_rows)
    assert manifest_report["ok"] and manifest_report["sources_count"] == 46, (
        "release manifest does not match the built nodes"
    )
    shell, remote_payloads = remote_provider_documents(cfg)
    transport_info = validate_remote_release(shell, cfg, remote_payloads)
    # Audit the exact shell and provider bytes; no transport rewrite can erase
    # a source, a manually selectable node, or an automatic-pool guarantee.
    provider_files = serialize_remote_providers(remote_payloads)
    remote_audit_cfg = shell_with_provider_payloads(shell, remote_payloads)
    remote_loss = nnl.audit_cloud_yaml(remote_audit_cfg, manifest_docs, audit_rows=audit_rows)
    assert remote_loss["ok"] and remote_loss["sources_count"] == 46
    remote_auto = audit_auto_pools(remote_audit_cfg, audit_rows, now=evidence_now)
    assert remote_auto["passed"], "remote automatic-pool evidence changed: " + json.dumps({
        "groups_checked": remote_auto["groups_checked"],
        "members_checked": remote_auto["members_checked"],
        "errors": remote_auto["errors"][:20],
    }, ensure_ascii=False)
    yaml_text = yaml.safe_dump(shell, allow_unicode=True, sort_keys=False, width=10_000)
    alias_files = legacy_entry_aliases(yaml_text, provider_files)
    info = {**info, **transport_info}
    manifest_report = remote_loss
    auto_report = remote_auto
    # Hard guard: private token/URL must never appear in output
    for bad in (("spin" + "plus"),):
        assert bad not in yaml_text.lower(), f"private token/keyword {bad} found in cloud yaml"
    # Generic check: no private subscription token query parameter embedded in node fields
    for n in cfg.get("proxies") or []:
        for v in n.values():
            if isinstance(v, str):
                assert not re.search(r"[?&](?:token|api_key|access_token)=", v, re.I), "token-like query param in node"

    local_mihomo_precheck(yaml_text)
    evidence_text = json.dumps(audit_rows, ensure_ascii=False, separators=(",", ":"))
    release_digest = hashlib.sha256()
    for path, content in sorted({"cloud-aggregate.yaml": yaml_text.encode("utf-8"), **provider_files}.items()):
        release_digest.update(path.encode("utf-8") + b"\0" + content + b"\0")
    digest = release_digest.hexdigest()
    prev_state = {}
    if STATE_FILE.exists():
        try:
            prev_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            prev_state = {}

    result = {
        "validation": info,
        "sha256": digest,
        "cloud_url": CLOUD_URL,
        "elapsed_sec": round(time.time() - started, 1),
        "pushed": False,
        "snapshots_pushed": False,
    }
    if dry_run:
        # A process-unique generation directory plus one atomic ready marker
        # prevents a concurrent test from mixing this shell with older source
        # metadata or provider bytes.
        generation_dir = Path(tempfile.mkdtemp(prefix="cloud-aggregate-dry-run-"))
        out = generation_dir / "cloud-aggregate.yaml"
        out.write_bytes(yaml_text.encode("utf-8"))
        provider_dir = generation_dir / "providers"
        provider_dir.mkdir(parents=True, exist_ok=True)
        for path, raw in provider_files.items():
            (provider_dir / Path(path).name).write_bytes(raw)
        dry_state = {
            "schema": "cloud-aggregate-dry-run-inputs-v1",
            "evidence_now": evidence_now,
            "shell_sha256": hashlib.sha256(yaml_text.encode("utf-8")).hexdigest(),
            "evidence_sha256": audit_rows_sha256(audit_rows),
            "release_digest": digest,
            "sources": [
                {"key": source["key"], "fetch": tag, "nodes_sha256": source_nodes_sha256(document)}
                for source, document, tag in source_docs
            ],
        }
        (generation_dir / "inputs.json").write_text(
            json.dumps(dry_state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
        )
        ready = Path(tempfile.gettempdir()) / "cloud-aggregate-dry-run-generation.json"
        temporary_ready = ready.with_name(f"{ready.name}.{os.getpid()}.tmp")
        temporary_ready.write_text(json.dumps({
            "directory": str(generation_dir), "release_digest": digest,
        }), encoding="utf-8")
        os.replace(temporary_ready, ready)
        result["dry_run_file"] = str(out)
        result["dry_run_provider_dir"] = str(provider_dir)
        result["dry_run_inputs"] = str(generation_dir / "inputs.json")
        log(f"dry run built: {info}, yaml={len(yaml_text)} bytes")
        return result

    if not force_push and prev_state.get("sha256") == digest and prev_state.get("pushed"):
        # A code-only repair can add compatibility entries without rebuilding
        # or dropping any of the current nodes.
        if not all(path in prev_state.get("published_paths", [])
                   for path in alias_files):
            log("compatibility entry files missing from previous release; publishing them without a rebuild")
            result["commit_sha"] = push_atomic_release(
                yaml_text, audit_rows, info, manifest, manifest_report, auto_report,
                provider_files=provider_files,
                expected_base_sha=expected_base_sha,
            )
            result["pushed"] = True
            prev_state.update({"sha256": digest, "pushed": True,
                               "published_paths": ["cloud-aggregate.yaml", *provider_files, *alias_files]})
            STATE_FILE.write_text(json.dumps(prev_state, ensure_ascii=False, indent=2), encoding="utf-8")
            return result
        log(f"content unchanged since last push ({info['total_inline_nodes']} nodes); skipping commit push")
        return result

    # One atomic commit for both files; no worktree or local checkout mutation.
    result["commit_sha"] = push_atomic_release(
        yaml_text, audit_rows, info, manifest, manifest_report, auto_report,
        provider_files=provider_files,
        expected_base_sha=expected_base_sha,
    )
    result["pushed"] = True
    log(f"pushed cloud-aggregate.yaml and paired exit evidence atomically: commit={result['commit_sha'][:10]}")

    # Do not repeatedly call the unreliable/throttled branch purge endpoint.
    # The URLs are unchanged; acceptance is based on their actual bytes.
    result["public_cache_status"] = public_cache_status()
    log("public cache observation: " + json.dumps(result["public_cache_status"], ensure_ascii=False))

    push_snapshots_branch(branch_snaps)
    result["snapshots_pushed"] = True
    trigger_cloud_action()
    STATE_FILE.write_text(json.dumps({"sha256": digest, "pushed": True,
                                      "published_paths": ["cloud-aggregate.yaml", *provider_files, *alias_files],
                                      "synced_at_utc": datetime.now(timezone.utc).isoformat(), "info": info}, ensure_ascii=False, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    dry = "--dry-run" in sys.argv
    force = "--force" in sys.argv
    res = sync_cloud(dry_run=dry, force_push=force)
    print(json.dumps(res, ensure_ascii=False, indent=2))

