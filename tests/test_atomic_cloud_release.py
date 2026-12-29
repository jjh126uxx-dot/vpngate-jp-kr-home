import base64
import json
import unittest
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock
from unittest.mock import patch

import sync_cloud_from_local as sync
from verify_cloud_auto_pools import audit_auto_pools


class AtomicCloudReleaseTests(unittest.TestCase):
    def test_release_reload_also_refreshes_native_probe_transport(self):
        stamp = sync._loaded_release_input_stamp
        try:
            sync._loaded_release_input_stamp = None
            sync.reload_release_inputs_if_changed()
            self.assertIs(sync.bca.build, __import__("build_flclash_aggregate"))
            self.assertTrue(callable(sync.native_audit.default_tls_context))
            self.assertIsNotNone(sync._loaded_release_input_stamp)
            self.assertTrue(any(path.name == "native_core_audit.py" for path in (
                Path(sync.bca.__file__), Path(sync.remote_release.__file__),
                Path(sync.nnl.__file__), Path(sync.native_audit.__file__),
            )))
        finally:
            sync._loaded_release_input_stamp = stamp

    def test_dry_run_source_manifest_restores_order_and_rejects_changed_nodes(self):
        documents = [
            ({"key": "private"}, {"proxies": [{"name": "private", "port": 1}]}, "local"),
            ({"key": "public"}, {"proxies": [{"name": "public", "port": 2}]}, "local"),
        ]
        state = {"sources": [
            {"key": source["key"], "fetch": tag, "nodes_sha256": sync.source_nodes_sha256(document)}
            for source, document, tag in documents
        ]}
        restored = sync.restore_dry_run_source_order(list(reversed(documents)), state)
        self.assertEqual([source["key"] for source, _doc, _tag in restored], ["private", "public"])
        self.assertEqual([tag for _source, _doc, tag in restored], ["local", "local"])
        documents[1][1]["proxies"][0]["port"] = 3
        with self.assertRaisesRegex(AssertionError, "source nodes changed"):
            sync.restore_dry_run_source_order(documents, state)

    def test_alias_generation_follows_yaml_serialization(self):
        source = Path(sync.__file__).read_text(encoding="utf-8")
        function = source[source.index("def sync_cloud("):source.index('if __name__ == "__main__":')]
        self.assertLess(function.index("yaml_text = yaml.safe_dump"),
                        function.index("alias_files = legacy_entry_aliases"))
        self.assertLess(function.index("alias_files = legacy_entry_aliases"),
                        function.index("local_mihomo_precheck(yaml_text)"))

    def test_ci_does_not_overwrite_local_audited_release_by_default(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "update-cloud-aggregate.yml").read_text(encoding="utf-8")
        self.assertIn("publish_verified_rebuild", workflow)
        self.assertIn('if [ "${{ github.event.inputs.publish_verified_rebuild }}" != "true" ]', workflow)
        self.assertLess(workflow.index('!= "true"'), workflow.index("git push origin HEAD:main"))
        self.assertNotIn("https://purge.jsdelivr.net/", workflow)

    def test_legacy_workflow_cannot_publish_a_second_pool_layout(self):
        workflow = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "update-flclash-aggregate.yml").read_text(encoding="utf-8")
        self.assertNotIn("build_flclash_aggregate.py", workflow)
        self.assertNotIn("git push", workflow)
        self.assertIn("legacy_entry_aliases", workflow)

    def test_legacy_entry_aliases_preserve_the_audited_transport_exactly(self):
        shell = "proxies: []\nproxy-providers:\n  pool_top:\n    type: http\nproxy-groups:\n- name: 🏠 住宅\n- name: 🇸🇬 新加坡\n- name: 自动\n  type: url-test\n  fixed: ''\nrules:\n- MATCH,🧭 节点总控\n"
        providers = {"providers/pool_top.yaml": b"proxies: []\n"}
        aliases = sync.legacy_entry_aliases(shell, providers)
        self.assertEqual(set(aliases), {"flclash-aggregate.yaml", "output/flclash-aggregate.yaml"})
        self.assertTrue(all(raw == shell.encode() for raw in aliases.values()))
        with self.assertRaises(AssertionError):
            sync.legacy_entry_aliases(shell.replace("MATCH,🧭 节点总控", "MATCH,DIRECT"), providers)
        with self.assertRaises(AssertionError):
            sync.legacy_entry_aliases(shell.replace("fixed: ''", "fixed: bad-node"), providers)

    def setUp(self):
        self.yaml = "proxies: []\nproxy-providers:\n  pool_top:\n    type: http\nproxy-groups:\n- name: 🏠 住宅\n- name: 🇸🇬 新加坡\nrules:\n- MATCH,🧭 节点总控\n"
        self.rows = {"node": {"country": "SG", "stability_history": [{}, {}]}}
        self.blobs = {}
        self.calls = []
        self.parent = {"sha": "parent1", "tree": {"sha": "base-tree"}}
        self.commit_number = 0
        self.force_values = []

    def api(self, method, path, body=None, token=None):
        self.calls.append((method, path, body))
        self.assertEqual(token, "test-token")
        if method == "POST" and path.endswith("/git/blobs"):
            raw = base64.b64decode(body["content"])
            sha = "blob" + str(len(self.blobs))
            self.blobs[sha] = raw
            return 201, {"sha": sha}
        if method == "GET" and path.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": "parent1"}}
        if method == "GET" and path.endswith("/git/commits/parent1"):
            return 200, self.parent
        if method == "POST" and path.endswith("/git/trees"):
            self.assertEqual(body["base_tree"], "base-tree")
            self.assertEqual({x["path"] for x in body["tree"]}, {
                "cloud-aggregate.yaml", "exit-audit-cache.json",
                "output/build-input-manifest.json", "output/node-loss-audit.json",
                "output/auto-pool-evidence-audit.json", "output/cloud-aggregate-stats.json",
                "providers/pool_top.yaml",
                "flclash-aggregate.yaml", "output/flclash-aggregate.yaml",
            })
            return 201, {"sha": "release-tree"}
        if method == "POST" and path.endswith("/git/commits"):
            self.commit_number += 1
            return 201, {"sha": f"release{self.commit_number}", "tree": body["tree"], "parents": body["parents"]}
        if method == "PATCH" and path.endswith("/git/refs/heads/main"):
            self.force_values.append(body["force"])
            return 200, {"object": {"sha": body["sha"]}}
        raise AssertionError((method, path))

    def test_yaml_and_evidence_share_one_non_forced_commit(self):
        shell = self.yaml
        with patch.object(sync, "github_token", return_value="test-token"), patch.object(sync, "gh_api", side_effect=self.api):
            commit = sync.push_atomic_release(shell, self.rows, {"total_inline_nodes": 1}, {"sources": []}, {"ok": True}, {"passed": True}, provider_files={"providers/pool_top.yaml": b"proxies: []\n"})
        self.assertEqual(commit, "release1")
        self.assertEqual(self.force_values, [False])
        self.assertEqual(self.blobs["blob0"], shell.encode())
        self.assertEqual(json.loads(self.blobs["blob2"]), self.rows)
        self.assertIn("output/build-input-manifest.json", json.dumps(self.calls))
        self.assertEqual(self.blobs["blob7"], shell.encode())
        self.assertEqual(self.blobs["blob8"], shell.encode())
        commit_calls = [x for x in self.calls if x[0] == "POST" and x[1].endswith("/git/commits")]
        self.assertEqual(len(commit_calls), 1)

    def test_code_and_generated_release_share_one_commit(self):
        original = self.api

        def with_code(method, path, body=None, token=None):
            if method == "POST" and path.endswith("/git/trees"):
                self.assertIn("scripts/build_cloud_aggregate.py", {x["path"] for x in body["tree"]})
                return 201, {"sha": "release-tree"}
            return original(method, path, body, token)

        with patch.object(sync, "github_token", return_value="test-token"), \
                patch.object(sync, "gh_api", side_effect=with_code):
            sync.push_atomic_release(
                self.yaml, self.rows, {"total_inline_nodes": 1}, {"sources": []},
                {"ok": True}, {"passed": True},
                provider_files={"providers/pool_top.yaml": b"proxies: []\n"},
                extra_files={"scripts/build_cloud_aggregate.py": b"# fixed\n"},
                stats_document={"validation": {"total_inline_nodes": 1}, "sources": []},
            )
            self.assertIn(b"# fixed\n", self.blobs.values())
            stats = next(raw for raw in self.blobs.values() if raw.startswith(b'{\n  "validation"'))
            self.assertEqual(json.loads(stats)["sources"], [])
            with self.assertRaises(AssertionError):
                sync.push_atomic_release(
                    self.yaml, self.rows, {"total_inline_nodes": 1}, {"sources": []},
                    {"ok": True}, {"passed": True},
                    provider_files={"providers/pool_top.yaml": b"proxies: []\n"},
                    extra_files={"cloud-aggregate.yaml": b"overwrite"},
                )

    def test_concurrent_ref_update_retries_without_force(self):
        shell = self.yaml
        attempts = [0]
        original = self.api

        def flaky(method, path, body=None, token=None):
            if method == "PATCH" and path.endswith("/git/refs/heads/main"):
                attempts[0] += 1
                if attempts[0] == 1:
                    self.force_values.append(body["force"])
                    raise RuntimeError("non-fast-forward")
            return original(method, path, body, token)

        with patch.object(sync, "github_token", return_value="test-token"), patch.object(sync, "gh_api", side_effect=flaky), patch.object(sync.time, "sleep"):
            commit = sync.push_atomic_release(shell, self.rows, {"total_inline_nodes": 1}, {"sources": []}, {"ok": True}, {"passed": True}, provider_files={"providers/pool_top.yaml": b"proxies: []\n"})
        self.assertEqual(commit, "release2")
        self.assertEqual(self.force_values, [False, False])

    def test_known_base_never_retries_stale_generated_artifacts(self):
        original = self.api

        def newer(method, path, body=None, token=None):
            if method == "GET" and path.endswith("/git/ref/heads/main"):
                return 200, {"object": {"sha": "newer-main"}}
            return original(method, path, body, token)

        with patch.object(sync, "github_token", return_value="test-token"), \
                patch.object(sync, "gh_api", side_effect=newer), \
                patch.object(sync.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "release base changed"):
                sync.push_atomic_release(
                    self.yaml, self.rows, {"total_inline_nodes": 1}, {"sources": []},
                    {"ok": True}, {"passed": True},
                    provider_files={"providers/pool_top.yaml": b"proxies: []\n"},
                    expected_base_sha="old-main",
                )
        sleep.assert_not_called()

    def test_testingcf_is_observed_not_assumed_purged(self):
        response = MagicMock()
        response.read.return_value = b"cached-yaml"
        response.headers = {"Age": "17805", "cf-cache-status": "HIT"}
        context = MagicMock()
        context.__enter__.return_value = response
        context.__exit__.return_value = False
        with patch.object(sync.urllib.request, "urlopen", return_value=context):
            status = sync.public_cache_status()
        self.assertEqual(set(status), {"raw", "cdn", "testingcf"})
        self.assertEqual(status["testingcf"]["age"], "17805")
        self.assertTrue(status["testingcf"]["cache_status_known_only"])
        self.assertNotIn("purged", status["testingcf"])

    def test_release_gate_rejects_expired_and_wrong_country_members(self):
        node = {"name": "[SG] test", "type": "ss", "server": "example.com",
                "port": 443, "cipher": "aes-128-gcm", "password": "secret"}
        key = sync.bca.build.node_key(sync.bca.clean_base_node(node))
        row = {
            "alive": True, "country": "SG", "exit_ip": "192.0.2.10",
            "checked_at": 10_000, "probe": "test",
            "observations": {
                "a": {"alive": True, "country": "SG", "exit_ip": "192.0.2.10", "rtt_ms": 10, "checked_at": 10_000},
                "b": {"alive": True, "country": "SG", "exit_ip": "192.0.2.10", "rtt_ms": 20, "checked_at": 10_000},
            },
            "stability_history": [
                {"country": "SG", "exit_ip": "192.0.2.10", "checked_at": 9_000, "rtt_ms": 10},
                {"country": "SG", "exit_ip": "192.0.2.10", "checked_at": 10_000, "rtt_ms": 10},
            ],
        }
        doc = {"proxy-groups": [{"name": "🇸🇬 新加坡 · 自动选择", "type": "url-test", "use": ["pool"]}],
               "proxy-providers": {"pool": {"payload": [node]}}}
        valid = audit_auto_pools(doc, {key: row}, now=10_000)
        self.assertTrue(valid["passed"])
        expired = audit_auto_pools(doc, {key: row}, now=90_000)
        self.assertFalse(expired["passed"])
        self.assertEqual(expired["errors"][0]["reason"], "unverified_or_dynamic")
        wrong = dict(row)
        wrong["country"] = "US"
        wrong["observations"] = {k: dict(v, country="US") for k, v in row["observations"].items()}
        wrong["stability_history"] = [dict(x, country="US") for x in row["stability_history"]]
        rejected = audit_auto_pools(doc, {key: wrong}, now=10_000)
        self.assertFalse(rejected["passed"])
        self.assertEqual(rejected["errors"][0]["reason"], "wrong_country")

    def test_original_bad_commit_fails_the_new_gate(self):
        repo = Path(__file__).resolve().parent.parent
        bad = "0f2ee148c7436f484422df532350ed1b9444d728"
        try:
            raw = subprocess.check_output(["git", "-C", str(repo), "show", bad + ":cloud-aggregate.yaml"])
            evidence = subprocess.check_output(["git", "-C", str(repo), "show", bad + ":exit-audit-cache.json"], text=True)
            committed_at = int(subprocess.check_output(
                ["git", "-C", str(repo), "show", "-s", "--format=%ct", bad], text=True,
            ).strip())
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("historical regression commit is not available in this checkout")
        import yaml
        doc = yaml.load(raw, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        report = audit_auto_pools(doc, json.loads(evidence), now=committed_at)
        self.assertFalse(report["passed"])
        self.assertGreaterEqual(len(report["errors"]), 14)

    def test_node_snapshot_preserves_passwords_without_source_urls(self):
        secret = "a" * 32
        snapshots = {"01-source": {"last_update_epoch": 1, "updated_at_utc": "test", "doc": {"proxies": [{
            "name": "kept", "type": "ss", "server": "192.0.2.1", "port": 443,
            "cipher": "aes-128-gcm", "password": secret,
        }]}}}
        calls = []

        def api(method, path, body=None, token=None):
            calls.append((method, path, body))
            if method == "GET" and "/git/ref/" in path:
                raise RuntimeError("new snapshot branch")
            if method == "POST" and path.endswith("/git/trees"):
                return 201, {"sha": "tree"}
            if method == "POST" and path.endswith("/git/commits"):
                return 201, {"sha": "commit"}
            if method == "POST" and path.endswith("/git/refs"):
                return 201, {"ref": "refs/heads/local-snapshots"}
            raise AssertionError((method, path))

        with patch.object(sync, "github_token", return_value="test-token"), patch.object(sync, "gh_api", side_effect=api):
            sync.push_snapshots_branch(snapshots)
        tree = next(body for method, path, body in calls if method == "POST" and path.endswith("/git/trees"))
        text = tree["tree"][0]["content"]
        self.assertIn(secret, text)
        import yaml
        self.assertEqual(yaml.safe_load(text)["proxies"][0]["password"], secret)
        self.assertNotIn("subscription", text)

    def test_residential_automatic_pool_is_also_verified(self):
        node = {"name": "🏠 [SG] home", "type": "ss", "server": "example.com",
                "port": 443, "cipher": "aes-128-gcm", "password": "secret"}
        key = sync.bca.build.node_key(sync.bca.clean_base_node(node))
        row = {"alive": True, "country": "US", "exit_ip": "192.0.2.10",
               "checked_at": 10_000, "observations": {
                   "a": {"alive": True, "country": "US", "exit_ip": "192.0.2.10"},
                   "b": {"alive": True, "country": "US", "exit_ip": "192.0.2.10"},
               }, "stability_history": [
                   {"country": "US", "exit_ip": "192.0.2.10", "checked_at": 9_000},
                   {"country": "US", "exit_ip": "192.0.2.10", "checked_at": 10_000},
               ]}
        doc = {"proxy-groups": [{"name": "🏠 新加坡 · 自动选择", "type": "url-test", "use": ["pool"]}],
               "proxy-providers": {"pool": {"payload": [node]}}}
        report = audit_auto_pools(doc, {key: row}, now=10_000)
        self.assertFalse(report["passed"])
        self.assertEqual(report["errors"][0]["reason"], "wrong_country")
        global_doc = {"proxy-groups": [{"name": "🚀 自动选择", "type": "url-test", "use": ["pool"]}],
                      "proxy-providers": doc["proxy-providers"]}
        self.assertFalse(audit_auto_pools(global_doc, {key: row}, now=10_000)["passed"])

    def test_temporary_empty_source_uses_last_good_snapshot(self):
        import tempfile
        source = {"key": "11-f0rc3run", "label": "cached", "url": "https://unused.invalid/source"}
        cached = {"proxies": [{"name": "kept", "type": "ss", "server": "192.0.2.1", "port": 443,
                               "cipher": "aes-128-gcm", "password": "secret"}]}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sync, "DATA", Path(tmp) / "com.follow" / "clash"), \
                patch.object(sync, "REPO", Path(tmp)), patch.object(sync.bca.build, "load_source", return_value=({}, {"fetch": "failed"})):
            data = Path(tmp) / "com.follow" / "clash"
            (data / "profiles").mkdir(parents=True)
            import sqlite3
            connection = sqlite3.connect(data / "database.sqlite")
            connection.execute("CREATE TABLE profiles (id TEXT, label TEXT, url TEXT, last_update_date INTEGER, type TEXT, auto_update INTEGER, auto_update_duration_millis INTEGER)")
            connection.execute("INSERT INTO profiles VALUES (?,?,?,?,?,?,?)", ("p", "cached", source["url"], 1, "url", 1, 86400000))
            connection.commit()
            connection.close()
            (Path(tmp) / "sources.json").write_text(json.dumps([source]), encoding="utf-8")
            cache = Path(tmp) / ".cache" / "flclash-sources"
            cache.mkdir(parents=True)
            import yaml
            (cache / "11-f0rc3run.yaml").write_text(yaml.safe_dump(cached), encoding="utf-8")
            docs, _snapshots = sync.read_local_source_snapshots()
        self.assertEqual([tag for _source, _doc, tag in docs], ["repo-cache-fallback"])
        self.assertEqual(docs[0][1]["proxies"][0]["name"], "kept")

    def test_empty_private_local_snapshot_uses_cache_without_url_keyerror(self):
        """A private profile is not a public source and has no URL in sources.json."""
        import sqlite3
        import tempfile
        import yaml

        private_url = "https://private.invalid/subscription?token=not-published"
        public_sources = [
            {"key": f"fixture-source-{index:02d}", "label": "fixture", "url": f"https://unused.invalid/{index}"}
            for index in range(45)
        ]
        cached = {"proxies": [{
            "name": "private cached node", "type": "ss", "server": "192.0.2.9",
            "port": 443, "cipher": "aes-128-gcm", "password": "secret",
        }]}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sync, "DATA", Path(tmp) / "com.follow" / "clash"), \
                patch.object(sync, "REPO", Path(tmp)), \
                patch.object(sync.bca.build, "load_source") as public_loader:
            data = Path(tmp) / "com.follow" / "clash"
            (data / "profiles").mkdir(parents=True)
            connection = sqlite3.connect(data / "database.sqlite")
            connection.execute(
                "CREATE TABLE profiles (id TEXT, label TEXT, url TEXT, "
                "last_update_date INTEGER, type TEXT, auto_update INTEGER, "
                "auto_update_duration_millis INTEGER)"
            )
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?,?,?,?,?)",
                ("private", "private", private_url, 1, "url", 1, 86400000),
            )
            connection.execute(
                "INSERT INTO profiles VALUES (?,?,?,?,?,?,?)",
                ("private-copy", "private duplicate", private_url, 1, "url", 1, 86400000),
            )
            connection.commit()
            connection.close()
            (data / "profiles" / "private.yaml").write_text("proxies: []\n", encoding="utf-8")
            (Path(tmp) / "sources.json").write_text(json.dumps(public_sources), encoding="utf-8")
            cache = Path(tmp) / ".cache" / "flclash-sources"
            cache.mkdir(parents=True)
            (cache / "01-source.yaml").write_text(yaml.safe_dump(cached), encoding="utf-8")

            docs, snapshots = sync.read_local_source_snapshots()
            complete_docs = [*docs, *((source, cached, "fixture-public") for source in public_sources)]
            sync.require_complete_sources(complete_docs)

        public_loader.assert_not_called()
        self.assertEqual(len(docs), 1)
        self.assertEqual(len(complete_docs), 46)
        source, doc, tag = docs[0]
        self.assertEqual(source["key"], "01-source")
        self.assertEqual(doc["proxies"][0]["name"], "private cached node")
        self.assertEqual(tag, "direct-upstream-fallback-local-cache-private")
        self.assertEqual(snapshots["01-source"]["doc"]["proxies"][0]["name"], "private cached node")
        self.assertNotIn(private_url, repr(snapshots))

    def test_duplicate_private_profile_prefers_its_nonempty_local_snapshot(self):
        import sqlite3
        import tempfile
        import yaml

        private_url = "https://private.invalid/subscription?token=not-published"
        node = {"name": "fresh private local", "type": "ss", "server": "192.0.2.8",
                "port": 443, "cipher": "aes-128-gcm", "password": "secret"}
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sync, "DATA", Path(tmp) / "com.follow" / "clash"), \
                patch.object(sync, "REPO", Path(tmp)), \
                patch.object(sync.bca.build, "load_source") as public_loader:
            data = Path(tmp) / "com.follow" / "clash"
            (data / "profiles").mkdir(parents=True)
            connection = sqlite3.connect(data / "database.sqlite")
            connection.execute(
                "CREATE TABLE profiles (id TEXT, label TEXT, url TEXT, "
                "last_update_date INTEGER, type TEXT, auto_update INTEGER, "
                "auto_update_duration_millis INTEGER)"
            )
            connection.executemany(
                "INSERT INTO profiles VALUES (?,?,?,?,?,?,?)",
                [("a", "empty copy", private_url, 1, "url", 1, 86400000),
                 ("b", "fresh copy", private_url, 2, "url", 1, 86400000),
                 ("c", "another empty copy", private_url, 1, "url", 1, 86400000)],
            )
            connection.commit()
            connection.close()
            for pid, nodes in (("a", []), ("b", [node]), ("c", [])):
                (data / "profiles" / f"{pid}.yaml").write_text(
                    yaml.safe_dump({"proxies": nodes}), encoding="utf-8",
                )
            (Path(tmp) / "sources.json").write_text("[]", encoding="utf-8")
            docs, snapshots = sync.read_local_source_snapshots()

        public_loader.assert_not_called()
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0][2], "flclash-local-snapshot")
        self.assertEqual(docs[0][1]["proxies"][0]["name"], "fresh private local")
        self.assertEqual(snapshots["01-source"]["last_update_epoch"], 2)


if __name__ == "__main__":
    unittest.main()

