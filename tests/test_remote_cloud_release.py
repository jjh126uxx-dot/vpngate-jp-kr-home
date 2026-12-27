from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

import yaml

import build_cloud_aggregate as bca
import build_flclash_aggregate as base
import remote_cloud_release as remote
import verify_no_node_loss as nnl
from verify_cloud_auto_pools import audit_auto_pools
from exit_consensus import advance_stability, evidence_row


def sample_release():
    import time

    def dual_row(cc, ip, rtt):
        now = time.time()
        observations = {
            url: {"alive": True, "country": cc, "exit_ip": ip,
                  "rtt_ms": rtt, "checked_at": now}
            for url in ("http://ip-api.com/json/", "https://api.ip.sb/geoip")
        }
        previous = evidence_row(observations, now - 120, "test")
        return advance_stability(previous, evidence_row(observations, now, "test"))

    nodes = [
        {"name": "🇸🇬 新加坡 A", "type": "ss", "server": "192.0.2.1", "port": 443,
         "cipher": "aes-128-gcm", "password": "a"},
        {"name": "🇸🇬 新加坡 B", "type": "ss", "server": "192.0.2.2", "port": 443,
         "cipher": "aes-128-gcm", "password": "b"},
        {"name": "🇯🇵 日本 A", "type": "ss", "server": "192.0.2.3", "port": 443,
         "cipher": "aes-128-gcm", "password": "c"},
        {"name": "🇸🇬 新加坡家宽", "type": "ss", "server": "192.0.2.4", "port": 443,
         "cipher": "aes-128-gcm", "password": "d"},
    ]
    rows = {
        base.node_key(bca.clean_base_node(node)): dual_row("SG", f"198.51.100.{i+1}", 10+i)
        for i, node in enumerate(nodes) if i != 2
    }
    rows[base.node_key(bca.clean_base_node(nodes[2]))] = dual_row("JP", "198.51.100.9", 30)
    full = bca.build_from_documents([({"key": "test", "label": "test"}, {"proxies": nodes}, "test")], rows)
    bca.validate_cloud_layout(full)
    return full


class RemoteCloudReleaseTests(unittest.TestCase):
    def test_nodes_groups_and_pool_boundaries_survive_transport(self):
        full = sample_release()
        shell, payloads = remote.remote_provider_documents(full)
        info = remote.validate_remote_release(shell, full, payloads)
        self.assertEqual(info["total_inline_nodes"], 4)
        self.assertEqual(shell["proxies"], [])
        self.assertTrue(all(p["type"] == "http" for p in shell["proxy-providers"].values()))
        self.assertTrue(all(p["proxy"] == "DIRECT" for p in shell["proxy-providers"].values()))
        original_groups = {g["name"]: g for g in full["proxy-groups"]}
        for group in shell["proxy-groups"]:
            if group["type"] == "url-test":
                original = original_groups[group["name"]]
                self.assertEqual(group.get("use"), original.get("use"))
                self.assertEqual(group.get("filter"), original.get("filter"))
        reconstructed = remote.shell_with_provider_payloads(shell, payloads)
        self.assertEqual({n["name"] for n in reconstructed["proxy-providers"]["pool_top"]["payload"]},
                         {n["name"] for n in full["proxy-providers"]["pool_top"]["payload"]})

    def test_provider_round_trip_preserves_password_and_node_dict(self):
        full = sample_release()
        node = full["proxies"][0]
        node["password"] = "a" * 32
        _shell, payloads = remote.remote_provider_documents(full)
        files = remote.serialize_remote_providers(payloads)
        for name, document in payloads.items():
            parsed = yaml.load(files[f"providers/{name}.yaml"], Loader=yaml.CSafeLoader)
            self.assertEqual(parsed, document)

    def test_missing_fetched_provider_fails_closed(self):
        full = sample_release()
        shell, payloads = remote.remote_provider_documents(full)
        with self.assertRaisesRegex(AssertionError, "fetched payload"):
            audit_auto_pools(shell, {})
        with self.assertRaisesRegex(AssertionError, "remote provider documents"):
            nnl.audit_cloud_yaml(shell, [])

    def test_changed_provider_node_is_rejected_before_release(self):
        full = sample_release()
        shell, payloads = remote.remote_provider_documents(full)
        target = next(document for document in payloads.values() if document["proxies"])
        target["proxies"][0]["port"] += 1
        with self.assertRaisesRegex(AssertionError, "node changed during conversion"):
            remote.validate_remote_release(shell, full, payloads)

    def test_empty_fetched_automatic_pool_fails_closed(self):
        full = sample_release()
        shell, payloads = remote.remote_provider_documents(full)
        auto = next(g for g in shell["proxy-groups"]
                    if g["name"] == "🇯🇵 日本 · 自动选择")
        for provider_name in auto["use"]:
            payloads[provider_name]["proxies"] = [
                node for node in payloads[provider_name]["proxies"]
                if not node["name"].startswith("[JP] ")
            ]
        with self.assertRaisesRegex(AssertionError, "(?:empty fetched automatic pool|empty/duplicate country selector)"):
            remote.validate_remote_cloud_layout(shell, payloads)

    def test_residential_reject_selector_keeps_manual_nodes(self):
        full = sample_release()
        groups = {g["name"]: g for g in full["proxy-groups"]}
        label = "🏠 新加坡"
        auto_name = groups[label]["proxies"][0]
        replacement = bca.select_group(auto_name, ["REJECT"])
        full["proxy-groups"] = [replacement if g["name"] == auto_name else g
                                for g in full["proxy-groups"]]
        shell, payloads = remote.remote_provider_documents(full)
        remote_groups = {g["name"]: g for g in shell["proxy-groups"]}
        self.assertEqual(remote_groups[auto_name]["proxies"], ["REJECT"])
        self.assertTrue(remote._member_names(remote_groups[label], payloads))
        remote.validate_remote_cloud_layout(shell, payloads)

    def test_bare_remote_yaml_is_not_a_vacuous_no_loss_pass(self):
        document = {"proxies": [], "proxy-providers": {
            "pool": {"type": "http", "url": "https://example.invalid/not-downloaded"}
        }, "proxy-groups": []}
        with self.assertRaises(AssertionError):
            nnl.audit_cloud_yaml(document, [])

    def test_next_build_reads_previous_remote_nodes(self):
        import tempfile
        from unittest.mock import patch

        full = sample_release()
        shell, payloads = remote.remote_provider_documents(full)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cloud-aggregate.yaml"
            path.write_text(yaml.safe_dump(shell, allow_unicode=True), encoding="utf-8")
            previous_path = Path(bca.__file__).resolve().parent.parent / "cloud-aggregate.yaml"
            with patch.object(remote, "load_remote_provider_documents", return_value=payloads), \
                    patch.object(Path, "exists", autospec=True) as exists, \
                    patch.object(Path, "read_text", autospec=True, return_value=path.read_text(encoding="utf-8")):
                exists.side_effect = lambda path_obj: path_obj == previous_path
                restored = bca.root_live_nodes()
        self.assertEqual(restored, {
            node["name"]: bca.clean_base_node(node) for node in full["proxies"]
        })


if __name__ == "__main__":
    unittest.main()
