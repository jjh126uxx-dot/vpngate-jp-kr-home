#!/usr/bin/env python3
from __future__ import annotations
import unittest
from pathlib import Path
import json
import yaml
import build_cloud_aggregate as bca
from exit_consensus import advance_stability, evidence_row, stable_consensus_country

NOW = __import__("time").time()

def dual_row(cc, ip="198.51.100.1", rtt=100, age=0):
    observations = {}
    for url in ("http://ip-api.com/json/", "https://api.ip.sb/geoip"):
        observations[url] = {"alive": True, "country": cc, "exit_ip": ip,
                             "rtt_ms": rtt, "checked_at": NOW - age}
    latest = evidence_row(observations, NOW - age, "test")
    if age:
        return advance_stability(None, latest)
    # Two distinct successful rounds model an already qualified stable route.
    previous = evidence_row(observations, NOW - 120, "test")
    return advance_stability(previous, latest)


def single_round(cc, ip="198.51.100.1", rtt=100, age=0):
    observations = {}
    for url in ("http://ip-api.com/json/", "https://api.ip.sb/geoip"):
        observations[url] = {"alive": True, "country": cc, "exit_ip": ip,
                             "rtt_ms": rtt, "checked_at": NOW - age}
    return advance_stability(None, evidence_row(observations, NOW - age, "test"))

def disputed_row(a="SG", b="MY", ip="198.51.100.1", age=0):
    observations = {}
    for url, cc in zip(("http://ip-api.com/json/", "https://api.ip.sb/geoip"), (a, b)):
        observations[url] = {"alive": True, "country": cc, "exit_ip": ip,
                             "rtt_ms": 10, "checked_at": NOW - age}
    return evidence_row(observations, NOW - age, "test")

class CloudAggregateTests(unittest.TestCase):
    def test_new_remote_shell_has_explicit_health_generation_marker(self):
        root = Path(__file__).resolve().parent.parent
        node = {"name": "🇸🇬 新加坡 A", "type": "ss", "server": "203.0.113.1",
                "port": 443, "cipher": "aes-256-gcm", "password": "a"}
        rows = {bca.build.node_key(bca.clean_base_node(node)): dual_row("SG", "198.51.100.1", 10)}
        cfg = bca.build_from_documents([({"key": "test", "label": "test"}, {"proxies": [node]}, "test")], rows)
        self.assertEqual(cfg.get("auto-health-refresh-contract"), bca.AUTO_HEALTH_REFRESH_CONTRACT)
        from remote_cloud_release import remote_provider_documents
        shell, _payloads = remote_provider_documents(cfg)
        self.assertEqual(shell.get("auto-health-refresh-contract"), bca.AUTO_HEALTH_REFRESH_CONTRACT)
        self.assertEqual(shell["proxies"], [])

    def test_domestic_routes_precede_the_master_automatic_pool(self):
        node = {"name": "🇸🇬 新加坡 A", "type": "ss", "server": "203.0.113.1",
                "port": 443, "cipher": "aes-256-gcm", "password": "a"}
        rows = {bca.build.node_key(bca.clean_base_node(node)): dual_row("SG", "198.51.100.1", 10)}
        cfg = bca.build_from_documents(
            [({"key": "test", "label": "test"}, {"proxies": [node]}, "test")], rows
        )
        self.assertEqual(cfg["rules"], [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "GEOSITE,private,DIRECT",
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOSITE,cn,DIRECT",
            "GEOIP,CN,DIRECT,no-resolve",
            "MATCH,🧭 节点总控",
        ])
        # This is an ordinary rule-only fixture; no outbound or delay probe is
        # needed to prove that domestic traffic cannot enter the master pool.
        self.assertLess(cfg["rules"].index("GEOSITE,cn,DIRECT"), cfg["rules"].index("MATCH,🧭 节点总控"))

    def test_unreachable_private_source_uses_node_only_last_good_cache(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        import yaml

        cached = {"proxies": [{
            "name": "🇭🇰 private kept", "type": "ss", "server": "192.0.2.10",
            "port": 443, "cipher": "aes-128-gcm", "password": "secret",
        }]}
        with tempfile.TemporaryDirectory() as td:
            cache_file = Path(td) / "01-source.yaml"
            cache_file.write_text(yaml.safe_dump(cached), encoding="utf-8")
            with patch.object(bca.build, "load_source", side_effect=AssertionError("must not discard cache for a network retry")):
                result = bca.load_private_source_document(
                    local_dir=Path(td) / "missing-snapshots",
                    cache_file=cache_file,
                    private_url="https://private.invalid/subscription?token=not-published",
                )
        self.assertIsNotNone(result)
        source, document, fetch_kind, stats = result
        self.assertEqual(source["key"], "01-source")
        self.assertEqual(source["url"], "")
        self.assertNotIn("private.invalid", str(source))
        self.assertEqual(document, cached)
        self.assertEqual(fetch_kind, "local-cache-private")
        self.assertEqual(stats["nodes"], 1)

    def test_private_source_still_uses_original_url_when_no_cached_nodes_exist(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        document = {"proxies": [{
            "name": "fresh", "type": "ss", "server": "192.0.2.11",
            "port": 443, "cipher": "aes-128-gcm", "password": "secret",
        }]}
        with tempfile.TemporaryDirectory() as td, patch.object(
            bca.build, "load_source", return_value=(document, {"fetch": "primary", "ok": True})
        ) as load:
            result = bca.load_private_source_document(
                local_dir=None, cache_file=Path(td) / "01-source.yaml",
                private_url="https://private.invalid/original",
            )
        self.assertIsNotNone(result)
        source, _document, fetch_kind, _stats = result
        self.assertEqual(source["url"], "https://private.invalid/original")
        self.assertEqual(fetch_kind, "primary")
        self.assertEqual(load.call_args.args[1], None)

    def test_no_node_loss_and_group_rules(self):
        nodes_a = [
            {"name": "🇯🇵 日本节点01 | 1.5MB/s", "type": "ss", "server": "203.0.113.10", "port": 8388, "cipher": "aes-256-gcm", "password": "p1"},
            {"name": "🇺🇸 美国节点A", "type": "vless", "server": "203.0.113.20", "port": 443, "uuid": "04812b68-47ad-48ee-b96d-ab9127679634", "tls": True, "reality-opts": {"public-key": "A" * 43}},
            {"name": "未测通但保留节点", "type": "ss", "server": "203.0.113.30", "port": 8388, "cipher": "aes-256-gcm", "password": "p3"},
        ]
        nodes_b = [
            {"name": "台湾家宽01", "type": "trojan", "server": "203.0.113.40", "port": 443, "password": "tw", "sni": "example.com"},
        ]
        srcs = [
            ({"key": "srcA", "label": "普通源A"}, {"proxies": nodes_a}, "test"),
            ({"key": "resB", "label": "住宅源B", "residential": True}, {"proxies": nodes_b}, "test"),
        ]
        import build_flclash_aggregate as base
        rows = {base.node_key(bca.clean_base_node(nodes_b[0])): dual_row("TW", rtt=20)}
        cfg = bca.build_from_documents(srcs, rows)
        info = bca.validate_cloud_layout(cfg)
        self.assertEqual(info["total_inline_nodes"], 4)
        self.assertEqual(info["residential_countries"], 1)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertEqual(groups["🧭 节点总控"]["proxies"][0], "🚀 自动选择")
        self.assertEqual(groups["🌍 全部节点"]["proxies"][0], "🚀 自动选择")
        self.assertEqual(groups["🏠 住宅"]["proxies"][0], "🏠 住宅 · 自动选择")
        jp = groups["🇯🇵 日本"]
        self.assertTrue(all(n.startswith("[JP] ") for n in jp["proxies"][1:]))
        res_tw_vis = groups["🏠 台灣"]
        self.assertTrue(all(n.startswith("🏠 ") for n in res_tw_vis["proxies"][1:]))
        self.assertEqual(res_tw_vis["proxies"][0], "🏠 台灣 · 自动选择")
        for g in cfg["proxy-groups"]:
            self.assertNotIn("其他地区", g["name"])
    def test_hysteria_and_reality_normalization(self):
        h = bca.clean_base_node({"name": "h", "type": "hysteria", "server": "1.2.3.4", "port": 20022, "protocol": "none", "up": 20, "down": 30, "auth_str": "abc"})
        self.assertEqual(h["protocol"], "udp")
        self.assertIsInstance(h["up"], str)
        v = bca.clean_base_node({"name": "v", "type": "vless", "server": "1.2.3.4", "port": 443, "uuid": "u", "tls": True, "reality-opts": {"public-key": "k"}})
        self.assertIsNone(v.get("client-fingerprint"))
        self.assertTrue(v["tls"])
        self.assertNotIn("reality-opts", v)
        self.assertNotIn("flow", v)
        good = bca.clean_base_node({"name": "v", "type": "vless", "server": "1.2.3.4", "port": 443, "uuid": "u", "tls": True, "reality-opts": {"public-key": "A" * 43}})
        self.assertEqual(good["reality-opts"]["public-key"], "A" * 43)
        padded = bca.clean_base_node({"name": "v", "type": "vless", "server": "1.2.3.4", "port": 443, "uuid": "u", "tls": True, "reality-opts": {"public-key": "A" * 43 + "="}})
        self.assertEqual(padded["reality-opts"]["public-key"], "A" * 43 + "=")

    def test_same_name_different_connections_are_not_lost(self):
        def node(name, port):
            return {"name": name, "type": "ss", "server": "203.0.113.10", "port": port, "cipher": "aes-256-gcm", "password": "p"}
        docs = [({"key": "s", "label": "s"}, {"proxies": [node("same", 1), node("same", 2), node("same", 2)]}, "test")]
        cfg = bca.build_from_documents(docs, {})
        self.assertEqual(len(cfg["proxies"]), 2)
        self.assertEqual({x["port"] for x in cfg["proxies"]}, {1, 2})
        manifest, manifest_docs = bca.build_input_manifest(docs)
        self.assertEqual(len(manifest["sources"][0]["fingerprints"]), 2)
        import verify_no_node_loss as nnl
        self.assertTrue(nnl.audit_cloud_yaml(cfg, manifest_docs)["ok"])
    def test_real_nodes_with_telegram_or_airport_words_never_dropped(self):
        real_with_ad = {
            "name": "🇺🇸139909 | ⚡️Telegram = t.me/S... | 1365ms",
            "type": "hysteria2",
            "server": "54.213.89.22",
            "port": 443,
            "password": "pw123",
            "sni": "example.com",
        }
        banner_placeholder = {
            "name": "剩余流量：973.2 GB",
            "type": "ss",
            "server": "qq.com",
            "port": 1234,
            "cipher": "aes-128-gcm",
            "password": "x",
        }
        self.assertFalse(bca.is_info_entry(real_with_ad), "real node with t.me label must NOT be dropped")
        self.assertTrue(bca.is_info_entry(banner_placeholder), "qq.com traffic banner must be excluded")
        cfg = bca.build_from_documents(
            [({"key": "srcT", "label": "T"}, {"proxies": [real_with_ad, banner_placeholder]}, "t")],
            {},
        )
        self.assertEqual(cfg["validation"] if "validation" in cfg else bca.validate_cloud_layout(cfg)["total_inline_nodes"], 1)
    def test_residential_isolation_loopback_handling_and_anti_storm_guards(self):
        ordinary_jp = {"name": "🇯🇵 普通东京", "type": "ss", "server": "203.0.113.50", "port": 8388, "cipher": "aes-256-gcm", "password": "p"}
        res_jp = {"name": "🇯🇵 日本家宽01 住宅专线", "type": "ss", "server": "203.0.113.51", "port": 8388, "cipher": "aes-256-gcm", "password": "p2"}
        loopback = {"name": "HY-LOCAL", "type": "socks5", "server": "127.0.0.1", "port": 10808}
        banner = {"name": "套餐到期：2027-01-19", "type": "ss", "server": "qq.com", "port": 1234}
        # Give both real entries current, stable same-country exit evidence so
        # this fixture exercises url-test rather than the fail-closed selector.
        rows = {
            bca.build.node_key(bca.clean_base_node(ordinary_jp)): dual_row("JP", "198.51.100.50", 30),
            bca.build.node_key(bca.clean_base_node(res_jp)): dual_row("JP", "198.51.100.51", 40),
        }
        cfg = bca.build_from_documents(
            [
                ({"key": "s1", "label": "普通"}, {"proxies": [ordinary_jp, res_jp, loopback, banner]}, "t"),
            ],
            rows,
        )
        info = bca.validate_cloud_layout(cfg)
        # loopback is kept in top-level proxies (0 loss), banner is the only excluded item
        self.assertEqual(info["total_inline_nodes"], 3)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        # Ordinary JP group must contain ONLY ordinary_jp, never res_jp or loopback
        jp_members = groups["🇯🇵 日本"]["proxies"]
        self.assertEqual(len(jp_members), 2)  # auto group + ordinary_jp
        self.assertTrue(all(not m.startswith("🏠") for m in jp_members))
        self.assertFalse(any("HY-LOCAL" in item["name"] for pname in groups["🚀 自动选择"].get("use", []) for item in cfg["proxy-providers"][pname]["payload"]))
        self.assertFalse(groups["🇯🇵 日本 · 自动选择"]["lazy"])
        self.assertFalse(groups["🏠 日本 · 自动选择"]["lazy"])
        self.assertFalse(groups["🏠 住宅 · 自动选择"]["lazy"])
        self.assertFalse(groups["🚀 自动选择"]["lazy"])
        self.assertGreaterEqual(cfg.get("memory-limit", 0), 1_000_000_000)
    def test_bounded_refresh_url_test_and_flat_auto_pools(self):
        # Build enough ordinary nodes across JP/HK/US so pools exist
        nodes = []
        for i in range(30):
            nodes.append({"name": f"🇯🇵 日本节点{i:02d}", "type": "ss", "server": f"203.0.113.{i+1}", "port": 8388, "cipher": "aes-256-gcm", "password": "p"})
            nodes.append({"name": f"🇭🇰 香港节点{i:02d}", "type": "ss", "server": f"198.51.100.{i+1}", "port": 8388, "cipher": "aes-256-gcm", "password": "p"})
        import build_flclash_aggregate as base
        rows = {base.node_key(bca.clean_base_node(n)): dual_row("JP" if "日本" in n["name"] else "HK", rtt=100+i)
                for i, n in enumerate(nodes)}
        cfg = bca.build_from_documents([({"key": "srcX", "label": "普通"}, {"proxies": nodes}, "t")], rows)
        info = bca.validate_cloud_layout(cfg)
        self.assertEqual(info["total_inline_nodes"], 60)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        providers = cfg["proxy-providers"]
        group_names = set(groups)
        # 1. Bounded providers, explicit shared UI URL, and no direct full-node list.
        for g in cfg["proxy-groups"]:
            self.assertNotEqual(g.get("empty-fallback"), "COMPATIBLE")
            if g["type"] == "url-test":
                self.assertEqual(g.get("url"), bca.TEST_URL, g["name"])
                self.assertNotIn("proxies", g, g["name"])
                self.assertTrue(g.get("use"))
                self.assertEqual(g["interval"], bca.INTERVAL)
                self.assertEqual(g["tolerance"], 0)
                self.assertGreater(g["timeout"], 0)
                self.assertLessEqual(g["timeout"], bca.PROBE_TIMEOUT_MS)
                self.assertFalse(g.get("fixed"))
            elif g["type"] == "select":
                self.assertEqual(g.get("interval", 0), 0)
                self.assertGreater(g["timeout"], 0)
                self.assertLessEqual(g["timeout"], bca.PROBE_TIMEOUT_MS)
        # 2. TOP_AUTO pool contains ONLY concrete node names (never any group names / 自动选择)
        top_members = []
        for pname in groups["🚀 自动选择"]["use"]:
            top_members.extend(item["name"] for item in providers[pname]["payload"])
        self.assertTrue(top_members)
        self.assertTrue(all(m not in group_names for m in top_members))
        self.assertTrue(all(" · 自动选择" not in m for m in top_members))
        # 3. Disjoint provider ownership
        seen = set()
        for pdef in providers.values():
            for item in pdef["payload"]:
                self.assertNotIn(item["name"], seen)
                seen.add(item["name"])
            pname = next(name for name, item in providers.items() if item is pdef)
            is_auto = pname == "pool_top" or pname.startswith("pool_auto_") or pname == "pool_res_auto"
            hc = pdef.get("health-check")
            if hc is not None:
                self.assertEqual(hc.get("enable"), is_auto)
                self.assertEqual(int(hc.get("interval") or 0), bca.HEALTH_CHECK_INTERVAL if is_auto else 0)
                self.assertLessEqual(int(hc.get("timeout") or 0), bca.PROBE_TIMEOUT_MS)
        # 4. Every ordinary node with a country appears in its country visible selector (0 loss)
        all_vis = []
        for gname, g in groups.items():
            if g["type"] == "select" and not gname.startswith(("🧭", "🏠", "🚀")) and gname != "🌍 全部节点":
                self.assertTrue(gname.endswith("自动选择") is False)
                all_vis.extend(g["proxies"][1:])
        self.assertEqual(len(all_vis), 60)
        self.assertEqual(set(all_vis), {n["name"] for n in cfg["proxies"]})
    def test_cn_auto_probe_url_and_bounded_refresh_contract(self):
        nodes = [
            {"name": "🇸🇬 新加坡A", "type": "ss", "server": "203.0.113.201", "port": 8388, "cipher": "aes-256-gcm", "password": "a"},
            {"name": "🇸🇬 新加坡B", "type": "ss", "server": "203.0.113.202", "port": 8388, "cipher": "aes-256-gcm", "password": "b"},
        ]
        import build_flclash_aggregate as base
        rows = {base.node_key(bca.clean_base_node(n)): dual_row("SG", rtt=100 + i) for i, n in enumerate(nodes)}
        cfg = bca.build_from_documents([({"key": "s", "label": "S"}, {"proxies": nodes}, "t")], rows)
        bca.validate_cloud_layout(cfg)
        # FlClash hides the default URL in group views. An explicit URL is
        # therefore needed on both levels; otherwise it falls back to the
        # device-local gstatic setting, and the UI reads a different delay map.
        self.assertEqual(cfg["test-url"], bca.TEST_URL)
        self.assertEqual(bca.TEST_URL, "https://cp.cloudflare.com/generate_204")
        self.assertEqual(bca.PROBE_TIMEOUT_MS, 5000)
        self.assertEqual(bca.INTERVAL, 60)
        self.assertEqual(bca.HEALTH_CHECK_INTERVAL, 60)
        for group in cfg["proxy-groups"]:
            if group["type"] != "url-test":
                continue
            self.assertFalse(group["lazy"], group["name"])
            self.assertEqual(group.get("url"), bca.TEST_URL, group["name"])
            self.assertEqual(group.get("expected-status"), bca.EXPECTED_STATUS)
            self.assertEqual(group.get("interval"), 60, group["name"])
            self.assertEqual(group.get("timeout"), 5000, group["name"])
            self.assertFalse(group.get("proxies"), group["name"])
        for pname, provider in cfg["proxy-providers"].items():
            check = provider["health-check"]
            self.assertEqual(check["url"], bca.TEST_URL)
            is_auto = pname == "pool_top" or pname.startswith("pool_auto_") or pname == "pool_res_auto"
            self.assertEqual(check["enable"], is_auto)
            self.assertEqual(check["expected-status"], "204")
            self.assertEqual(check["interval"], 60 if is_auto else 0)
            self.assertFalse(check["lazy"])
    def test_release_evidence_snapshot_cannot_cross_expiry_boundary(self):
        nodes = [
            {"name": "🇸🇬 新加坡A", "type": "ss", "server": "203.0.113.201", "port": 8388, "cipher": "aes-256-gcm", "password": "a"},
            {"name": "🇸🇬 新加坡B", "type": "ss", "server": "203.0.113.202", "port": 8388, "cipher": "aes-256-gcm", "password": "b"},
        ]
        import build_flclash_aggregate as base
        rows = {base.node_key(bca.clean_base_node(n)): dual_row("SG", rtt=100 + i) for i, n in enumerate(nodes)}
        source_docs = [({"key": "s", "label": "S"}, {"proxies": nodes}, "t")]
        from unittest.mock import patch
        # The second clock value is beyond the six-hour automatic-pool TTL.
        # It must not be consulted midway through a build using the first one.
        with patch.object(bca.GeoClassifier, "prepare", lambda self, hosts: None), \
                patch.object(bca.time, "time", side_effect=[NOW, NOW + bca.AUTO_AUDIT_TTL_SECONDS + 10]):
            cfg = bca.build_from_documents(source_docs, rows)
        auto = next(g for g in cfg["proxy-groups"] if g["name"] == "🇸🇬 新加坡 · 自动选择")
        self.assertEqual(auto["type"], "url-test")
        self.assertIn("pool_top", auto["use"])
        auto_nodes = [
            node for provider in auto["use"]
            for node in cfg["proxy-providers"][provider]["payload"]
        ]
        self.assertEqual({node["name"] for node in auto_nodes}, {
            node["name"] for node in cfg["proxies"]
        })
        self.assertEqual(bca.verified_auto_country(rows[next(iter(rows))], now=NOW), "SG")
        self.assertEqual(
            bca.verified_auto_country(rows[next(iter(rows))], now=NOW + bca.AUTO_AUDIT_TTL_SECONDS + 10), "",
        )
    def test_country_auto_and_selector_membership_match(self):
        nodes = [
            {"name": "🇯🇵 日本A", "type": "ss", "server": "203.0.113.101", "port": 8388, "cipher": "aes-256-gcm", "password": "p"},
            {"name": "🇯🇵 日本B", "type": "ss", "server": "203.0.113.102", "port": 8388, "cipher": "aes-256-gcm", "password": "p"},
            {"name": "🇯🇵 家宽C", "type": "ss", "server": "203.0.113.103", "port": 8388, "cipher": "aes-256-gcm", "password": "p"},
        ]
        import build_flclash_aggregate as base
        rows = {base.node_key(bca.clean_base_node(n)): dual_row("JP", rtt=100+i) for i, n in enumerate(nodes)}
        cfg = bca.build_from_documents([({"key": "s", "label": "普通"}, {"proxies": nodes}, "t")], rows)
        bca.validate_cloud_layout(cfg)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        providers = cfg["proxy-providers"]
        jp_vis = groups["🇯🇵 日本"]["proxies"]
        # Compute what JP auto url-test will yield (use order then filter)
        jp_auto = groups["🇯🇵 日本 · 自动选择"]
        expected_auto = []
        for pname in jp_auto["use"]:
            for item in providers[pname]["payload"]:
                import re as _re
                if _re.search(jp_auto.get("filter", ""), item["name"]) and item["name"] not in expected_auto:
                    expected_auto.append(item["name"])
        self.assertEqual(jp_vis[1:], expected_auto)
        self.assertTrue(all(m.startswith("[JP] ") for m in jp_vis[1:]))
    def test_broken_upstream_fields_never_break_mihomo_whole_file(self):
        hy_bad = bca.clean_base_node({"name": "hy", "type": "hysteria2", "server": "1.2.3.4", "port": 443, "password": "p", "obfs": "salamander"})
        self.assertNotIn("obfs", hy_bad)
        hy_bad2 = bca.clean_base_node({"name": "hy2", "type": "hysteria2", "server": "1.2.3.4", "port": 443, "password": "p", "obfs": "http"})
        self.assertNotIn("obfs", hy_bad2)
        hy_ok = bca.clean_base_node({"name": "hy3", "type": "hysteria2", "server": "1.2.3.4", "port": 443, "password": "p", "obfs": "salamander", "obfs-password": "secret"})
        self.assertEqual(hy_ok["obfs"], "salamander")
        self.assertEqual(hy_ok["obfs-password"], "secret")
        ss_n = bca.clean_base_node({"name": "ss", "type": "ss", "server": "1.2.3.4", "port": 8388})
        self.assertEqual(ss_n["cipher"], "aes-256-gcm")
        self.assertTrue(ss_n["password"])
        vm_n = bca.clean_base_node({"name": "vm", "type": "vmess", "server": "1.2.3.4", "port": 443, "uuid": "04812b68-47ad-48ee-b96d-ab9127679634"})
        self.assertEqual(vm_n["cipher"], "auto")
        self.assertEqual(vm_n["alterId"], "0")
        vless_n = bca.clean_base_node({"name": "vl", "type": "vless", "server": "1.2.3.4", "port": 443, "uuid": ""})
        self.assertTrue(vless_n["uuid"])
        self.assertNotIn("alterId", vless_n)
    def test_null_fields_stripped_from_provider_payloads_for_mihomo(self):
        raw = {'name': 'null-test', 'type': 'vmess', 'server': '1.2.3.4', 'port': 443, 'uuid': '04812b68-47ad-48ee-b96d-ab9127679634', 'cipher': 'auto', 'alterId': 0, 'network': 'ws', 'ws-opts': {'path': '/ws', 'headers': {'Host': None, 'X-Keep': 'yes'}}, 'auth': None, 'sni': None}
        cleaned = bca.clean_base_node(raw)
        def assert_no_none(v):
            if isinstance(v, dict):
                assert all(x is not None for x in v.values()), v
                for x in v.values(): assert_no_none(x)
            elif isinstance(v, list):
                assert all(x is not None for x in v), v
                for x in v: assert_no_none(x)
        assert_no_none(cleaned)
        self.assertNotIn("auth", cleaned)
        self.assertEqual(cleaned["ws-opts"]["headers"], {"X-Keep": "yes"})
        cfg = bca.build_from_documents([({"key": "nk", "label": "N"}, {"proxies": [raw]}, "t")], {})
        for pdef in cfg["proxy-providers"].values():
            for item in pdef["payload"]:
                assert_no_none(item)
    def test_fresh_real_exit_country_beats_geoip_and_relabels_node(self):
        from unittest.mock import patch
        import build_flclash_aggregate as base
        raw = {"name": "新加坡 relay", "type": "ss", "server": "203.0.113.7", "port": 8388, "cipher": "aes-256-gcm", "password": "p"}
        key = base.node_key(bca.clean_base_node(raw))
        rows = {key: {"alive": True, "exit_ip": "198.51.100.9", "country": "MY", "checked_at": __import__("time").time(), "rtt_ms": 20}}
        with patch.object(bca.GeoClassifier, "prepare", lambda self, hosts: None), patch.object(bca.GeoClassifier, "lookup_ip", lambda self, ip: "SG"):
            cfg = bca.build_from_documents([({"key": "s", "label": "S"}, {"proxies": [raw]}, "test")], rows)
        self.assertEqual(len(cfg["proxies"]), 1)
        self.assertTrue(cfg["proxies"][0]["name"].startswith("[MY] "))
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertNotIn("🇸🇬 新加坡", groups)
        self.assertEqual(groups["🇲🇾 马来西亚"]["proxies"][0], "🇲🇾 马来西亚 · 自动选择")
    def test_residential_exit_country_is_also_corrected(self):
        from unittest.mock import patch
        import build_flclash_aggregate as base
        raw = {"name": "🏠 [SG] 住宅测试", "type": "ss", "server": "203.0.113.8", "port": 8388, "cipher": "aes-256-gcm", "password": "p"}
        key = base.node_key(bca.clean_base_node(raw))
        rows = {key: {"alive": True, "exit_ip": "198.51.100.8", "country": "MY", "checked_at": __import__("time").time(), "rtt_ms": 30}}
        with patch.object(bca.GeoClassifier, "prepare", lambda self, hosts: None), patch.object(bca.GeoClassifier, "lookup_ip", lambda self, ip: "SG"):
            cfg = bca.build_from_documents([({"key": "r", "label": "R", "residential": True}, {"proxies": [raw]}, "test")], rows)
        self.assertTrue(cfg["proxies"][0]["name"].startswith("🏠 [MY] "))
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertNotIn("🏠 新加坡", groups)
        self.assertTrue(any(n["name"].startswith("🏠 [MY] ") for p in cfg["proxy-providers"].values() for n in p["payload"]))
    def test_auto_pool_excludes_unverified_and_country_mismatch_but_manual_keeps_all(self):
        from unittest.mock import patch
        import build_flclash_aggregate as base
        now = __import__("time").time()
        raw = [
            {"name": "新加坡 A", "type": "ss", "server": "203.0.113.11", "port": 8388, "cipher": "aes-256-gcm", "password": "a"},
            {"name": "新加坡 B", "type": "ss", "server": "203.0.113.12", "port": 8388, "cipher": "aes-256-gcm", "password": "b"},
            {"name": "新加坡 C", "type": "ss", "server": "203.0.113.13", "port": 8388, "cipher": "aes-256-gcm", "password": "c"},
        ]
        rows = {}
        for n, cc, rtt in zip(raw, ["MY", "SG", "SG"], [1, 300, 200]):
            rows[base.node_key(bca.clean_base_node(n))] = dual_row(cc, rtt=rtt)
        with patch.object(bca.GeoClassifier, "prepare", lambda self, hosts: None), patch.object(bca.GeoClassifier, "lookup_ip", lambda self, ip: "SG"):
            cfg = bca.build_from_documents([({"key": "s", "label": "S"}, {"proxies": raw}, "test")], rows)
        bca.validate_cloud_layout(cfg)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertEqual(len(groups["🇸🇬 新加坡"]["proxies"]), 3)
        self.assertEqual(len(groups["🇲🇾 马来西亚"]["proxies"]), 2)
        auto = groups["🇸🇬 新加坡 · 自动选择"]
        import re
        members = [n["name"] for pn in auto["use"] for n in cfg["proxy-providers"][pn]["payload"] if re.search(auto.get("filter", ""), n["name"])]
        self.assertEqual(len(members), 2)
        self.assertTrue(all(n.startswith("[SG] ") for n in members))
        self.assertIn("200", str(rows))
        self.assertEqual(auto["tolerance"], 0)
        self.assertFalse(auto.get("fixed"))
    def test_old_positive_country_is_not_used_for_auto_pool(self):
        row = dual_row("MY", age=bca.EXIT_AUDIT_TTL_SECONDS + 1)
        self.assertEqual(bca.verified_exit_country(row), "")
        self.assertEqual(bca.verified_auto_country(row), "")

    def test_single_round_consensus_is_pending_not_automatic(self):
        row = single_round("US")
        self.assertEqual(bca.verified_auto_country(row), "")
        self.assertEqual(stable_consensus_country(row, now=NOW, ttl=21600), "")

    def test_second_round_country_change_revokes_auto_qualification(self):
        first = single_round("US", ip="104.28.201.158")
        second = single_round("MY", ip="104.28.237.52")
        changed = advance_stability(first, second)
        self.assertEqual(bca.verified_auto_country(changed), "")
        self.assertEqual(changed["auto_status"], "revoked")

    def test_second_round_same_country_ip_drift_revokes_auto_qualification(self):
        first = single_round("SG", ip="104.28.201.158")
        second = single_round("SG", ip="104.28.237.52")
        changed = advance_stability(first, second)
        self.assertEqual(bca.verified_auto_country(changed), "")
        self.assertNotIn("stability_history", changed)
        # A later ordinary (non-dynamic) IP must start with exactly one round.
        first = single_round("SG", ip="198.51.100.158")
        second = single_round("SG", ip="198.51.100.52")
        changed = advance_stability(first, second)
        self.assertEqual(len(changed["stability_history"]), 1)
        self.assertEqual(changed["stability_history"][0]["exit_ip"], "198.51.100.52")
        self.assertEqual(changed["stability_history"][0]["country"], "SG")

    def test_two_close_probes_do_not_count_as_independent_rounds(self):
        first = single_round("SG")
        second = single_round("SG")
        changed = advance_stability(first, second)
        self.assertEqual(bca.verified_auto_country(changed), "")

    def test_first_round_pending_precedes_old_pending_on_second_pass(self):
        just_measured = single_round("SG", age=0)
        old_pending = evidence_row(just_measured["observations"], NOW - 300, "test")
        old_pending.pop("stability_history", None)
        items = [("old", {"name": "SG old"}), ("new", {"name": "SG new"})]
        rows = {"old": old_pending, "new": just_measured}
        ordered = sorted(items, key=lambda kv: bca.audit_candidate_sort_key(kv, rows))
        self.assertEqual([x[0] for x in ordered], ["new", "old"])

    def test_out_of_order_old_success_cannot_resurrect_revoked_route(self):
        latest = single_round("MY", ip="104.28.237.52")
        old = single_round("US", ip="104.28.201.158", age=300)
        merged = advance_stability(latest, old)
        self.assertEqual(merged, latest)
        self.assertEqual(bca.verified_auto_country(merged), "")
        # Also cover the same ordering rule for two ordinary static exits.
        latest = single_round("MY", ip="198.51.100.52")
        old = single_round("US", ip="198.51.100.158", age=300)
        self.assertEqual(advance_stability(latest, old), latest)

    def test_cloudflare_warp_dynamic_ipv4_never_enters_auto_pool(self):
        first = single_round("SG", ip="104.28.201.158")
        stable_same_instant = advance_stability(first, dual_row("SG", ip="104.28.201.158"))
        self.assertEqual(stable_same_instant["auto_status"], "revoked")
        self.assertNotIn("stability_history", stable_same_instant)
        self.assertEqual(bca.verified_auto_country(stable_same_instant), "")

    def test_cloudflare_warp_dynamic_ipv6_never_enters_auto_pool(self):
        self.assertEqual(bca.verified_auto_country(dual_row("SG", ip="2606:4700:4700::1111")), "")

    def test_dynamic_revocation_cannot_be_resurrected_by_old_history(self):
        stable = dual_row("US", ip="198.51.100.1")
        revoked = advance_stability(stable, single_round("US", ip="104.28.201.158"))
        self.assertNotIn("stability_history", revoked)
        self.assertEqual(bca.verified_auto_country(revoked), "")
        repeated = advance_stability(revoked, single_round("US", ip="104.28.201.158"))
        self.assertEqual(bca.verified_auto_country(repeated), "")

    def test_dual_source_same_country_can_auto_select_lowest_delay(self):
        import build_flclash_aggregate as base
        raw = [
            {"name": f"新加坡 {i}", "type": "ss", "server": f"203.0.113.{20+i}", "port": 8388, "cipher": "aes-256-gcm", "password": "p"}
            for i in range(3)
        ]
        rows = {base.node_key(bca.clean_base_node(n)): dual_row("SG", rtt=rtt)
                for n, rtt in zip(raw, (500, 80, 200))}
        cfg = bca.build_from_documents([({"key": "s", "label": "S"}, {"proxies": raw}, "test")], rows)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        auto = groups["🇸🇬 新加坡 · 自动选择"]
        first = cfg["proxy-providers"][auto["use"][0]]["payload"][0]["name"]
        self.assertEqual(first, groups["🇸🇬 新加坡"]["proxies"][1])
        self.assertEqual(first, cfg["proxies"][1]["name"])
        self.assertEqual(bca.verified_auto_country(next(v for v in rows.values() if v["rtt_ms"] == 80)), "SG")

    def test_country_disagreement_never_enters_any_auto_pool_but_node_is_kept(self):
        import build_flclash_aggregate as base
        from unittest.mock import patch
        raw = [
            {"name": "新加坡争议", "type": "ss", "server": "203.0.113.30", "port": 8388, "cipher": "aes-256-gcm", "password": "a"},
            {"name": "新加坡确认", "type": "ss", "server": "203.0.113.31", "port": 8388, "cipher": "aes-256-gcm", "password": "b"},
        ]
        rows = {
            base.node_key(bca.clean_base_node(raw[0])): disputed_row("SG", "MY"),
            base.node_key(bca.clean_base_node(raw[1])): dual_row("SG", rtt=200),
        }
        with patch.object(bca.GeoClassifier, "prepare", lambda self, hosts: None), patch.object(bca.GeoClassifier, "lookup_ip", lambda self, ip: "SG"):
            cfg = bca.build_from_documents([({"key": "s", "label": "S"}, {"proxies": raw}, "test")], rows)
        self.assertEqual(len(cfg["proxies"]), 2)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        auto_members = [n for pn in groups["🚀 自动选择"]["use"] for n in cfg["proxy-providers"][pn]["payload"]]
        self.assertEqual(len(auto_members), 1)
        self.assertTrue(auto_members[0]["name"].startswith("[SG] "))
        self.assertEqual(groups["🇸🇬 新加坡"]["proxies"][1:], [auto_members[0]["name"]])
        self.assertEqual(bca.verified_auto_country(next(iter(rows.values()))), "")

    def test_residential_disagreement_is_not_auto_selected(self):
        import build_flclash_aggregate as base
        raw = [
            {"name": "日本家宽争议", "type": "ss", "server": "203.0.113.40", "port": 8388, "cipher": "aes-256-gcm", "password": "a"},
            {"name": "日本家宽确认", "type": "ss", "server": "203.0.113.41", "port": 8388, "cipher": "aes-256-gcm", "password": "b"},
        ]
        rows = {
            base.node_key(bca.clean_base_node(raw[0])): disputed_row("JP", "US"),
            base.node_key(bca.clean_base_node(raw[1])): dual_row("JP", rtt=90),
        }
        cfg = bca.build_from_documents([({"key": "r", "label": "R", "residential": True}, {"proxies": raw}, "test")], rows)
        providers = cfg["proxy-providers"]
        pool = providers["pool_res_auto"]["payload"]
        self.assertEqual(len(pool), 1)
        self.assertTrue(pool[0]["name"].startswith("🏠 [JP] "))
        self.assertEqual(len(cfg["proxies"]), 2)

    def test_residential_ip_drift_never_enters_auto_pool(self):
        import build_flclash_aggregate as base
        raw = [
            {"name": "日本家宽漂移", "type": "ss", "server": "203.0.113.40", "port": 8388, "cipher": "aes-256-gcm", "password": "a"},
            {"name": "日本家宽稳定", "type": "ss", "server": "203.0.113.41", "port": 8388, "cipher": "aes-256-gcm", "password": "b"},
        ]
        drift = advance_stability(single_round("JP", ip="198.51.100.1"), single_round("JP", ip="198.51.100.2"))
        rows = {
            base.node_key(bca.clean_base_node(raw[0])): drift,
            base.node_key(bca.clean_base_node(raw[1])): dual_row("JP", rtt=90),
        }
        cfg = bca.build_from_documents([({"key": "r", "label": "R", "residential": True}, {"proxies": raw}, "test")], rows)
        pool = cfg["proxy-providers"]["pool_res_auto"]["payload"]
        self.assertEqual(len(pool), 1)
        self.assertTrue(pool[0]["name"].startswith("🏠 [JP] "))
        self.assertNotIn(raw[0]["name"], str(pool))

    def test_residential_country_without_verified_members_fails_closed(self):
        raw = {"name": "台湾家宽未确认", "type": "ss", "server": "203.0.113.49", "port": 8388, "cipher": "aes-256-gcm", "password": "p"}
        cfg = bca.build_from_documents([({"key": "r", "label": "R", "residential": True}, {"proxies": [raw]}, "test")], {})
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        auto = groups["🏠 台灣 · 自动选择"]
        self.assertEqual(auto["type"], "select")
        self.assertEqual(auto["proxies"], ["REJECT"])
        self.assertEqual(len(groups["🏠 台灣"]["proxies"]), 2)

    def test_latest_disagreement_replaces_old_success_without_merging_probes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        key = "connection-key"
        with TemporaryDirectory() as td:
            cache = Path(td) / "audit.json"
            old = dual_row("SG", age=100)
            new = disputed_row("SG", "MY", age=0)
            bca.merge_audit_cache(cache, {key: old}, {key: new})
            saved = json.loads(cache.read_text(encoding="utf-8"))
            self.assertEqual(saved[key]["country_status"], "disagreement")
            self.assertEqual(bca.verified_auto_country(saved[key]), "")

    def test_latest_ip_drift_revokes_old_stable_rounds(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        key = "warp-key"
        with TemporaryDirectory() as td:
            cache = Path(td) / "audit.json"
            old = dual_row("US", ip="104.28.201.158")
            new = single_round("US", ip="104.28.237.52")
            bca.merge_audit_cache(cache, {key: old}, {key: new})
            import json
            saved = json.loads(cache.read_text(encoding="utf-8"))
            self.assertEqual(bca.verified_auto_country(saved[key]), "")

    def test_dual_auditor_rechecks_disputed_and_single_source_rows(self):
        from exit_audit import ExitAuditor
        auditor = object.__new__(ExitAuditor)
        auditor.cache_ttl = bca.AUTO_AUDIT_TTL_SECONDS
        auditor.negative_ttl = 3600
        auditor.echo_urls = list(__import__("exit_consensus").CONSENSUS_URLS)
        self.assertFalse(auditor._cache_fresh(disputed_row("SG", "MY"), NOW))
        self.assertTrue(auditor._cache_fresh(dual_row("SG"), NOW))
        self.assertFalse(auditor._cache_fresh(single_round("SG"), NOW))
        single = dual_row("SG")
        single["observations"].pop("https://api.ip.sb/geoip")
        self.assertFalse(auditor._cache_fresh(single, NOW))
        from native_core_audit import NativeExitAuditor
        native = object.__new__(NativeExitAuditor)
        native.consensus = True
        native.cache_ttl = bca.AUTO_AUDIT_TTL_SECONDS
        native.negative_ttl = 3600
        self.assertTrue(native._cache_fresh(dual_row("SG"), NOW))
        self.assertFalse(native._cache_fresh(single_round("SG"), NOW))

    def test_main_captures_release_clock_after_both_audit_rounds(self):
        import sys
        import tempfile
        from unittest.mock import patch

        def fresh_audit_rows():
            # A completed second round at NOW+120, 60 seconds before release.
            # The pre-audit clock is six hours older and cannot validate it.
            row = dual_row("SG")
            row["checked_at"] = NOW + 120
            for observation in row["observations"].values():
                observation["checked_at"] = NOW + 120
            for item in row["stability_history"]:
                item["checked_at"] += 120
            return {"sg-connection": row}

        def fake_build(_sources, rows, *, now):
            self.assertEqual(now, NOW + 180)
            self.assertTrue(any(bca.verified_auto_country(row, now=now) == "SG" for row in rows.values()))
            return {"proxy-groups": [], "proxy-providers": {}, "proxies": []}

        empty_result = {
            "ok": True, "expected_distinct_named_nodes_sum": 100,
            "per_source": [{"expected_distinct_named_nodes": 1}],
        }
        auto_result = {"passed": True, "groups_checked": 1, "members_checked": 1, "errors": []}
        args = [
            "build_cloud_aggregate.py", "--audit-mihomo", "fake-mihomo",
            "--output", str(Path("unused-output.yaml")),
            "--stats-output", str(Path("unused-output/stats.json")),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "sources.json").write_text("[]", encoding="utf-8")
            with patch.object(bca.time, "time", return_value=NOW + 180) as clock:
                def fake_audit(*_args, **_kwargs):
                    # The pre-fix main consulted its release clock here.
                    self.assertEqual(clock.call_count, 0)
                    return {"stable_auto_candidates": 1}

                with patch.object(sys, "argv", args), \
                    patch.object(bca, "__file__", str(root / "scripts" / "build_cloud_aggregate.py")), \
                    patch.object(bca, "load_private_source_document", return_value=(
                        {"key": "01-source"}, {"proxies": [{}]}, "cache", {},
                    )), \
                    patch.object(bca, "audit_source_documents", side_effect=fake_audit), \
                    patch.object(bca, "load_audit_rows", side_effect=fresh_audit_rows), \
                    patch.object(bca, "build_from_documents", side_effect=fake_build), \
                    patch.object(bca, "validate_cloud_layout", return_value={}), \
                    patch.object(bca, "build_input_manifest", return_value=({"sources": []}, [])), \
                    patch("verify_no_node_loss.audit_cloud_yaml", return_value=empty_result), \
                    patch("verify_cloud_auto_pools.audit_auto_pools", return_value=auto_result), \
                    patch("remote_cloud_release.remote_provider_documents", return_value=({"proxies": []}, {})), \
                    patch("remote_cloud_release.validate_remote_release", return_value={}) as transport_gate, \
                    patch("remote_cloud_release.shell_with_provider_payloads", return_value={}), \
                    patch("remote_cloud_release.serialize_remote_providers", return_value={}), \
                    patch.object(bca.build, "atomic_write"):
                    bca.main()
                self.assertIn("auto_trusted_names", transport_gate.call_args.kwargs)
                self.assertGreaterEqual(clock.call_count, 1)

    def test_https_probes_reuse_one_verified_tls_context(self):
        from unittest.mock import MagicMock, patch
        from native_core_audit import NativeExitAuditor, default_tls_context
        import native_core_audit as native
        import socket as socket_module
        import ssl as ssl_module

        contexts = []

        def create_context():
            context = MagicMock()
            context.wrap_socket.side_effect = lambda sock, server_hostname: sock
            contexts.append(context)
            return context

        body = b'{"ip":"198.51.100.10","country_code":"SG"}'
        responses = [
            b"HTTP/1.1 200 Connection established\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
            b"",
        ] * 2

        class FakeSocket:
            def settimeout(self, _timeout):
                pass

            def sendall(self, _payload):
                pass

            def recv(self, _size):
                return responses.pop(0) if responses else b""

            def close(self):
                pass

        with patch.object(native, "_TLS_CONTEXT", None), \
                patch.object(native.ssl, "create_default_context", side_effect=create_context) as factory, \
                patch.object(socket_module, "create_connection", side_effect=lambda *_args, **_kwargs: FakeSocket()), \
                patch.object(native, "parse_ip_body", side_effect=lambda _url, _text: ("198.51.100.10", "SG")):
            self.assertIs(default_tls_context(), default_tls_context())
            first = NativeExitAuditor._http_probe_via_port(12345, "https://api.ip.sb/geoip", 2)
            second = NativeExitAuditor._http_probe_via_port(12345, "https://api.ip.sb/geoip", 2)

        self.assertEqual(factory.call_count, 1)
        self.assertEqual(first["country"], "SG")
        self.assertEqual(second["exit_ip"], "198.51.100.10")
        self.assertEqual(contexts[0].wrap_socket.call_args.kwargs["server_hostname"], "api.ip.sb")
if __name__ == "__main__":
    unittest.main()
