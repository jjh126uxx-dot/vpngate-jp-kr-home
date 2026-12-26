#!/usr/bin/env python3
from __future__ import annotations

import unittest

import build_cloud_aggregate as bca


class CloudAggregateTests(unittest.TestCase):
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
        cfg = bca.build_from_documents(srcs, {})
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
        self.assertEqual(v.get("client-fingerprint"), "chrome")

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
        cfg = bca.build_from_documents(
            [
                ({"key": "s1", "label": "普通"}, {"proxies": [ordinary_jp, res_jp, loopback, banner]}, "t"),
            ],
            {},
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
        self.assertTrue(groups["🇯🇵 日本 · 自动选择"]["lazy"] is True)
        self.assertTrue(groups["🚀 自动选择"]["lazy"] is True)
        self.assertGreaterEqual(cfg.get("memory-limit", 0), 1_000_000_000)



    def test_zero_storm_url_test_and_flat_auto_pools(self):

        # Build enough ordinary nodes across JP/HK/US so pools exist

        nodes = []

        for i in range(30):

            nodes.append({"name": f"🇯🇵 日本节点{i:02d}", "type": "ss", "server": f"203.0.113.{i+1}", "port": 8388, "cipher": "aes-256-gcm", "password": "p"})

            nodes.append({"name": f"🇭🇰 香港节点{i:02d}", "type": "ss", "server": f"198.51.100.{i+1}", "port": 8388, "cipher": "aes-256-gcm", "password": "p"})

        cfg = bca.build_from_documents([({"key": "srcX", "label": "普通"}, {"proxies": nodes}, "t")], {})

        info = bca.validate_cloud_layout(cfg)

        self.assertEqual(info["total_inline_nodes"], 60)

        groups = {g["name"]: g for g in cfg["proxy-groups"]}

        providers = cfg["proxy-providers"]

        group_names = set(groups)



        # 1. All url-test groups: no url override, no proxies list, use inline providers, interval >= 86400, tolerance 0

        for g in cfg["proxy-groups"]:

            if g["type"] == "url-test":

                self.assertNotIn("url", g, g["name"])

                self.assertNotIn("proxies", g, g["name"])

                self.assertTrue(g.get("use"))

                self.assertGreaterEqual(g["interval"], 86400)

                self.assertEqual(g["tolerance"], 0)

                self.assertGreater(g["timeout"], 0)

                self.assertLessEqual(g["timeout"], 3000)

                self.assertFalse(g.get("fixed"))

            elif g["type"] == "select":

                self.assertEqual(g.get("interval", 0), 0)

                self.assertGreater(g["timeout"], 0)

                self.assertLessEqual(g["timeout"], 3000)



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

            hc = pdef.get("health-check")
            if hc is not None:
                self.assertFalse(hc.get("enable", True))
                self.assertEqual(int(hc.get("interval") or 0), 0)
                self.assertLessEqual(int(hc.get("timeout") or 0), 3000)



        # 4. Every ordinary node with a country appears in its country visible selector (0 loss)

        all_vis = []

        for gname, g in groups.items():

            if g["type"] == "select" and not gname.startswith(("🧭", "🏠", "🚀")) and gname != "🌍 全部节点":

                self.assertTrue(gname.endswith("自动选择") is False)

                all_vis.extend(g["proxies"][1:])

        self.assertEqual(len(all_vis), 60)

        self.assertEqual(set(all_vis), {n["name"] for n in cfg["proxies"]})



    def test_country_auto_and_selector_membership_match(self):

        nodes = [

            {"name": "🇯🇵 日本A", "type": "ss", "server": "203.0.113.101", "port": 8388, "cipher": "aes-256-gcm", "password": "p"},

            {"name": "🇯🇵 日本B", "type": "ss", "server": "203.0.113.102", "port": 8388, "cipher": "aes-256-gcm", "password": "p"},

            {"name": "🇯🇵 家宽C", "type": "ss", "server": "203.0.113.103", "port": 8388, "cipher": "aes-256-gcm", "password": "p"},

        ]

        cfg = bca.build_from_documents([({"key": "s", "label": "普通"}, {"proxies": nodes}, "t")], {})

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

if __name__ == "__main__":
    unittest.main()
