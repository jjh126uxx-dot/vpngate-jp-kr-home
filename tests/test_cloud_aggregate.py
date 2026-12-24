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
        res_tw_auto = groups["🏠 台灣 · 自动选择"]
        self.assertTrue(all(n.startswith("🏠 ") for n in res_tw_auto["proxies"]))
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
        self.assertFalse(any("HY-LOCAL" in m for m in groups["🚀 自动选择"]["proxies"]))
        self.assertTrue(groups["🇯🇵 日本 · 自动选择"]["lazy"] is True)
        self.assertFalse(groups["🚀 自动选择"]["lazy"])
        self.assertGreaterEqual(cfg.get("memory-limit", 0), 1_000_000_000)


if __name__ == "__main__":
    unittest.main()
