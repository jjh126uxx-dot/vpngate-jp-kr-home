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


if __name__ == "__main__":
    unittest.main()
