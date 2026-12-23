import unittest

import geo_classify as geo
import build_flclash_aggregate as build


class CountryClassificationTests(unittest.TestCase):
    def test_flags_and_explicit_names(self):
        cases = {
            "🇭🇰 HK 01": "HK",
            "香港 10 MB": "HK",
            "台湾 01": "TW",
            "日本 JP 01": "JP",
            "UK 01": "GB",
            "巴西 01": "BR",
            "🇮🇷 Iran": "IR",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(geo.country_from_name(name), expected)

    def test_full_country_name_wins_over_short_code(self):
        self.assertEqual(geo.country_from_name("Indonesia 01"), "ID")
        self.assertEqual(geo.country_from_name("IN · VLESS"), "IN")

    def test_protocol_ss_is_not_south_sudan(self):
        self.assertEqual(geo.country_from_name("SS-007"), "")
        self.assertEqual(geo.country_from_name("🇯🇵 JP-SS-01"), "JP")
        self.assertEqual(geo.country_from_name("🇸🇸 South Sudan"), "SS")

    def test_vpn_gate_official_country_prefix_wins(self):
        self.assertEqual(geo.country_from_name("JP-家宽-01-laud"), "JP")
        self.assertEqual(geo.country_from_name("KR-家宽-01-test"), "KR")

    def test_filter_uses_explicit_country_marker_only(self):
        self.assertIsNotNone(__import__("re").search(geo.country_filter("IN"), "[IN] source | India 01"))
        self.assertIsNone(__import__("re").search(geo.country_filter("IN"), "[ID] source | Indonesia 01"))
        self.assertIsNotNone(__import__("re").search(geo.country_filter("GB"), "[GB] source | UK 01"))
        self.assertIsNone(__import__("re").search(geo.country_filter("SS"), "[US] source | SS-007"))

    def test_residential_sources(self):
        self.assertTrue(geo.is_residential({"label": "住宅VPN Gate", "url": ""}))
        self.assertTrue(geo.is_residential({"label": "住宅韩国2", "url": ""}))
        self.assertTrue(geo.is_residential({"label": "", "url": "https://example/residential-by-country/clash-TW.yaml"}))
        self.assertFalse(geo.is_residential({"label": "免费lemonnova", "url": ""}))

    def test_source_hint_supports_iso_code(self):
        self.assertEqual(geo.hint_code({"country_hint": "TW"}), "TW")

    def test_deduplicated_residential_nodes_keep_their_own_country(self):
        sources = [
            {"key": "40-source-2", "label": "住宅台湾", "url": "", "country_hint": "TW"},
            {"key": "45-2-2", "label": "住宅越南", "url": ""},
        ]
        fallbacks = {
            "40-source-2": [{"name": "🇹🇼 台湾家宽", "server": "192.0.2.1", "port": 443, "type": "ss", "cipher": "aes-128-gcm", "password": "test"}],
            "45-2-2": [{"name": "🇻🇳 越南家宽", "server": "192.0.2.2", "port": 443, "type": "ss", "cipher": "aes-128-gcm", "password": "test"}],
        }
        config, status, classification = build.build_flattened(sources, None, fallbacks)
        groups = {group["name"]: group for group in config["proxy-groups"]}
        self.assertEqual(len(groups["🏠 台灣"]["proxies"]), 1)
        self.assertEqual(len(groups["🏠 越南"]["proxies"]), 1)
        self.assertTrue(config["classified-providers"]["40-source-2"][0]["name"].startswith("🏠 [TW] "))
        self.assertTrue(config["classified-providers"]["45-2-2"][0]["name"].startswith("🏠 [VN] "))
        self.assertEqual(classification["40-source-2"]["country_codes"], ["TW"])
        self.assertTrue(all("其他地区" not in group["name"] for group in config["proxy-groups"]))

    def test_same_node_in_two_sources_does_not_erase_either_source(self):
        node = {"name": "shared", "server": "192.0.2.1", "port": 443, "type": "ss", "cipher": "aes-128-gcm", "password": "test"}
        sources = [
            {"key": "one", "label": "one", "url": "", "country_hint": "TW"},
            {"key": "two", "label": "two", "url": "", "country_hint": "HK"},
        ]
        config, _, classification = build.build_flattened(sources, None, {key: [dict(node)] for key in ("one", "two")})
        self.assertEqual(len(config["proxies"]), 2)
        self.assertEqual(len(config["classified-providers"]["one"]), 1)
        self.assertEqual(len(config["classified-providers"]["two"]), 1)
        self.assertTrue(config["proxies"][0]["name"].startswith("[TW] one | "))
        self.assertTrue(config["proxies"][1]["name"].startswith("[HK] two | "))

    def test_empty_and_numeric_authentication_fields_are_normalized(self):
        node = build.normalize_node({"username": None, "password": 123456, "uuid": 42})
        self.assertNotIn("username", node)
        self.assertEqual(node["password"], "123456")
        self.assertEqual(node["uuid"], "42")


if __name__ == "__main__":
    unittest.main()
