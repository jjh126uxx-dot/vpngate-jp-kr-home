import unittest

import geo_classify as geo
import build_flclash_aggregate as build
from native_core_audit import node_key as audit_node_key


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
        self.assertIsNone(__import__("re").search(geo.country_filter("JP"), "🏠 [JP] res | node"))
        self.assertIsNone(__import__("re").search(geo.country_filter("JP"), "foo [JP] bar"))
        self.assertIsNotNone(__import__("re").search(geo.country_filter("JP", True), "🏠 [JP] res | node"))
        self.assertIsNone(__import__("re").search(geo.country_filter("JP", True), "[JP] normal | node"))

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
        self.assertEqual(len(groups["🏠 台灣"]["proxies"]), 2)
        self.assertEqual(len(groups["🏠 越南"]["proxies"]), 2)
        self.assertEqual(groups["🏠 住宅"]["proxies"][0], "🏠 住宅 · 自动选择")
        for label in ("🏠 台灣", "🏠 越南"):
            auto = groups[label]["proxies"][0]
            self.assertEqual(auto, f"{label} · 自动选择")
            self.assertEqual(groups[auto]["type"], "url-test")
            self.assertTrue(groups[auto]["hidden"])
            self.assertEqual(len(groups[auto]["proxies"]), 1)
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

    def test_countries_start_with_asia_pacific(self):
        ordered = geo.sort_country_codes(["US", "DE", "JP", "BR", "CN", "AU", "TW", "HK"])
        self.assertEqual(ordered, ["CN", "TW", "HK", "JP", "AU", "DE", "US", "BR"])
        self.assertEqual(len(geo._COUNTRY_ORDER), sum(len(codes) for _, codes in geo.COUNTRY_REGIONS))
        self.assertEqual(set(geo.BY_CODE), set(geo._COUNTRY_ORDER))

    def test_country_auto_selection_is_first_and_only_uses_that_country(self):
        classification = {
            "one": {"country_codes": ["US", "JP"], "residential": False},
            "home": {"country_codes": ["TW"], "residential": True},
        }
        groups = build.make_groups(["one-classified", "home-classified"], ["one-classified"], ["home-classified"], classification)
        by_name = {group["name"]: group for group in groups}
        japan = by_name["🇯🇵 日本"]
        auto = by_name[japan["proxies"][0]]
        self.assertEqual(japan["type"], "select")
        self.assertEqual(auto["name"], "🇯🇵 日本 · 自动选择")
        self.assertEqual(auto["type"], "url-test")
        self.assertTrue(auto["hidden"])
        self.assertEqual(auto["use"], ["one-classified"])
        self.assertEqual(auto["filter"], geo.country_filter("JP"))
        self.assertEqual(japan["filter"], auto["filter"])
        self.assertEqual(japan["use"], ["one-classified"])
        self.assertEqual(by_name["🏠 台灣"]["type"], "select")
        self.assertEqual(by_name["🏠 台灣"]["proxies"][0], "🏠 台灣 · 自动选择")
        self.assertEqual(by_name["🏠 台灣 · 自动选择"]["use"], ["home-classified"])
        self.assertEqual(by_name["🏠 住宅"]["proxies"][0], "🏠 住宅 · 自动选择")
        self.assertEqual(by_name["🏠 住宅 · 自动选择"]["proxies"], ["🏠 台灣 · 自动选择"])
        self.assertNotIn("hidden", by_name["🏠 台灣"])
        control = by_name["🧭 节点总控"]["proxies"]
        self.assertLess(control.index("🇯🇵 日本"), control.index("🇺🇸 美国"))
        self.assertTrue(all(" · 自动选择" not in name for name in control))

    def test_country_groups_only_expand_sources_containing_that_country(self):
        classification = {
            "japan": {"country_codes": ["JP"], "residential": False},
            "america": {"country_codes": ["US"], "residential": False},
            "home": {"country_codes": ["JP"], "residential": True},
        }
        groups = build.make_groups(
            ["japan-classified", "america-classified", "home-classified"],
            ["japan-classified", "america-classified"],
            ["home-classified"],
            classification,
        )
        by_name = {group["name"]: group for group in groups}
        self.assertEqual(by_name["🇯🇵 日本 · 自动选择"]["use"], ["japan-classified"])
        self.assertEqual(by_name["🇯🇵 日本"]["use"], ["japan-classified"])
        self.assertEqual(by_name["🇺🇸 美国"]["use"], ["america-classified"])
        self.assertEqual(by_name["🏠 日本"]["use"], ["home-classified"])
        self.assertEqual(by_name["🏠 日本 · 自动选择"]["use"], ["home-classified"])

    def test_every_selection_category_has_its_low_latency_group_first(self):
        classification = {
            "one": {"country_codes": ["US", "JP"], "residential": False},
            "home": {"country_codes": ["TW"], "residential": True},
        }
        groups = build.make_groups(["one-classified", "home-classified"], ["one-classified"], ["home-classified"], classification)
        by_name = {group["name"]: group for group in groups}
        for label in ("🇺🇸 美国", "🇯🇵 日本", "🏠 台灣", "🏠 住宅"):
            with self.subTest(label=label):
                group = by_name[label]
                self.assertEqual(group["type"], "select")
                auto_name = group["proxies"][0]
                self.assertIn("自动选择", auto_name)
                auto = by_name[auto_name]
                self.assertEqual(auto["type"], "url-test")
                self.assertTrue(auto["hidden"])
                self.assertEqual(auto["tolerance"], 0)
                self.assertEqual(auto["interval"], 300)
                if label == "🏠 台灣":
                    self.assertEqual(auto["filter"], geo.country_filter("TW", True))
                    self.assertEqual(auto["use"], ["home-classified"])
                if label == "🏠 住宅":
                    self.assertNotIn("one-classified", " ".join(auto.get("use") or []))
                    self.assertEqual(auto["proxies"], ["🏠 台灣 · 自动选择"])

    def test_fixed_country_pools_and_clean_stable_names(self):
        pools = {
            (False, "JP"): ["pool-n-jp"],
            (True, "JP"): ["pool-r-jp"],
        }
        classification = {
            "pool-n-jp": {"country_codes": ["JP"]},
            "pool-r-jp": {"country_codes": ["JP"]},
        }
        groups = build.make_groups(
            ["pool-n-jp", "pool-r-jp"], ["pool-n-jp"], ["pool-r-jp"], classification, country_pools=pools
        )
        by_name = {g["name"]: g for g in groups}
        self.assertEqual(by_name["🇯🇵 日本"]["use"], ["pool-n-jp"])
        self.assertEqual(by_name["🇯🇵 日本 · 自动选择"]["use"], ["pool-n-jp"])
        self.assertEqual(by_name["🏠 日本"]["use"], ["pool-r-jp"])
        self.assertEqual(by_name["🏠 日本 · 自动选择"]["use"], ["pool-r-jp"])
        self.assertEqual(by_name["🧭 节点总控"]["proxies"][0], "🚀 自动选择")
        for label in ("🇯🇵 日本", "🏠 日本", "🏠 住宅"):
            self.assertEqual(by_name[label]["proxies"][0], f"{label} · 自动选择")
            self.assertEqual(by_name[f"{label} · 自动选择"]["tolerance"], 0)

    def test_clean_tail_removes_fake_flags_and_volatile_counters(self):
        n1 = geo.clean_tail_label("[JP] 29-hdyou | 🇮🇱 IL_109 | 0.95MB/s", "JP")
        n2 = geo.clean_tail_label("🇮🇱 IL_109 | 1.4MB/s", "JP")
        self.assertNotIn("🇮🇱", n1)
        self.assertNotIn("IL", n1)
        self.assertNotIn("MB/s", n1)
        self.assertIn("JP", n1)
        # stable fingerprint suffix means name does not drift when only speed/counter changes
        full_a = geo.classified_node_name("JP", "src", "[NoMoreWalls#101] 🇮🇱 IL_5 | 1MB/s", "deadbeef1234")
        full_b = geo.classified_node_name("JP", "src", "[NoMoreWalls#999] 🇮🇱 IL_5 | 9MB/s", "deadbeef1234")
        self.assertTrue(full_a.startswith("[JP] src | "))
        self.assertTrue(full_a.endswith(" · deadbe"))

    def test_residential_countries_use_asia_pacific_first_order(self):
        classification = {
            "us-home": {"country_codes": ["US"], "residential": True},
            "de-home": {"country_codes": ["DE"], "residential": True},
            "jp-home": {"country_codes": ["JP"], "residential": True},
            "tw-home": {"country_codes": ["TW"], "residential": True},
        }
        providers = [f"{key}-classified" for key in classification]
        groups = build.make_groups(providers, [], providers, classification)
        by_name = {group["name"]: group for group in groups}
        residential = [name for name in by_name["🏠 住宅"]["proxies"][1:] if name in by_name]
        self.assertEqual(residential, ["🏠 台灣", "🏠 日本", "🏠 德国", "🏠 美国"])

    def test_original_source_still_refreshes_from_its_own_url(self):
        source = {
            "key": "original",
            "label": "Original source",
            "url": "https://upstream.example/feed.yaml",
            "aggregate_url": "https://cache.example/aggregate.yaml",
            "interval_seconds": 86400,
        }
        config = build.build_dynamic([source])
        provider = config["proxy-providers"]["original"]
        self.assertEqual(provider["url"], source["url"])
        self.assertEqual(provider["type"], "http")
        self.assertEqual(provider["interval"], 86400)
        self.assertNotEqual(provider["url"], source["aggregate_url"])

    def test_latency_hash_and_flag_code_regressions(self):
        self.assertNotEqual(geo.country_from_name("🇻🇳 VN 162ms"), "MS")
        self.assertEqual(geo.country_from_name("美国 118 [1a01296ad3bfb00b]"), "US")
        self.assertEqual(geo.country_from_name("🇨🇳TW-家宽-01"), "TW")
        self.assertEqual(geo.country_from_name("GB【高速节点：https://gb.example.com】"), "GB")
        self.assertEqual(geo.country_from_name("台湾01|501ms|14Mbps|住宅"), "TW")
        self.assertEqual(geo.country_from_name("泰国-曼谷-07【家宽】"), "TH")

    def test_node_name_country_wins_over_source_hint_in_source_code(self):
        source = {"key": "us-src", "country_hint": "🇺🇸 美国"}
        self.assertEqual(build.source_code({"name": "🇸🇬 Singapore 02"}, source), "SG")
        self.assertEqual(build.source_code({"name": "🇬🇧 GB-07"}, source), "GB")
        self.assertEqual(build.source_code({"name": "plain-node-9"}, source), "US")

    def test_audit_node_key_matches_build_node_key(self):
        node = build.normalize_node({"name": "n1", "type": "ss", "server": "192.0.2.9", "port": "8388", "cipher": "aes-256-gcm", "password": "pw"})
        self.assertEqual(audit_node_key(node), build.node_key(node))

    def test_verified_audit_filters_fake_flags_dead_and_untested(self):
        sources = [
            {"key": "normal", "label": "免费normal", "url": "https://example.com/normal.yaml", "country_hint": "🇺🇸 美国"},
            {"key": "home", "label": "住宅韩国", "url": "https://example.com/home.yaml", "residential": True},
        ]
        fake_us_real_th = {"name": "美国 01", "type": "ss", "server": "192.0.2.11", "port": 8388, "cipher": "aes-256-gcm", "password": "a"}
        dead_us = {"name": "美国 02", "type": "ss", "server": "192.0.2.12", "port": 8388, "cipher": "aes-256-gcm", "password": "b"}
        untested_jp = {"name": "日本 03", "type": "ss", "server": "192.0.2.13", "port": 8388, "cipher": "aes-256-gcm", "password": "c"}
        real_kr_res = {"name": "🇰🇷 韩国 (South Korea) 01 (家宽)", "type": "trojan", "server": "192.0.2.14", "port": 443, "password": "d"}
        fallbacks = {"normal": [fake_us_real_th, dead_us, untested_jp], "home": [real_kr_res]}
        import build_flclash_aggregate as b
        # Patch load_source via fallbacks/cache by temporarily intercepting
        orig_load = b.load_source
        b.load_source = lambda s, c, fb=None: ({"proxies": fallbacks[s["key"]]}, {"ok": True, "fetch": "mock", "url_used": "mock", "errors": []})
        try:
            keys = {name: b.node_key(b.normalize_node(n)) for name, n in (
                ("fake", fake_us_real_th), ("dead", dead_us), ("untested", untested_jp), ("res", real_kr_res)
            )}
            audit = {
                keys["fake"]: {"alive": True, "country": "TH", "exit_ip": "1.2.3.4", "checked_at": 1},
                keys["dead"]: {"alive": False, "country": "", "checked_at": 1},
                keys["res"]: {"alive": True, "country": "KR", "exit_ip": "5.6.7.8", "checked_at": 1},
            }
            cfg, status, classification = b.build_flattened(
                sources, None, fallbacks, audit_results=audit, require_verified=True
            )
        finally:
            b.load_source = orig_load

        names = [n["name"] for n in cfg["proxies"]]
        # Fake US exiting in TH must carry [TH] marker and land only in Thailand.
        th_names = [n for n in names if n.startswith("[TH]")]
        self.assertEqual(len(th_names), 1)
        self.assertIn("泰国", th_names[0])
        self.assertNotIn("美国", th_names[0])
        self.assertFalse(any(n.startswith("[US]") for n in names))
        self.assertFalse(any("美国 02" in n for n in names))
        self.assertFalse(any("日本 03" in n for n in names))
        self.assertEqual(classification["normal"]["country_codes"], ["TH"])
        self.assertEqual(classification["home"]["country_codes"], ["KR"])

        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertIn("🇹🇭 泰国", groups)
        self.assertIn("🏠 韩国", groups)
        self.assertNotIn("🇺🇸 美国", groups)
        self.assertFalse(any("其他地区" in g for g in groups))
        self.assertEqual(groups["🇹🇭 泰国"]["proxies"][0], "🇹🇭 泰国 · 自动选择")
        self.assertEqual(groups["🇹🇭 泰国 · 自动选择"]["tolerance"], 0)
        self.assertEqual(groups["🇹🇭 泰国 · 自动选择"]["type"], "url-test")
        self.assertEqual(groups["🧭 节点总控"]["proxies"][0], "🚀 自动选择")
        self.assertEqual(groups["🧭 节点总控"]["proxies"][2], "🏠 住宅")


if __name__ == "__main__":
    unittest.main()
