"""Country detection and cached server geolocation for FlClash sources."""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import re
import socket
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

import maxminddb

ROOT = Path(__file__).resolve().parent.parent
COUNTRIES = json.loads((ROOT / "countries.json").read_text(encoding="utf-8"))
BY_CODE = {item["code"]: item for item in COUNTRIES}
EXTRA_ALIASES = {
    "TW": ["台湾", "台灣"],
    "CN": ["中国大陆", "中國大陸"],
    "HK": ["中国香港", "中國香港"],
    "MO": ["中国澳门", "中國澳門"],
    "KR": ["南韩", "南韓"],
    "KP": ["北韩", "北韓"],
    "LA": ["老挝", "老撾"],
    "BN": ["文莱", "汶萊"],
    "SY": ["叙利亚", "敘利亞"],
    "SA": ["沙特"],
    "AE": ["阿联酋", "阿聯酋"],
    "CZ": ["捷克"],
    "TR": ["土耳其"],
}
for code, aliases in EXTRA_ALIASES.items():
    if code in BY_CODE:
        BY_CODE[code]["aliases"] = sorted(set(BY_CODE[code]["aliases"]) | set(aliases))

# In a name such as "SS-007", SS means Shadowsocks, not South Sudan.
AMBIGUOUS_CODES = {"AS", "SS", "TO"}

# Ordinary country entries start with East/Southeast Asia, followed by the
# rest of Asia-Pacific, Europe, the Americas, the Middle East and Africa.
# These are display regions only, not proxy routing rules or source filters.
COUNTRY_REGIONS = (
    ("亚太", (
        "CN", "TW", "HK", "MO", "JP", "KR", "KP", "SG", "MY", "TH", "VN", "PH", "ID", "BN", "KH", "LA", "MM", "TL",
        "IN", "LK", "BD", "NP", "BT", "MV", "PK", "AF", "MN", "KZ", "KG", "TJ", "TM", "UZ",
        "AU", "NZ", "FJ", "PG", "SB", "VU", "NC", "PF", "KI", "TO", "WS", "FM", "PW", "MH", "NR", "TV", "CK", "NU", "TK",
        "AS", "GU", "MP", "UM", "CX", "CC", "NF", "HM", "PN",
    )),
    ("欧洲", (
        "GB", "IE", "FR", "DE", "NL", "BE", "LU", "CH", "AT", "IT", "ES", "PT", "AD", "MC", "SM", "VA", "MT", "LI",
        "DK", "NO", "SE", "FI", "IS", "AX", "FO", "SJ", "EE", "LV", "LT", "PL", "CZ", "SK", "HU", "RO", "BG", "GR",
        "AL", "RS", "HR", "BA", "SI", "ME", "MK", "MD", "UA", "BY", "RU", "GI", "GG", "IM", "JE", "XK",
    )),
    ("美洲", (
        "US", "CA", "MX", "BZ", "GT", "HN", "SV", "NI", "CR", "PA", "CU", "JM", "HT", "DO", "BS", "PR", "VI", "VG",
        "AI", "AG", "DM", "GD", "KN", "LC", "MS", "VC", "TT", "BB", "GP", "MQ", "BL", "MF", "SX", "BQ", "CW", "AW",
        "TC", "KY", "BM", "GL", "PM", "BR", "AR", "CL", "UY", "PY", "BO", "PE", "EC", "CO", "VE", "GY", "SR", "GF", "FK",
    )),
    ("中东", (
        "AE", "SA", "QA", "KW", "BH", "OM", "YE", "IQ", "IR", "IL", "JO", "LB", "SY", "PS", "TR", "CY", "AM", "AZ", "GE", "IO",
    )),
    ("非洲", (
        "ZA", "EG", "NG", "KE", "GH", "MA", "DZ", "TN", "LY", "SD", "SS", "ET", "ER", "DJ", "SO", "TZ", "UG", "RW", "BI",
        "CD", "CG", "GA", "GQ", "CM", "CF", "TD", "NE", "ML", "BF", "SN", "GM", "GW", "GN", "SL", "LR", "CI", "TG", "BJ",
        "MR", "CV", "ST", "AO", "ZM", "ZW", "MW", "MZ", "BW", "NA", "SZ", "LS", "MG", "MU", "SC", "KM", "YT", "RE", "SH", "EH", "WF", "TF",
    )),
    ("其他地区代码", ("AQ", "BV", "GS")),
)
_COUNTRY_ORDER = {
    code: (region_index, code_index)
    for region_index, (_, codes) in enumerate(COUNTRY_REGIONS)
    for code_index, code in enumerate(codes)
}


def sort_country_codes(codes) -> list[str]:
    """Put Asia-Pacific first, then keep a stable order within each region."""
    return sorted(set(codes), key=lambda code: _COUNTRY_ORDER.get(code, (len(COUNTRY_REGIONS), 999)) + (BY_CODE.get(code, {}).get("name_zh", code), code))


def flag_code(text: str) -> str:
    for item in COUNTRIES:
        if item.get("flag") and item["flag"] in text:
            return item["code"]
    return ""


def _alias_pattern(alias: str) -> str:
    if alias.isascii():
        return rf"(?<![A-Za-z]){re.escape(alias)}(?![A-Za-z])"
    return re.escape(alias)


ALIASES = sorted(
    (
        (len(alias), item["code"], re.compile(_alias_pattern(alias), re.I))
        for item in COUNTRIES
        for alias in BY_CODE[item["code"]]["aliases"]
        if len(alias) >= 2 and alias not in AMBIGUOUS_CODES
    ),
    key=lambda item: item[0],
    reverse=True,
)


def country_from_name(name: str) -> str:
    """Prefer explicit flags and full names over ambiguous short codes."""
    flag = flag_code(name)
    if flag:
        return flag
    for _, code, pattern in ALIASES:
        if pattern.search(name):
            return code
    for code in re.findall(r"(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])", name):
        if code in AMBIGUOUS_CODES:
            continue
        if code in BY_CODE:
            return code
    return ""


def country_filter(code: str) -> str:
    """Match only our explicit marker, not protocol names or source text."""
    return rf"(?:^|\s)\[{re.escape(code)}\](?:\s|$)"


def country_label(code: str, residential: bool = False) -> str:
    item = BY_CODE[code]
    return f"{'🏠 ' if residential else item.get('flag', '') + ' '}{item['name_zh']}"


def is_residential(source: dict) -> bool:
    text = f"{source.get('label', '')} {source.get('url', '')} {source.get('key', '')}"
    return bool(source.get("residential")) or "住宅" in text or "residential-by-country" in text or "vpn-gate" in text


def hint_code(source: dict) -> str:
    hint = str(source.get("country_hint", "")).strip()
    if hint.upper() in BY_CODE:
        return hint.upper()
    return country_from_name(hint)


class GeoClassifier:
    def __init__(self, database: Path, cache_file: Path):
        self.reader = maxminddb.open_database(str(database))
        self.cache_file = cache_file
        self.cache = json.loads(cache_file.read_text(encoding="utf-8")) if cache_file.exists() else {}

    def close(self) -> None:
        self.reader.close()
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.cache_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.cache, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        temporary.replace(self.cache_file)

    def lookup_ip(self, value: str) -> str:
        try:
            address = ipaddress.ip_address(value)
            if not address.is_global:
                return ""
            result = self.reader.get(value) or {}
            code = (result.get("country") or result.get("registered_country") or {}).get("iso_code", "")
            return code if code in BY_CODE else ""
        except (ValueError, OSError):
            return ""

    @staticmethod
    def resolve(host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            return sorted({info[4][0] for info in infos})
        except (OSError, UnicodeError):
            return []

    def prepare(self, hosts: set[str]) -> None:
        now = datetime.now(timezone.utc).timestamp()
        pending = []
        for host in hosts:
            if self.lookup_ip(host):
                continue
            row = self.cache.get(host, {})
            if row.get("country") in BY_CODE and now - row.get("checked_at", 0) < 7 * 86400:
                continue
            if row.get("ips") and now - row.get("checked_at", 0) < 86400:
                continue
            pending.append(host)
        if pending:
            with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
                for host, ips in zip(pending, pool.map(self.resolve, pending)):
                    country = next((code for ip in ips if (code := self.lookup_ip(ip))), "")
                    self.cache[host] = {
                        "ips": ips,
                        "country": country,
                        "checked_at": now,
                        "version": 2,
                    }

        # Query only hosts for which DNS plus the local database gave no
        # country. Results are cached so routine six-hour builds stay cheap.
        online = [
            host for host in hosts
            if not self.country(host)
            and now - self.cache.get(host, {}).get("online_checked_at", 0) >= 86400
        ]
        if online:
            with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
                for host, country in zip(online, pool.map(self.online_country, online)):
                    row = self.cache.setdefault(host, {})
                    row["online_checked_at"] = now
                    if country:
                        row["country"] = country
                        row["source"] = "ipwho.is"
                        row["version"] = 2

    @staticmethod
    def online_country(host: str) -> str:
        try:
            request = Request(
                f"https://api.ipwho.is/{host}?fields=success,country_code",
                headers={"User-Agent": "FlClash-Aggregator/2.0", "Accept": "application/json"},
            )
            with urlopen(request, timeout=15) as response:
                result = json.load(response)
            code = str(result.get("country_code", "")).upper()
            return code if result.get("success") and code in BY_CODE else ""
        except (OSError, ValueError, TypeError):
            return ""

    def country(self, host: str) -> str:
        direct = self.lookup_ip(host)
        if direct:
            return direct
        row = self.cache.get(host, {})
        if row.get("country") in BY_CODE:
            return row["country"]
        return next((code for ip in row.get("ips", []) if (code := self.lookup_ip(ip))), "")
