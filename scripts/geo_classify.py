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


# Strip trailing latency ("123ms"), throughput ("2.4MB/s"), volume ("140MB") and
# hex hash tags ("[fb78c1...]") before hunting two-letter country codes, so
# "162ms" never matches MS and "1GB" never matches GB.
_LATENCY_RE = re.compile(r"\d+(?:\.\d+)?\s*(?:ms|毫秒|s|秒)\b", re.I)
_BANDWIDTH_RE = re.compile(r"\d+(?:\.\d+)?\s*(?:[KMGT]?B(?:/s)?|[KMGT]bps|Mbps|Gbps|mbps|kbps)\b", re.I)
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{7,}\b")

# Two-letter tokens that are almost never a country in a proxy name unless
# accompanied by a flag or full country name.
SOFT_AMBIGUOUS_CODES = {
    "NO", "SO", "AM", "AS", "BY", "OR", "ON", "TO", "TV", "ME", "MD",
    "CD", "CF", "TD", "BI", "NA", "IO", "IN",
}
# Note: IN is kept for exact uppercase "IN" tokens ("IN · VLESS") while lowercase "in"
# is never matched because we use case-sensitive matching below.

_UPPER_ALIAS_MAP: dict[str, str] = {}
for item in COUNTRIES:
    code = item["code"]
    for alias in BY_CODE[code].get("aliases", []):
        if alias.isascii() and len(alias) == 2 and alias.isupper() and alias not in ("SS",):
            _UPPER_ALIAS_MAP[alias] = code
_UPPER_ALIAS_MAP["UK"] = "GB"
_UPPER_ALIAS_MAP["EL"] = "GR"


def _clean_for_code(text: str) -> str:
    cleaned = re.sub(r"[A-Za-z0-9.-]+\.(?:com|top|net|cc|su|xyz|fun|online|vip|shop|site|me|io|link|cloud|info|click|fast|hosting|ir)(?![A-Za-z])", " ", text, flags=re.I)
    cleaned = re.sub(r"@[A-Za-z0-9_]+", " ", cleaned)
    # Remove ms / MB / GB units (case-insensitive only attached to digits)
    cleaned = re.sub(r"\d+(?:\.\d+)?\s*(?:ms|KB|MB|GB|TB|B/s|MB/s|KB/s|Mbps|mbps|kbps|Kbps)(?![A-Za-z])", " ", cleaned, flags=re.I)
    cleaned = re.sub(r"\b\d+\s*(?:ms|ms\b)(?![A-Za-z])", " ", cleaned, flags=re.I)
    # Remove standalone numbers with unit suffixes glued to letters, e.g. "74ms"
    cleaned = re.sub(r"\d+(?:\.\d+)?[A-Za-z]*ms(?![A-Za-z])", " ", cleaned, flags=re.I)
    # Remove hex/hash tokens (alphanumeric with digits and hex letters, length >= 7, or 6+ hex)
    cleaned = re.sub(r"(?<![A-Za-z0-9])[0-9a-fA-F]{6,}(?![A-Za-z0-9])", " ", cleaned)
    cleaned = re.sub(r"\[[0-9a-fA-F]{6,}\]", " ", cleaned)
    # Remove bare bracket hex like [1a01296ad3bfb00b]
    cleaned = re.sub(r"\[[0-9a-zA-Z]{8,}\]", " ", cleaned)
    return cleaned


def _flag_positions(text: str) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for item in COUNTRIES:
        flag = item.get("flag")
        if flag:
            start = 0
            while True:
                pos = text.find(flag, start)
                if pos < 0:
                    break
                found.append((pos, item["code"]))
                start = pos + len(flag)
    found.sort(key=lambda x: x[0])
    return found


def flag_code(text: str) -> str:
    """Return the most plausible flag country in *text* using position + name context."""
    flags = _flag_positions(text)
    if not flags:
        return ""
    codes = [c for _, c in flags]
    first_pos = flags[0][0]
    cleaned = _clean_for_code(text)
    best_score = -1.0
    best_code = ""
    seen = set()
    for pos, code in flags:
        if code in seen:
            continue
        seen.add(code)
        score = 10.0
        if pos == first_pos:
            score += 4.0
        # Boost if an alias of this country appears explicitly in the text
        for alias in BY_CODE[code].get("aliases", []):
            if not alias or alias in AMBIGUOUS_CODES:
                continue
            if alias.isascii():
                # 2-letter codes only match uppercase
                flags_re = 0 if len(alias) <= 3 else re.I
                if re.search(rf"(?<![A-Za-z]){re.escape(alias)}(?![A-Za-z])", cleaned, flags_re):
                    score += 8.0
                    break
            elif alias in cleaned:
                score += 8.0
                break
        if code == "CN" and any(c in codes for c in ("TW", "HK", "MO")):
            score -= 25.0
        if code in ("TW", "HK", "MO") and "CN" in codes:
            score += 6.0
        if score > best_score:
            best_score = score
            best_code = code
    return best_code


def _alias_pattern(alias: str) -> str:
    if alias.isascii():
        return rf"(?<![A-Za-z]){re.escape(alias)}(?![A-Za-z])"
    return re.escape(alias)


# Non-2-letter aliases (Chinese names, English names, 3-letter codes like USA/TWN/UAE).
ALIASES = sorted(
    (
        (len(alias), item["code"], re.compile(_alias_pattern(alias), re.I if len(alias) > 3 else 0))
        for item in COUNTRIES
        for alias in BY_CODE[item["code"]]["aliases"]
        if len(alias) > 2 and alias not in AMBIGUOUS_CODES
    ),
    key=lambda item: item[0],
    reverse=True,
)

# Explicit Chinese country/region names that must never be lost inside a longer name.
_EXPLICIT_REGIONS = [
    ("台湾", "TW"), ("台灣", "TW"), ("香港", "HK"), ("澳门", "MO"), ("澳門", "MO"),
    ("日本", "JP"), ("韩国", "KR"), ("南韩", "KR"), ("南韓", "KR"), ("朝鲜", "KP"), ("北韩", "KP"),
    ("新加坡", "SG"), ("马来西亚", "MY"), ("馬來西亞", "MY"), ("泰国", "TH"), ("泰國", "TH"),
    ("越南", "VN"), ("菲律宾", "PH"), ("菲律賓", "PH"), ("印尼", "ID"), ("印度尼西亚", "ID"),
    ("印度", "IN"), ("美国", "US"), ("美國", "US"), ("英国", "GB"), ("英國", "GB"),
    ("德国", "DE"), ("德國", "DE"), ("法国", "FR"), ("法國", "FR"), ("俄罗斯", "RU"), ("俄羅斯", "RU"),
    ("加拿大", "CA"), ("澳大利亚", "AU"), ("澳洲", "AU"), ("澳大", "AU"), ("新西兰", "NZ"), ("紐西蘭", "NZ"),
    ("巴西", "BR"), ("阿根廷", "AR"), ("土耳其", "TR"), ("伊朗", "IR"), ("以色列", "IL"),
]

_UPPER_CODE_RE = re.compile(r"(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])")


def country_from_name(name: str) -> str:
    """Return ISO country code from node name, avoiding latency/hash false positives."""
    text = str(name or "")
    cleaned = _clean_for_code(text)

    # 1. Explicit Chinese country names (very strong signal, e.g. "伊朗 008" despite AD code).
    zh_hits = [(cleaned.index(zh), code) for zh, code in _EXPLICIT_REGIONS if zh in cleaned]
    # Filter out generic words like "大陆" false? 澳大 is prefix of 澳大利亚, harmless.

    # 2. Flags (scored).
    flag = flag_code(text)

    # 3. Strict uppercase 2-letter codes (including UK->GB).
    upper_codes = []
    for tok in _UPPER_CODE_RE.findall(cleaned):
        if tok in ("SS",):
            continue
        mapped = _UPPER_ALIAS_MAP.get(tok)
        if not mapped or mapped not in BY_CODE:
            continue
        if tok in SOFT_AMBIGUOUS_CODES and tok != "IN":
            continue
        upper_codes.append(mapped)

    # If Chinese explicit country word exists and agrees with flag or is in TW/HK/MO, use it.
    if zh_hits:
        # Prefer TW/HK/MO if mixed with CN (e.g. "中国台湾" or "🇨🇳 台湾")
        non_cn = [code for _, code in zh_hits if code != "CN"]
        if flag in non_cn:
            return flag
        if non_cn:
            # If there's also an uppercase code matching flag, trust flag; else explicit zh code.
            if flag and upper_codes and flag in upper_codes:
                return flag
            # Deduplicate preserving order
            uniq = list(dict.fromkeys(non_cn))
            # If there are 2 different non-CN explicit countries ("美国->芬兰"), prefer flag or first
            if flag and flag in uniq:
                return flag
            return uniq[0]
        return "CN"

    if flag:
        # Check CN flag with TW/HK/MO uppercase code (🇨🇳TW-...)
        if flag == "CN" and upper_codes:
            for c in ("TW", "HK", "MO"):
                if c in upper_codes:
                    return c
        # If first token uppercase code is TW/HK/MO and flag is CN, handled above.
        return flag

    # 4. Long explicit non-2-letter aliases (Taiwan, Hong Kong, TWN, etc.)
    for _, code, pattern in ALIASES:
        if pattern.search(cleaned):
            return code

    if upper_codes:
        return upper_codes[0]
    return ""


def country_filter(code: str, residential: bool = False) -> str:
    """Match only our line-start explicit marker.

    Normal pools emit `[CC] ...` names and residential pools emit `🏠 [CC] ...`
    names. Anchoring at `^` prevents a `🏠 [JP]` residential node from matching
    the ordinary Japan group, and prevents markers embedded mid-name from
    cross-matching.
    """
    if residential:
        return rf"^🏠 \[{re.escape(code)}\] "
    return rf"^\[{re.escape(code)}\] "


_FLAG_EMOJI_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")
_OTHER_EMOJI_RE = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F\u00A9\u00AE]")
_URL_RE = re.compile(r"https?://\S+|(?:www\.)?[a-zA-Z0-9-]+\.(?:com|net|org|xyz|top|cc|su|me|io|link|site|fun|shop|vip)(?:/\S*)?", re.I)
_HANDLE_RE = re.compile(r"@[A-Za-z0-9_]{3,}")
_BRACKET_TAG_RE = re.compile(r"\[[^\]]*(?:#\d+|NoMoreWalls|freeSub|Eternity|www\.|https?:|流量|剩余|到期)[^\]]*\]", re.I)
_HASH_BRACKET_RE = re.compile(r"\[[0-9a-fA-F]{6,}\]")
_HEX_HASH_RE = re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{8,}(?![A-Za-z0-9])")
_SPEED_RE = re.compile(r"\d+(?:\.\d+)?\s*(?:[KMGT]B(?:/s)?|[KMGT]bps|Mbps|Gbps|Kbps|mbps|kbps)(?![A-Za-z])", re.I)
_LATENCY_RE = re.compile(r"\d+(?:\.\d+)?\s*(?:ms|毫秒)(?![A-Za-z])", re.I)
_NUM_BAR_RE = re.compile(r"(?:^|\|)\s*\d{1,4}\s*(?=\|)")
_ISO_COUNTRY_TOKEN_RE = re.compile(r"(?<![A-Za-z])([A-Z]{2})(?=[_-]\d)")

# Pre-compiled combined regexes so cleaning 10k nodes does ONE pass per rule set
# instead of 300 regex compilations + substitutions per node (~2 min -> <0.2s).
_TARGET_ZH_MAP: dict[str, str] = {}
_ASCII_ALIAS_MAP: dict[str, str] = {}
_NON_ASCII_ALIAS_MAP: dict[str, str] = {}

for _item in COUNTRIES:
    _c = _item["code"]
    for _alias in BY_CODE[_c]["aliases"]:
        if (
            not _alias.isascii()
            and len(_alias) >= 2
            and _alias not in AMBIGUOUS_CODES
        ):
            _NON_ASCII_ALIAS_MAP[_alias] = _c
        elif (
            _alias.isascii()
            and len(_alias) >= 3
            and _alias.lower() not in {"state", "north", "south", "united", "china", "india", "turkey", "chile", "niger", "jordan", "georgia", "guinea"}
        ):
            _ASCII_ALIAS_MAP[_alias] = _c
for _alias, _code in _EXPLICIT_REGIONS:
    _NON_ASCII_ALIAS_MAP[_alias] = _code

_ASCII_ALIAS_RE = (
    re.compile(
        r"(?<![A-Za-z])(" + "|".join(sorted((re.escape(k) for k in _ASCII_ALIAS_MAP), key=len, reverse=True)) + r")(?![A-Za-z])",
        re.I,
    )
    if _ASCII_ALIAS_MAP else None
)
_ASCII_ALIAS_LOWER: dict[str, str] = {k.lower(): v for k, v in _ASCII_ALIAS_MAP.items()}
_NON_ASCII_ALIAS_RE = (
    re.compile("|".join(sorted((re.escape(k) for k in _NON_ASCII_ALIAS_MAP), key=len, reverse=True)))
    if _NON_ASCII_ALIAS_MAP else None
)
_ISO_TOKEN_RE = re.compile(r"(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])")


def clean_tail_label(raw_name: str, cc: str) -> str:
    """Strip volatile counters, fake flags and misleading country names.

    The leading country marker is authoritative (it comes from the measured
    exit IP). Upstream names often carry fake flags, foreign codes (``IL_109``),
    ``[NoMoreWalls#272]`` counters and ``0.95MB/s`` speed labels that change on
    every subscription update. Keeping them makes the user think they connected
    to the wrong country, and breaks ``selected_map`` when numbers change.
    """
    s = clean_str = str(raw_name or "")
    s = re.sub(r"^(?:🏠\s*)?\[[A-Z]{2}\]\s*", "", s.strip())
    s = re.sub(r"^[^\s|]{1,24}\s*\|\s+", "", s)
    s = _FLAG_EMOJI_RE.sub(" ", s)
    s = _OTHER_EMOJI_RE.sub(" ", s)
    s = _BRACKET_TAG_RE.sub(" ", s)
    s = _HASH_BRACKET_RE.sub(" ", s)
    s = _URL_RE.sub(" ", s)
    s = _HANDLE_RE.sub(" ", s)
    s = _HEX_HASH_RE.sub(" ", s)
    s = _SPEED_RE.sub(" ", s)
    s = _LATENCY_RE.sub(" ", s)
    s = _NUM_BAR_RE.sub(" | ", s)

    # Replace foreign two-letter codes in tokens like IL_109 with our cc.
    def _cc_sub(match: re.Match) -> str:
        tok = match.group(1)
        mapped = _UPPER_ALIAS_MAP.get(tok)
        if mapped and mapped != cc and tok not in ("SS",):
            return cc
        return tok

    target_zh = BY_CODE.get(cc, {}).get("name_zh", cc)
    # Pre-collapse regional combinations before single-name substitution.
    s = re.sub(r"中国台湾\s*(?:\(\s*Taiwan\s*\))?", "台湾", s, flags=re.I)
    s = re.sub(r"中国香港\s*(?:\(\s*Hong\s*Kong\s*\))?", "香港", s, flags=re.I)
    s = re.sub(r"中国澳门\s*(?:\(\s*Macao\s*\)|\(\s*Macau\s*\))?", "澳门", s, flags=re.I)
    s = _ISO_COUNTRY_TOKEN_RE.sub(_cc_sub, s)

    # Single-pass replacements via lookup tables (O(matches), not O(aliases)).
    def _iso_sub(m: re.Match) -> str:
        tok = m.group(0)
        code = _UPPER_ALIAS_MAP.get(tok)
        if not code or tok == "SS" or code == cc:
            return tok
        return target_zh

    s = _ISO_TOKEN_RE.sub(_iso_sub, s)
    s = re.sub(r"^[A-Z]{2}\s*·\s*", "", s)

    if _ASCII_ALIAS_RE is not None:
        def _ascii_sub(m: re.Match) -> str:
            code = _ASCII_ALIAS_MAP.get(m.group(1)) or _ASCII_ALIAS_MAP.get(m.group(1).title())
            if not code:
                for k, v in _ASCII_ALIAS_MAP.items():
                    if k.lower() == m.group(1).lower():
                        code = v
                        break
            if code and code != cc:
                return target_zh
            return m.group(0)

        # Lowercase dict for O(1) lookup
        s = _ASCII_ALIAS_RE.sub(lambda m: target_zh if (_ASCII_ALIAS_LOWER.get(m.group(1).lower()) and _ASCII_ALIAS_LOWER[m.group(1).lower()] != cc) else m.group(0), s)

    if _NON_ASCII_ALIAS_RE is not None:
        s = _NON_ASCII_ALIAS_RE.sub(lambda m: target_zh if _NON_ASCII_ALIAS_MAP.get(m.group(0)) != cc else m.group(0), s)

    # Remove duplicated adjacent country names (e.g. "日本 (日本)" -> "日本").
    s = s.replace(f"{target_zh}{target_zh}", target_zh)
    s = s.replace(f"{target_zh} ({target_zh})", target_zh)
    s = s.replace(f"{target_zh}({target_zh})", target_zh)

    # Collapse separators and whitespace left by removed segments.
    s = re.sub(r"\s*\|\s*", " | ", s)
    s = re.sub(r"\|\s*\|", "|", s)
    s = re.sub(r"^\|", "", s).strip()
    s = re.sub(r"(?:\|\s*){2,}", "| ", s)
    s = re.sub(r"\s{2,}", " ", s).strip(" |-·_")
    # Drop leftover bare noisy fragments like "ZZ · VMESS" when meaningless? Keep protocol labels only if no other text.
    s = re.sub(r"\|\s*(?:\||$)", "|", s).strip(" |-·_")
    if not s or len(s) < 2:
        s = target_zh
    return s[:42].strip(" |-·_") or target_zh


def classified_node_name(cc: str, origin_key: str, raw_name: str, key_hex: str, residential: bool = False) -> str:
    """Deterministic node name: stable across upstream counter/speed changes."""
    tail = clean_tail_label(raw_name, cc)
    tag = (key_hex or "")[:6] or "000000"
    prefix = "🏠 " if residential else ""
    return f"{prefix}[{cc}] {origin_key} | {tail} · {tag}"


def country_label(code: str, residential: bool = False) -> str:
    item = BY_CODE[code]
    return f"{'🏠 ' if residential else item.get('flag', '') + ' '}{item['name_zh']}"


def is_residential(source: dict) -> bool:
    if source.get("residential") is False:
        return False
    if source.get("residential"):
        return True
    label = str(source.get("label", ""))
    url = str(source.get("url", "")).lower()
    if "住宅" in label or "家宽" in label or "家寬" in label:
        return True
    if "residential-by-country" in url or "residential-by-country" in str(source.get("key", "")).lower():
        return True
    if "vpn gate" in label.lower() and "住宅" in label:
        return True
    return False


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
