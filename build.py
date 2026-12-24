#!/usr/bin/env python3
"""Build a FlClash/Mihomo subscription of JP+KR VPN Gate home-broadband nodes.

Runs hourly on GitHub Actions (see .github/workflows/update.yml) and can also
be run locally. Output paths are relative to this file, so the same script
works on a GitHub runner and on a local machine.

Safety rules:
- Node list comes from the official VPN Gate HTTPS API, with a jsDelivr
  mirror as fallback. OpenVPN configs are only parsed, never executed.
- Only fields on a strict whitelist are copied into the YAML; server,
  cipher and auth values must match a conservative pattern.
- If too few live residential nodes are found, the script exits non-zero
  WITHOUT touching the existing subscription, so a bad run can never
  replace a good subscription with an empty one.
"""
import base64
import concurrent.futures
import csv
import io
import json
import os
import re
import socket
import sys
import time
import urllib.request

SOURCES = [
    "https://www.vpngate.net/api/iphone/",
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
]
# JP/KR are the core pools; other countries are added dynamically when the
# VPN Gate list has enough residential candidates (global volunteer pool).
CORE_COUNTRIES = ("JP", "KR")
PER_COUNTRY = {"JP": 14, "KR": 14}
DEFAULT_PER_COUNTRY = 8
MIN_PER_COUNTRY = {"JP": 6, "KR": 6}
CANDIDATES_PER_COUNTRY = 30
MAX_COUNTRIES = 14
COUNTRY_LABEL = {
    "JP": ("🇯🇵", "日本"), "KR": ("🇰🇷", "韩国"), "US": ("🇺🇸", "美国"),
    "RU": ("🇷🇺", "俄罗斯"), "TH": ("🇹🇭", "泰国"), "VN": ("🇻🇳", "越南"),
    "ID": ("🇮🇩", "印尼"), "GB": ("🇬🇧", "英国"), "CA": ("🇨🇦", "加拿大"),
    "HR": ("🇭🇷", "克罗地亚"), "MX": ("🇲🇽", "墨西哥"), "JO": ("🇯🇴", "约旦"),
    "VE": ("🇻🇪", "委内瑞拉"), "GD": ("🇬🇩", "格林纳达"), "TW": ("🇹🇼", "台湾"),
    "HK": ("🇭🇰", "香港"), "SG": ("🇸🇬", "新加坡"), "AU": ("🇦🇺", "澳大利亚"),
    "DE": ("🇩🇪", "德国"), "FR": ("🇫🇷", "法国"), "NL": ("🇳🇱", "荷兰"),
    "IN": ("🇮🇳", "印度"), "BR": ("🇧🇷", "巴西"), "PH": ("🇵🇭", "菲律宾"),
    "MY": ("🇲🇾", "马来西亚"), "UA": ("🇺🇦", "乌克兰"), "PL": ("🇵🇱", "波兰"),
    "ES": ("🇪🇸", "西班牙"), "IT": ("🇮🇹", "意大利"), "SE": ("🇸🇪", "瑞典"),
    "CH": ("🇨🇭", "瑞士"), "AT": ("🇦🇹", "奥地利"), "BE": ("🇧🇪", "比利时"),
    "CZ": ("🇨🇿", "捷克"), "RO": ("🇷🇴", "罗马尼亚"), "HU": ("🇭🇺", "匈牙利"),
    "BG": ("🇧🇬", "保加利亚"), "RS": ("🇷🇸", "塞尔维亚"), "LT": ("🇱🇹", "立陶宛"),
    "LV": ("🇱🇻", "拉脱维亚"), "EE": ("🇪🇪", "爱沙尼亚"), "FI": ("🇫🇮", "芬兰"),
    "NO": ("🇳🇴", "挪威"), "DK": ("🇩🇰", "丹麦"), "IE": ("🇮🇪", "爱尔兰"),
    "PT": ("🇵🇹", "葡萄牙"), "GR": ("🇬🇷", "希腊"), "TR": ("🇹🇷", "土耳其"),
    "IL": ("🇮🇱", "以色列"), "EG": ("🇪🇬", "埃及"), "ZA": ("🇿🇦", "南非"),
    "AR": ("🇦🇷", "阿根廷"), "CL": ("🇨🇱", "智利"), "CO": ("🇨🇴", "哥伦比亚"),
    "PE": ("🇵🇪", "秘鲁"), "NZ": ("🇳🇿", "新西兰"), "PK": ("🇵🇰", "巴基斯坦"),
    "BD": ("🇧🇩", "孟加拉"), "LK": ("🇱🇰", "斯里兰卡"), "NP": ("🇳🇵", "尼泊尔"),
    "KH": ("🇰🇭", "柬埔寨"), "MM": ("🇲🇲", "缅甸"), "LA": ("🇱🇦", "老挝"),
}
def label(cc):
    flag, name = COUNTRY_LABEL.get(cc, ("🌍", cc))
    return flag, name

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_YAML = os.environ.get("OUTPUT_YAML", os.path.join(HERE, "vpngate-jp-kr.yaml"))
OUT_REPORT = os.environ.get("OUTPUT_REPORT", os.path.join(HERE, "report.json"))

SAFE_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SAFE_HOST = re.compile(r"^[A-Za-z0-9.-]+$")


def fetch_rows():
    last_err = None
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            txt = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
            lines = [l for l in txt.splitlines() if not l.startswith("*")]
            if not lines:
                raise ValueError("empty list")
            lines[0] = lines[0].lstrip("#")
            rows = list(csv.DictReader(io.StringIO("\n".join(lines))))
            rows = [r for r in rows if r.get("CountryShort") and r.get("IP")]
            if len(rows) < 20:
                raise ValueError(f"only {len(rows)} rows")
            print(f"source ok: {url} ({len(rows)} rows)")
            return rows
        except Exception as e:  # try next source
            print(f"source failed: {url}: {e}", file=sys.stderr)
            last_err = e
    raise SystemExit(f"all node-list sources failed: {last_err}")


def parse_ovpn(b64):
    cfg = base64.b64decode(b64).decode("utf-8", "replace")
    o = {"proto": "udp", "cipher": "AES-128-CBC", "auth": "SHA1",
         "port": 1194, "server": None, "ca": "", "cert": "", "key": ""}
    block = None
    for line in cfg.splitlines():
        s = line.strip()
        if block:
            if s.startswith("</"):
                block = None
            else:
                o[block] += line + "\n"
            continue
        m = re.match(r"<(ca|cert|key)>", s)
        if m:
            block = m.group(1)
            continue
        p = s.split()
        if not p:
            continue
        if p[0] == "remote" and len(p) >= 2:
            o["server"] = p[1]
            if len(p) >= 3 and p[2].isdigit():
                o["port"] = int(p[2])
            if len(p) >= 4:
                o["proto"] = "tcp" if "tcp" in p[3] else "udp"
        elif p[0] == "proto" and len(p) >= 2:
            o["proto"] = "tcp" if "tcp" in p[1] else "udp"
        elif p[0] == "cipher" and len(p) >= 2:
            o["cipher"] = p[1]
        elif p[0] == "data-ciphers" and len(p) >= 2:
            o["cipher"] = p[1].split(":")[0]
        elif p[0] == "auth" and len(p) >= 2:
            o["auth"] = p[1]
    return o


def valid(o):
    return (
        o["server"] and SAFE_HOST.match(o["server"])
        and 1 <= o["port"] <= 65535
        and SAFE_TOKEN.match(o["cipher"] or "")
        and SAFE_TOKEN.match(o["auth"] or "")
        and "BEGIN CERTIFICATE" in o["ca"]
    )


def ipcheck(ips):
    """Batch requests to ip-api (max 100 IPs per request; rate-limited)."""
    unique = list(dict.fromkeys(ips))
    checked = {}
    last_err = None
    for start in range(0, len(unique), 100):
        chunk = unique[start:start + 100]
        payload = json.dumps(
            [{"query": ip, "fields": "query,proxy,hosting,isp,countryCode"} for ip in chunk]
        ).encode()
        for attempt in range(4):  # initial try + 3 retries
            try:
                req = urllib.request.Request(
                    "http://ip-api.com/batch", data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
                )
                results = json.load(urllib.request.urlopen(req, timeout=20))
                checked.update({r["query"]: r for r in results if r.get("query")})
                break
            except Exception as err:
                last_err = err
                print(f"ip-api batch failed (attempt {attempt + 1}/4): {err}")
                if attempt < 3:
                    time.sleep((5, 10, 15)[attempt])
        if start + 100 < len(unique):
            time.sleep(1)
    if unique and not checked and last_err is not None:
        raise last_err
    return checked


def tcp_alive(server, port):
    try:
        with socket.create_connection((server, port), timeout=6):
            return True
    except Exception:
        return False


def score(row):
    try:
        return int(float(row.get("Score") or 0))
    except ValueError:
        return 0


def main():
    rows = fetch_rows()
    from collections import Counter
    counts = Counter(r.get("CountryShort") for r in rows
                     if not (r.get("HostName") or "").startswith("public-vpn"))
    extra = [cc for cc, n in counts.most_common()
             if cc not in CORE_COUNTRIES and n >= 2]
    COUNTRIES = list(CORE_COUNTRIES) + extra[:MAX_COUNTRIES - len(CORE_COUNTRIES)]
    print("countries:", [(cc, counts.get(cc, 0)) for cc in COUNTRIES])
    candidates = {}
    for cc in COUNTRIES:
        cand = [r for r in rows
                if r.get("CountryShort") == cc
                and not (r.get("HostName") or "").startswith("public-vpn")]
        cand.sort(key=lambda r: -score(r))
        candidates[cc] = cand[:CANDIDATES_PER_COUNTRY]
        print(cc, "candidates", len(candidates[cc]))

    all_ips = [r["IP"] for cc in COUNTRIES for r in candidates[cc]]
    try:
        verdicts = ipcheck(all_ips)
    except Exception as e:
        raise SystemExit(f"ip-api batch check failed, keeping old subscription: {e}")
    print("ip-api verdicts", len(verdicts), "of", len(all_ips))

    sel = {}
    for cc in COUNTRIES:
        clean = []
        for r in candidates[cc]:
            v = verdicts.get(r["IP"])
            if not v or v.get("hosting") is not False:
                continue
            try:
                o = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
            except Exception:
                continue
            if valid(o):
                clean.append((r, o, v))
        # Only keep TCP nodes that actually accept a connection right now.
        tcp_items = [item for item in clean if item[1]["proto"] == "tcp"]
        with concurrent.futures.ThreadPoolExecutor(16) as ex:
            alive = list(ex.map(lambda it: tcp_alive(it[1]["server"], it[1]["port"]), tcp_items))
        live = [item for item, ok in zip(tcp_items, alive) if ok]
        live.sort(key=lambda it: (it[2].get("proxy", True), -score(it[0])))
        sel[cc] = live[:PER_COUNTRY.get(cc, DEFAULT_PER_COUNTRY)]
        print(cc, "residential", len(clean), "tcp-live", len(live), "picked", len(sel[cc]))
        for r, o, v in sel[cc]:
            print(" ", cc, r["HostName"], r["IP"], o["proto"], o["port"],
                  "proxy=", v.get("proxy"), v.get("isp"))

    for cc in CORE_COUNTRIES:
        if len(sel[cc]) < MIN_PER_COUNTRY[cc]:
            raise SystemExit(
                f"{cc} only {len(sel[cc])} live residential nodes "
                f"(< {MIN_PER_COUNTRY[cc]}); keeping old subscription untouched")
    COUNTRIES = [cc for cc in COUNTRIES if sel[cc]]
    print("kept countries:", COUNTRIES)

    def yq(text, indent):
        return "\n".join(" " * indent + l for l in text.strip().splitlines())

    proxies, names = [], {cc: [] for cc in COUNTRIES}
    for cc in COUNTRIES:
        for i, (r, o, v) in enumerate(sel[cc], 1):
            host = re.sub(r"[^A-Za-z0-9_-]", "-", r["HostName"] or "node")
            name = f"{cc}-家宽-{i:02d}-{host}"
            names[cc].append(name)
            p = [f'  - name: "{name}"', "    type: openvpn",
                 f"    server: {o['server']}", f"    port: {o['port']}",
                 f"    proto: {o['proto']}", "    udp: false",
                 '    username: "vpn"', '    password: "vpn"',
                 f"    cipher: {o['cipher']}",
                 f"    data-ciphers: [{o['cipher']}]",
                 f"    data-ciphers-fallback: {o['cipher']}",
                 f"    auth: {o['auth']}", '    comp-lzo: "no"',
                 "    ca: |", yq(o["ca"], 6)]
            if o["cert"]:
                p += ["    cert: |", yq(o["cert"], 6)]
            if o["key"]:
                p += ["    key: |", yq(o["key"], 6)]
            proxies.append("\n".join(p))

    def group(name, typ, ns):
        g = [f'  - name: "{name}"', f"    type: {typ}", "    proxies:"] + \
            [f'      - "{n}"' for n in ns]
        if typ in ("url-test", "fallback"):
            g += ['    url: "https://1.1.1.1/cdn-cgi/trace"',
                  "    interval: 300", "    lazy: true"]
        return "\n".join(g)

    yaml_text = "\n".join([
        "# VPN Gate global home-broadband nodes (volunteer exits, may die anytime;",
        "# regenerated hourly by GitHub Actions - do not edit by hand)",
        "mixed-port: 7890", "allow-lan: false", "mode: rule",
        "log-level: info", "ipv6: false", "proxies:"] + proxies + [
        "proxy-groups:",
        group("🏠 全球家宽", "select",
              [f"{label(cc)[0]} {label(cc)[1]}家宽" for cc in COUNTRIES] +
              [f"⚡ {label(cc)[1]}自动" for cc in COUNTRIES]),
        ] + [group(f"{label(cc)[0]} {label(cc)[1]}家宽", "select", names[cc])
             for cc in COUNTRIES] +
        [group(f"⚡ {label(cc)[1]}自动", "url-test", names[cc])
         for cc in COUNTRIES] + [
        "rules:", "  - GEOSITE,cn,DIRECT", "  - GEOIP,CN,DIRECT",
        "  - MATCH,🏠 全球家宽", ""])

    tmp = OUT_YAML + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(yaml_text)
    os.replace(tmp, OUT_YAML)
    report = {cc: [{"host": r["HostName"], "ip": r["IP"], "proto": o["proto"],
                    "isp": v.get("isp"), "proxy_flag": v.get("proxy")}
                   for r, o, v in sel[cc]] for cc in COUNTRIES}
    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    print({cc: len(names[cc]) for cc in COUNTRIES}, "total", sum(len(v) for v in names.values()), "->", OUT_YAML)


if __name__ == "__main__":
    main()
