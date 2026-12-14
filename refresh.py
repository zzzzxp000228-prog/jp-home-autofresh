#!/usr/bin/env python3
"""Refresh jp-home.yaml: Japanese residential VPN Gate nodes as a Mihomo
proxy-provider file (proxies only; dialer-proxy is added by the main
config's provider override).

Source: GeorgeXie2333/vpngate-list-mirror (mirror of the official
VPN Gate CSV API), refreshed upstream every 30 minutes.
Filters: JP only, TCP only, excludes public-vpn-* official relays,
excludes IPs ip-api flags as hosting (datacenter). Keeps up to 20.
Fuse: fewer than 5 usable nodes -> exit 1, previous file untouched.
"""
import base64
import csv
import hashlib
import io
import json
import re
import sys
import urllib.request

CSV_URLS = [
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
]
COUNTRIES = [("JP", "jp-home.yaml", "Japanese"), ("KR", "kr-home.yaml", "Korean")]
KEEP = 40
CANDIDATES = 48
MIN_OK = 5


def fetch_csv():
    last = None
    for url in CSV_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "jp-home-refresh"})
            with urllib.request.urlopen(req, timeout=15) as r:
                text = r.read().decode("utf-8", errors="replace")
            if "OpenVPN_ConfigData_Base64" in text:
                return text, url
            last = "unexpected content from %s" % url
        except Exception as e:  # noqa: BLE001
            last = "%s: %s" % (url, e)
    raise SystemExit("ERROR: could not fetch mirror CSV (%s); keeping old file" % last)


def parse_rows(text, country):
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for r in reader:
        if (r.get("CountryShort") or "").strip().upper() != country:
            continue
        host = (r.get("HostName") or "").strip()
        if host.startswith("public-vpn"):
            continue  # SoftEther official relay, not a home line
        try:
            score = int(r.get("Score") or 0)
        except ValueError:
            score = 0
        rows.append((score, r))
    rows.sort(key=lambda x: -x[0])
    seen, deduped = set(), []
    for item in rows:
        ip = (item[1].get("IP") or "").strip()
        if ip in seen:
            continue
        seen.add(ip)
        deduped.append(item)
    return deduped


def ip_check(ips):
    """ip-api batch in chunks with retries: {ip: {...}}; {} on total failure."""
    import time

    out = {}
    for i in range(0, len(ips), 20):
        chunk = ips[i:i + 20]
        for attempt in range(2):
            try:
                body = json.dumps(
                    [{"query": ip, "fields": "query,status,hosting,proxy,isp,org"}
                     for ip in chunk]
                ).encode()
                req = urllib.request.Request(
                    "http://ip-api.com/batch",
                    data=body,
                    headers={"Content-Type": "application/json",
                             "User-Agent": "jp-home-refresh"},
                )
                with urllib.request.urlopen(req, timeout=15) as r:
                    data = json.loads(r.read().decode())
                out.update({d["query"]: d for d in data
                            if d.get("status") == "success"})
                break
            except Exception as e:  # noqa: BLE001
                if attempt == 1:
                    print("WARN: ip-api chunk failed (%s)" % e, file=sys.stderr)
                else:
                    time.sleep(5 * (attempt + 1))
    if not out:
        print("WARN: ip-api check unavailable; keeping candidates unfiltered",
              file=sys.stderr)
    return out


def parse_ovpn(b64):
    cfg = base64.b64decode(b64).decode("utf-8", errors="replace")

    def block(tag):
        m = re.search(r"<%s>\s*(.*?)</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None

    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+(\w+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else 1194,
        "proto": (proto.group(1).lower() if proto else "tcp"),
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block("ca"),
        "cert": block("cert"),
        "key": block("key"),
    }


_TOKEN = re.compile(r"^[A-Za-z0-9._:-]+$")


def clean(s, limit=24):
    s = re.sub(r"[^A-Za-z0-9._-]", "-", str(s or ""))
    s = re.sub(r"-{2,}", "-", s).strip("-._")[:limit].strip("-._")
    return s or "node"


def build(text, src, country, out, label):
    import yaml  # pyyaml; workflow installs it

    rows = parse_rows(text, country)[:CANDIDATES]
    verdicts = ip_check([(r.get("IP") or "").strip() for _, r in rows])

    proxies, report = [], []
    for score, r in rows:
        if len(proxies) >= KEEP:
            break
        ip = (r.get("IP") or "").strip()
        v = verdicts.get(ip)
        if v and v.get("hosting"):
            continue  # datacenter, not a home line
        if v and "softether" in ((v.get("isp") or "") + (v.get("org") or "")).lower():
            continue  # official relay pool, not a home line
        try:
            o = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
        except Exception:
            continue
        if o["proto"] != "tcp" or not o["server"] or not o["ca"]:
            continue
        if not all(_TOKEN.match(str(o[k])) for k in ("server", "cipher", "auth")):
            continue
        host = (r.get("HostName") or "").strip()
        suffix = hashlib.sha1(("%s|%s" % (ip, host)).encode()).hexdigest()[:4]
        name = "%s-%02d-%s-%s" % (country, len(proxies) + 1, clean(host), suffix)
        p = {
            "name": name,
            "type": "openvpn",
            "server": o["server"],
            "port": o["port"],
            "proto": "tcp",
            "udp": False,
            "username": "vpn",
            "password": "vpn",
            "cipher": o["cipher"],
            "data-ciphers": [o["cipher"]],
            "data-ciphers-fallback": o["cipher"],
            "auth": o["auth"],
            "comp-lzo": "no",
            "ca": o["ca"] + "\n",
        }
        if o["cert"]:
            p["cert"] = o["cert"] + "\n"
        if o["key"]:
            p["key"] = o["key"] + "\n"
        proxies.append(p)
        report.append({
            "name": name, "ip": ip, "score": score,
            "isp": (v or {}).get("isp"), "org": (v or {}).get("org"),
            "hosting": (v or {}).get("hosting"),
            "proxy": (v or {}).get("proxy"),
        })

    if len(proxies) < MIN_OK:
        print("ERROR: only %d usable %s nodes; keeping previous %s"
              % (len(proxies), country, out), file=sys.stderr)
        return 1

    header = ("# %s residential VPN Gate nodes (auto-refreshed).\n"
              "# Source: %s\n"
              "# Provider file only: main config adds dialer-proxy via override.\n"
              % (label, src))
    body = yaml.safe_dump({"proxies": proxies}, allow_unicode=True,
                          sort_keys=False, width=10 ** 6)
    with open(out + ".tmp", "w", encoding="utf-8") as f:
        f.write(header + body)
    import os
    os.replace(out + ".tmp", out)
    print(json.dumps({"country": country, "nodes": len(proxies),
                      "source": src, "report": report}, ensure_ascii=False))
    return 0


def main():
    text, src = fetch_csv()
    results = [build(text, src, c, o, l) for c, o, l in COUNTRIES]
    return 0 if any(r == 0 for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
