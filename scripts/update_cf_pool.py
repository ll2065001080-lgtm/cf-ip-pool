#!/usr/bin/env python3
"""
Cloudflare Multi-ASN & Multi-Colo IP Pool Scrubber (Zero external dependencies)
Pipeline:
  Stage 0: Aggregate curated auto-optimized ProxyIP / CF-v4 / CF-v6 feeds (CIDR sampling as fallback only)
  Stage 1: High-concurrency 443 TLS SNI (speed.cloudflare.com) -> /cdn-cgi/trace verification & colo extraction
  Stage 2: Optional Globalping China (CN) TCP-443 refinement (loss + RTT ranking, automatic graceful fallback)
  Stage 3: Stratified selection (4-5/hot colo, 1-2/secondary colo, distinct /16 & /20 & /48) + 48h blacklist cooldown
"""

import asyncio
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
SOURCES_PATH = Path(__file__).resolve().parent / "sources.json"
POOL_DIR = ROOT / "pool"
OUT_TXT = POOL_DIR / "cf_ips.txt"
OUT_JSON = POOL_DIR / "cf_ips.json"
BLACKLIST_PATH = POOL_DIR / "blacklist.json"

PROBE_SNI = "speed.cloudflare.com"
PROBE_PATH = "/cdn-cgi/trace"
USER_AGENT = "Mozilla/5.0 CF-MultiASN-Pool/6.0"

# Official Cloudflare AS13335 CIDRs (used to separate third-party ProxyIPs from CF Anycast)
CF_V4_NETS = [
    ipaddress.ip_network(c)
    for c in [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ]
]
CF_V6_NETS = [
    ipaddress.ip_network(c)
    for c in [
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
        "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    ]
]

TOKEN_SPLIT_RE = re.compile(r'[\s,;<>"\'|]+')
V4_PORT_RE = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?$')
V6_BRACKET_RE = re.compile(r'^\[([0-9A-Fa-f:]+)\](?::(\d+))?$')
V6_BARE_RE = re.compile(r'^([0-9A-Fa-f:]+)$')


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def is_valid_public_ip(ip_str: str) -> Optional[ipaddress._BaseAddress]:
    try:
        obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if not obj.is_global or obj.is_multicast or obj.is_private or obj.is_loopback or obj.is_reserved or obj.is_link_local:
        return None
    return obj


def classify_ip(ip_obj: ipaddress._BaseAddress) -> str:
    if ip_obj.version == 6:
        return "cf6" if any(ip_obj in n for n in CF_V6_NETS) else "proxy6"
    return "cf4" if any(ip_obj in n for n in CF_V4_NETS) else "proxy"


def subnet_key(ip_obj: ipaddress._BaseAddress, kind: str) -> str:
    if ip_obj.version == 6:
        net = ipaddress.ip_network(f"{ip_obj}/48", strict=False)
        return str(net.network_address) + "/48"
    prefix = 20 if kind == "cf4" else 16
    net = ipaddress.ip_network(f"{ip_obj}/{prefix}", strict=False)
    return f"{net.network_address}/{prefix}"


def fetch_text(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024)
        return raw.decode("utf-8", errors="ignore")


def parse_feed_ips(text: str, allow_v4: bool = True, allow_v6: bool = True) -> List[Tuple[str, str]]:
    """Extract valid public IPs (port 443 or omitted port only) with optional inline #comment hint."""
    found: List[Tuple[str, str]] = []
    seen: Set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        comment = ""
        if "#" in line:
            head, comment = line.split("#", 1)
            comment = comment.strip()[:32]
        else:
            head = line
        for tok in TOKEN_SPLIT_RE.split(head):
            tok = tok.strip()
            if not tok:
                continue
            ip_str = None
            m = V6_BRACKET_RE.match(tok)
            if m:
                if m.group(2) and m.group(2) != "443":
                    continue
                if allow_v6:
                    ip_str = m.group(1)
            else:
                m4 = V4_PORT_RE.match(tok)
                if m4:
                    if m4.group(2) and m4.group(2) != "443":
                        continue
                    if allow_v4:
                        ip_str = m4.group(1)
                elif allow_v6 and ":" in tok and V6_BARE_RE.match(tok):
                    ip_str = tok

            if not ip_str:
                continue
            obj = is_valid_public_ip(ip_str)
            if not obj:
                continue
            norm = str(obj)
            if norm not in seen:
                seen.add(norm)
                found.append((norm, comment))
    return found


def sample_diverse_from_list(entries: List[Tuple[str, str]], cap: int, kind_hint: str) -> List[Tuple[str, str]]:
    """When a bulk feed has thousands of IPs, sample evenly across /16 (or /20) subnets."""
    if cap <= 0 or len(entries) <= cap:
        return entries
    buckets: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for ip_str, hint in entries:
        obj = ipaddress.ip_address(ip_str)
        k = subnet_key(obj, classify_ip(obj))
        buckets[k].append((ip_str, hint))
    keys = list(buckets.keys())
    random.shuffle(keys)
    picked: List[Tuple[str, str]] = []
    # Round-robin 1 per subnet first for maximum ASN diversity
    idx = 0
    while len(picked) < cap and keys:
        next_keys = []
        for k in keys:
            lst = buckets[k]
            if idx < len(lst):
                picked.append(lst[idx])
                if len(picked) >= cap:
                    break
                if idx + 1 < len(lst):
                    next_keys.append(k)
        keys = next_keys
        idx += 1
    return picked


def load_blacklist(hours: int) -> Dict[str, float]:
    if not BLACKLIST_PATH.exists():
        return {}
    try:
        data = json.loads(BLACKLIST_PATH.read_text(encoding="utf-8"))
        cutoff = time.time() - hours * 3600
        return {k: float(v) for k, v in data.items() if float(v) > cutoff}
    except Exception:
        return {}


def save_blacklist(bl: Dict[str, float]) -> None:
    POOL_DIR.mkdir(parents=True, exist_ok=True)
    # Keep file bounded
    items = sorted(bl.items(), key=lambda kv: kv[1], reverse=True)[:5000]
    BLACKLIST_PATH.write_text(json.dumps(dict(items), indent=2) + "\n", encoding="utf-8")


async def probe_cf_trace(ip_str: str, timeout: float = 3.5) -> Optional[Dict]:
    """
    Zero-privacy Cloudflare 443 TLS SNI probe:
    Connects to (ip, 443) with SNI speed.cloudflare.com and verifies /cdn-cgi/trace contains fl= and colo=.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip_str, 443, ssl=ctx, server_hostname=PROBE_SNI),
            timeout=timeout,
        )
        req = (
            f"GET {PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {PROBE_SNI}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        raw = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        rtt_ms = round((time.perf_counter() - t0) * 1000, 1)
        text = raw.decode("utf-8", errors="ignore")
        if not text.startswith("HTTP/1.") or " 200 " not in text.splitlines()[0]:
            return None
        if "fl=" not in text or "colo=" not in text:
            return None
        kv = {}
        for ln in text.splitlines():
            if "=" in ln and not ln.startswith("HTTP/"):
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip()
        colo = kv.get("colo", "").upper()
        if not re.fullmatch(r"[A-Z]{3}", colo):
            return None
        return {"colo": colo, "runner_rtt_ms": rtt_ms}
    except Exception:
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def detect_runner_ipv6() -> bool:
    res = await probe_cf_trace("2606:4700:4700::1111", timeout=3.0)
    return res is not None


async def stage1_verify(candidates: Dict[str, Dict], concurrency: int = 80) -> Tuple[List[Dict], List[str]]:
    sem = asyncio.Semaphore(concurrency)
    passed: List[Dict] = []
    failed: List[str] = []

    async def worker(ip_str: str, meta: Dict) -> None:
        async with sem:
            res = await probe_cf_trace(ip_str, timeout=3.5)
            if res:
                item = dict(meta)
                item["colo"] = res["colo"]
                item["runner_rtt_ms"] = res["runner_rtt_ms"]
                passed.append(item)
            else:
                failed.append(ip_str)

    await asyncio.gather(*(worker(ip, m) for ip, m in candidates.items()))
    return passed, failed


# ==================== Stage 2: Globalping China TCP-443 Refinement ====================
def gp_request(method: str, path: str, token: str, payload: Optional[Dict] = None, timeout: int = 15) -> Tuple[int, Dict, Dict]:
    url = f"https://api.globalping.io/v1{path}"
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return resp.status, hdrs, data
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        try:
            data = json.loads(e.read().decode("utf-8", errors="ignore"))
        except Exception:
            data = {"error": str(e)}
        return e.code, hdrs, data
    except Exception as e:
        return 0, {}, {"error": str(e)}


ISP_ALIASES = {
    "telecom": ("chinanet", "china telecom", "4134", "4809", "23650"),
    "ct": ("chinanet", "china telecom", "4134", "4809", "23650"),
    "电信": ("chinanet", "china telecom", "4134", "4809", "23650"),
    "unicom": ("unicom", "4837", "17621", "4808", "9929"),
    "cu": ("unicom", "4837", "17621", "4808", "9929"),
    "联通": ("unicom", "4837", "17621", "4808", "9929"),
    "mobile": ("mobile", "9808", "56040", "56041", "56045", "56046", "56048", "24445"),
    "cm": ("mobile", "9808", "56040", "56041", "56045", "56046", "56048", "24445"),
    "cmcc": ("mobile", "9808", "56040", "56041", "56045", "56046", "56048", "24445"),
    "移动": ("mobile", "9808", "56040", "56041", "56045", "56046", "56048", "24445"),
}


def match_isp(loc: Dict, isp_hint: str) -> bool:
    if not isp_hint:
        return True
    net = str(loc.get("network", "")).lower()
    asn = str(loc.get("asn", "")).lower()
    tokens = [t.strip().lower() for t in re.split(r"[,，;；|]+", isp_hint) if t.strip()]
    for t in tokens:
        t_clean = t[2:] if t.startswith("as") and t[2:].isdigit() else t
        if t_clean in ISP_ALIASES:
            if any(k in net or asn == k for k in ISP_ALIASES[t_clean]):
                return True
        elif t_clean.isdigit() and asn == t_clean:
            return True
        elif t in net:
            return True
    return False


def match_cities(loc: Dict, cities_hint: str) -> bool:
    if not cities_hint:
        return True
    city = str(loc.get("city", "")).lower()
    wanted = [c.strip().lower() for c in re.split(r"[,，;；|]+", cities_hint) if c.strip()]
    return any(w == city or w in city for w in wanted)


def discover_cn_locations(
    token: str,
    isp_hint: str,
    cities_hint: str,
    eyeball_only: bool,
    probes_per_ip: int,
) -> Tuple[List[Dict], int]:
    """Query active Globalping CN probes; prioritize eyeball-network (家宽), cities, and ISP/ASN."""
    status, _, data = gp_request("GET", "/probes", token, timeout=15)
    if status != 200 or not isinstance(data, list):
        return [], 0
    cn_probes = [p for p in data if (p.get("location") or {}).get("country") == "CN"]
    if not cn_probes:
        return [], 0

    def filter_pool(use_city: bool, use_isp: bool, use_eyeball: bool) -> List[Dict]:
        out = []
        for p in cn_probes:
            loc = p.get("location") or {}
            tags = p.get("tags") or []
            if use_eyeball and "eyeball-network" not in tags:
                continue
            if use_city and not match_cities(loc, cities_hint):
                continue
            if use_isp and not match_isp(loc, isp_hint):
                continue
            out.append(p)
        return out

    # Progressive matching: exact (city+isp+eyeball) -> relax eyeball -> relax city -> relax isp -> all eyeball -> all CN
    matched: List[Dict] = []
    mode_desc = "all CN"
    for use_c, use_i, use_e, desc in [
        (bool(cities_hint), bool(isp_hint), eyeball_only, "city+isp+eyeball"),
        (bool(cities_hint), bool(isp_hint), False, "city+isp"),
        (False, bool(isp_hint), eyeball_only, "isp+eyeball"),
        (bool(cities_hint), False, eyeball_only, "city+eyeball"),
        (False, bool(isp_hint), False, "isp"),
        (bool(cities_hint), False, False, "city"),
        (False, False, eyeball_only, "CN eyeball"),
        (False, False, False, "all CN"),
    ]:
        cand = filter_pool(use_c, use_i, use_e)
        if cand:
            matched = cand
            mode_desc = desc
            break

    # Pick up to probes_per_ip distinct (city, asn) slots for geographic + routing diversity
    picked: List[Dict] = []
    seen_slots: Set[Tuple[str, int]] = set()
    random.shuffle(matched)
    for p in matched:
        loc = p.get("location") or {}
        slot = (str(loc.get("city", "")), int(loc.get("asn") or 0))
        if slot in seen_slots:
            continue
        seen_slots.add(slot)
        picked.append(p)
        if len(picked) >= probes_per_ip:
            break
    if not picked:
        picked = matched[:probes_per_ip]

    locations: List[Dict] = []
    chosen_desc: List[str] = []
    for p in picked:
        loc = p.get("location") or {}
        tags = p.get("tags") or []
        spec: Dict = {"country": "CN", "limit": 1}
        if loc.get("city"):
            spec["city"] = loc["city"]
        if loc.get("asn"):
            spec["asn"] = int(loc["asn"])
        if "eyeball-network" in tags:
            spec["tags"] = ["eyeball-network"]
        locations.append(spec)
        chosen_desc.append(f"{loc.get('city','?')}/AS{loc.get('asn','?')}({'家宽' if 'eyeball-network' in tags else '机房'})")

    log(f"Globalping: {len(cn_probes)} CN online -> matched {len(matched)} [{mode_desc}], using {len(locations)} probe(s): {', '.join(chosen_desc)}")
    return locations, len(cn_probes)


def run_single_globalping(ip_str: str, locations: List[Dict], token: str) -> Tuple[Optional[Dict], Optional[int]]:
    """Run TCP-443 ping from China probes and return {cn_loss, cn_rtt_ms, cn_probes} + remaining quota."""
    payload = {
        "type": "ping",
        "target": ip_str,
        "locations": locations,
        "measurementOptions": {
            "protocol": "TCP",
            "port": 443,
            "packets": 3,
        },
    }
    status, hdrs, data = gp_request("POST", "/measurements", token, payload=payload, timeout=15)
    rem = None
    if "x-ratelimit-remaining" in hdrs:
        try:
            rem = int(hdrs["x-ratelimit-remaining"])
        except ValueError:
            pass
    if status == 429:
        return {"rate_limited": True}, 0
    if status not in (200, 202) or "id" not in data:
        return None, rem

    mid = data["id"]
    for _ in range(12):
        time.sleep(1.2)
        st2, _, res = gp_request("GET", f"/measurements/{mid}", token, timeout=15)
        if st2 != 200:
            continue
        if res.get("status") != "in-progress":
            results = res.get("results") or []
            if not results:
                return None, rem
            losses = []
            rtts = []
            for r in results:
                stats = (r.get("result") or {}).get("stats") or {}
                loss = stats.get("loss")
                avg = stats.get("avg")
                if loss is not None:
                    losses.append(float(loss) / 100.0)
                else:
                    losses.append(1.0)
                if avg is not None and float(avg) > 0:
                    rtts.append(float(avg))
            avg_loss = sum(losses) / len(losses) if losses else 1.0
            avg_rtt = round(sum(rtts) / len(rtts), 1) if rtts else 9999.0
            return {
                "cn_loss": round(avg_loss, 3),
                "cn_rtt_ms": avg_rtt,
                "cn_probes": len(results),
            }, rem
    return None, rem


async def stage2_globalping_refine(
    items: List[Dict],
    token: str,
    isp_hint: str,
    cities_hint: str,
    eyeball_only: bool,
    probes_per_ip: int,
    max_budget: int,
    hot_colos: Set[str],
    secondary_colos: Set[str],
) -> Tuple[List[Dict], List[str]]:
    """Select top diverse IPv4 candidates within credit budget and measure from CN probes."""
    locations, online_cn = await asyncio.to_thread(
        discover_cn_locations, token, isp_hint, cities_hint, eyeball_only, probes_per_ip
    )
    if not locations or online_cn == 0:
        log("Globalping: no active CN probes available right now -> gracefully keeping Stage 1 results.")
        return items, []

    actual_probes = sum(int(loc.get("limit", 1)) for loc in locations)
    max_ips = max(10, max_budget // max(1, actual_probes))

    # Build a balanced shortlist for CN testing: prioritize pinned, hot colos, CF v4, CF v6, secondary colos
    v4_items = [x for x in items if x["kind"] in ("proxy", "cf4")]
    v6_items = [x for x in items if x["kind"] not in ("proxy", "cf4")]

    # Deduplicate shortlist by subnet first so we don't spend credits on twin IPs in same /16 or /48
    def shortlist_score(x: Dict) -> Tuple:
        tier = 0 if x.get("pinned") else (1 if x["kind"] == "proxy" and x["colo"] in hot_colos else (2 if x["kind"] == "cf4" else (3 if x["colo"] in secondary_colos else 4)))
        return (tier, -x.get("weight", 1), x.get("runner_rtt_ms", 999.0))

    # Reserve ~16% of IP slots (up to 24 distinct /48 subnets) for real CN IPv6 TCP-443 probing
    v6_slots = min(len(v6_items), max(6, min(24, max_ips // 6))) if v6_items else 0
    v4_slots = max(10, max_ips - v6_slots)

    v4_sorted = sorted(v4_items, key=shortlist_score)
    shortlist: List[Dict] = []
    seen_sub: Set[str] = set()
    # Pass 1: unique IPv4 subnets
    for x in v4_sorted:
        if len(shortlist) >= v4_slots:
            break
        if x["subnet"] not in seen_sub or x.get("pinned"):
            seen_sub.add(x["subnet"])
            shortlist.append(x)
    # Pass 2: fill remaining IPv4 budget
    shortlist_ips = {x["ip"] for x in shortlist}
    for x in v4_sorted:
        if len(shortlist) >= v4_slots:
            break
        if x["ip"] not in shortlist_ips:
            shortlist.append(x)
            shortlist_ips.add(x["ip"])

    # Pass 3: add distinct /48 IPv6 candidates for native CN IPv6 TCP-443 verification
    v6_sorted = sorted(v6_items, key=lambda x: (0 if x.get("pinned") else 1, -x.get("weight", 1)))
    v6_shortlist: List[Dict] = []
    seen_v6_sub: Set[str] = set()
    for x in v6_sorted:
        if len(v6_shortlist) >= v6_slots:
            break
        if x["subnet"] not in seen_v6_sub or x.get("pinned"):
            seen_v6_sub.add(x["subnet"])
            v6_shortlist.append(x)
    shortlist.extend(v6_shortlist)

    log(f"Stage 2 (Globalping CN TCP-443): probing {len(shortlist)} candidates (v4={len(shortlist)-len(v6_shortlist)}, v6={len(v6_shortlist)}) x {actual_probes} CN probes (est. {len(shortlist)*actual_probes} credits)...")

    sem = asyncio.Semaphore(8)
    rate_limited = False
    cn_dead_v4: List[str] = []
    cn_dead_v6: List[str] = []

    async def probe_one(item: Dict) -> None:
        nonlocal rate_limited
        if rate_limited:
            return
        async with sem:
            if rate_limited:
                return
            res, rem = await asyncio.to_thread(run_single_globalping, item["ip"], locations, token)
            if rem is not None and rem < actual_probes * 2:
                rate_limited = True
            if not res:
                return
            if res.get("rate_limited"):
                rate_limited = True
                return
            item["cn_loss"] = res["cn_loss"]
            item["cn_rtt_ms"] = res["cn_rtt_ms"]
            item["cn_probes"] = res["cn_probes"]
            if res["cn_loss"] >= 0.99 and not item.get("pinned"):
                if item["kind"] in ("proxy", "cf4"):
                    cn_dead_v4.append(item["ip"])
                else:
                    cn_dead_v6.append(item["ip"])

    await asyncio.gather(*(probe_one(x) for x in shortlist))
    if rate_limited:
        log("Globalping: rate limit threshold reached early; using collected measurements + Stage 1 fallback.")

    # Safety check: if ZERO IPv6 candidates passed (selected probes may lack IPv6), clear IPv6 CN stats so curated IPv6 survives
    v6_pass = sum(1 for x in v6_shortlist if "cn_loss" in x and x["cn_loss"] < 0.99)
    if v6_shortlist and v6_pass == 0:
        log("Globalping: selected CN probes returned 0 IPv6 replies (probes may lack IPv6) -> preserving curated IPv6 pool.")
        for x in v6_shortlist:
            x.pop("cn_loss", None)
            x.pop("cn_rtt_ms", None)
            x.pop("cn_probes", None)
        cn_dead_v6 = []

    tested_count = sum(1 for x in shortlist if "cn_loss" in x)
    pass_count = sum(1 for x in shortlist if x.get("cn_loss", 1.0) < 0.67 and x.get("cn_rtt_ms", 9999) < 1000)
    log(f"Stage 2 complete: measured {tested_count}/{len(shortlist)}, CN-reachable={pass_count} (v6_ok={v6_pass}/{len(v6_shortlist)}), CN-100%-loss={len(cn_dead_v4)+len(cn_dead_v6)}")

    return v4_items + v6_items, cn_dead_v4 + cn_dead_v6


def generate_fallback_cidr_ips(cidrs: List[str], count_per_cidr: int, blacklist: Dict[str, float]) -> List[str]:
    out: List[str] = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            continue
        size = net.num_addresses
        if size <= 4:
            continue
        for _ in range(count_per_cidr * 3):
            if len(out) >= len(cidrs) * count_per_cidr:
                break
            offset = random.randint(1, min(size - 2, 65534))
            ip_s = str(net.network_address + offset)
            if ip_s not in blacklist:
                out.append(ip_s)
    return list(dict.fromkeys(out))


def select_final_pool(items: List[Dict], quotas: Dict) -> List[Dict]:
    hot_colos = list(quotas.get("hot_colos", []))
    hot_set = set(hot_colos)
    sec_colos = list(quotas.get("secondary_colos", []))
    sec_set = set(sec_colos)
    hot_max = int(quotas.get("hot_colo_max", 5))
    sec_max = int(quotas.get("secondary_colo_max", 2))
    cf4_max = int(quotas.get("cf_v4_max", 10))
    cf6_max = int(quotas.get("cf_v6_max", 8))
    max_total = int(quotas.get("max_total", 60))
    max_loss = float(quotas.get("globalping_max_loss", 0.67))
    max_rtt = float(quotas.get("globalping_max_rtt_ms", 380))

    # Filter out candidates confirmed bad by CN Globalping (keep unmeasured ones as fallback)
    def cn_acceptable(x: Dict) -> bool:
        if x.get("pinned"):
            return True
        if "cn_loss" not in x:
            return True
        return x["cn_loss"] <= max_loss and x["cn_rtt_ms"] <= max_rtt

    viable = [x for x in items if cn_acceptable(x)]
    # If CN filter was too strict (e.g., transient CN probe hiccup), soften rtt threshold
    if sum(1 for x in viable if x["kind"] == "proxy") < 10:
        viable = [x for x in items if x.get("pinned") or x.get("cn_loss", 0.0) < 0.99]

    def rank_key(x: Dict) -> Tuple:
        has_cn = 0 if ("cn_loss" in x and x["cn_loss"] < 0.99) else 1
        cn_loss = x.get("cn_loss", 0.5)
        cn_rtt = x.get("cn_rtt_ms", 500.0)
        return (
            0 if x.get("pinned") else 1,
            has_cn,
            round(cn_loss, 2),
            cn_rtt,
            -x.get("weight", 1),
            x.get("runner_rtt_ms", 999.0),
        )

    selected: List[Dict] = []
    used_ips: Set[str] = set()
    used_sub_per_colo: Dict[str, Set[str]] = defaultdict(set)
    used_cf4_sub: Set[str] = set()
    used_cf6_sub: Set[str] = set()

    def add_item(x: Dict) -> bool:
        if x["ip"] in used_ips or len(selected) >= max_total:
            return False
        selected.append(x)
        used_ips.add(x["ip"])
        return True

    # 1. Pinned IPs first
    for x in sorted([i for i in viable if i.get("pinned")], key=rank_key):
        add_item(x)

    # 2. Hot Colos: 4-5 distinct /16 third-party ProxyIPs per hot colo
    proxies = sorted([i for i in viable if i["kind"] == "proxy"], key=rank_key)
    for colo in hot_colos:
        picked = 0
        for x in proxies:
            if picked >= hot_max:
                break
            if x["colo"] != colo or x["ip"] in used_ips:
                continue
            if x["subnet"] in used_sub_per_colo[colo]:
                continue
            if add_item(x):
                used_sub_per_colo[colo].add(x["subnet"])
                picked += 1

    # 3. Cloudflare Official IPv4 (distinct /20 subnets)
    cf4_list = sorted([i for i in viable if i["kind"] == "cf4"], key=rank_key)
    cf4_picked = 0
    for x in cf4_list:
        if cf4_picked >= cf4_max:
            break
        if x["subnet"] in used_cf4_sub:
            continue
        if add_item(x):
            used_cf4_sub.add(x["subnet"])
            cf4_picked += 1

    # 4. Cloudflare Official IPv6 (distinct /48 subnets)
    cf6_list = sorted([i for i in viable if i["kind"] in ("cf6", "proxy6")], key=rank_key)
    cf6_picked = 0
    for x in cf6_list:
        if cf6_picked >= cf6_max:
            break
        if x["subnet"] in used_cf6_sub:
            continue
        if add_item(x):
            used_cf6_sub.add(x["subnet"])
            cf6_picked += 1

    # 5. Secondary Colos: 1-2 distinct /16 third-party ProxyIPs per secondary colo
    for colo in sec_colos:
        picked = 0
        for x in proxies:
            if picked >= sec_max or len(selected) >= max_total:
                break
            if x["colo"] != colo or x["ip"] in used_ips:
                continue
            if x["subnet"] in used_sub_per_colo[colo]:
                continue
            if add_item(x):
                used_sub_per_colo[colo].add(x["subnet"])
                picked += 1

    # 6. If still under quota and more good hot-colo proxies exist with distinct /16, top up
    if len(selected) < max_total:
        for x in proxies:
            if len(selected) >= max_total:
                break
            if x["ip"] in used_ips:
                continue
            if x["colo"] in hot_set or x["colo"] in sec_set:
                if x["subnet"] not in used_sub_per_colo[x["colo"]]:
                    if add_item(x):
                        used_sub_per_colo[x["colo"]].add(x["subnet"])

    return selected


def format_tag(item: Dict) -> str:
    kind = item["kind"]
    colo = item.get("colo", "")
    prefix = "反代" if kind == "proxy" else ("CF6" if kind in ("cf6", "proxy6") else "CF4")
    parts = [prefix]
    if colo and kind == "proxy":
        parts.append(colo)
    elif colo and kind == "cf4" and item.get("cn_rtt_ms"):
        parts.append(f"CN")
    if item.get("cn_rtt_ms") and item["cn_rtt_ms"] < 1000:
        parts.append(f"{int(round(item['cn_rtt_ms']))}ms")
    return "-".join(parts)


async def main() -> int:
    cfg = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    quotas = cfg.get("quotas", {})
    bl_hours = int(quotas.get("blacklist_hours", 48))
    blacklist = load_blacklist(bl_hours)
    log(f"Loaded blacklist: {len(blacklist)} IPs in {bl_hours}h cooldown.")

    candidates: Dict[str, Dict] = {}

    def register_ip(ip_str: str, weight: int, source_name: str, pinned: bool = False, hint: str = "") -> None:
        if not pinned and ip_str in blacklist:
            return
        obj = is_valid_public_ip(ip_str)
        if not obj:
            return
        norm = str(obj)
        kind = classify_ip(obj)
        if norm in candidates:
            candidates[norm]["weight"] += weight
            if source_name not in candidates[norm]["sources"]:
                candidates[norm]["sources"].append(source_name)
            if pinned:
                candidates[norm]["pinned"] = True
        else:
            candidates[norm] = {
                "ip": norm,
                "port": 443,
                "kind": kind,
                "subnet": subnet_key(obj, kind),
                "weight": weight,
                "sources": [source_name],
                "pinned": pinned,
                "hint": hint,
            }

    # 0A. Register user pinned IPs
    for raw_pin in cfg.get("pinned_ips", []):
        for ip_s, hint in parse_feed_ips(str(raw_pin)):
            register_ip(ip_s, weight=20, source_name="pinned", pinned=True, hint=hint)

    # 0B. Fetch all curated & bulk feeds concurrently
    sources = cfg.get("sources", {})
    all_feeds: List[Tuple[str, Dict]] = []
    for group_name in ("proxy_curated", "proxy_bulk", "cf_v4_curated", "cf_v6_curated"):
        for f in sources.get(group_name, []):
            all_feeds.append((group_name, f))

    async def load_feed(group_name: str, f: Dict) -> None:
        url = f["url"]
        name = f.get("name", url)
        weight = int(f.get("weight", 1))
        cap = int(f.get("cap", 0))
        allow_v6 = group_name == "cf_v6_curated"
        allow_v4 = not allow_v6
        try:
            text = await asyncio.to_thread(fetch_text, url, 12)
            entries = parse_feed_ips(text, allow_v4=allow_v4, allow_v6=allow_v6)
            if cap > 0 and len(entries) > cap:
                entries = sample_diverse_from_list(entries, cap, group_name)
            for ip_s, hint in entries:
                register_ip(ip_s, weight=weight, source_name=name, hint=hint or f.get("hint_region", ""))
            log(f"  Feed [{group_name}] {name}: +{len(entries)} IPs")
        except Exception as e:
            log(f"  Feed [{group_name}] {name}: FAILED ({e})")

    log(f"Stage 0: Fetching {len(all_feeds)} curated multi-ASN feeds...")
    await asyncio.gather(*(load_feed(g, f) for g, f in all_feeds))

    # 0C. Fallback CIDR sampling ONLY when curated feeds yielded too few official IPs
    cf4_cur = sum(1 for x in candidates.values() if x["kind"] == "cf4")
    cf6_cur = sum(1 for x in candidates.values() if x["kind"] in ("cf6", "proxy6"))
    if cf4_cur < int(quotas.get("cf_v4_max", 10)) * 2:
        fb4 = generate_fallback_cidr_ips(cfg.get("fallback_cidrs_v4", []), 4, blacklist)
        for ip_s in fb4:
            register_ip(ip_s, weight=1, source_name="fallback-cidr-v4")
        log(f"  Fallback CIDR IPv4补位: +{len(fb4)} IPs")
    if cf6_cur < int(quotas.get("cf_v6_max", 8)):
        fb6 = generate_fallback_cidr_ips(cfg.get("fallback_cidrs_v6", []), 2, blacklist)
        for ip_s in fb6:
            register_ip(ip_s, weight=1, source_name="fallback-cidr-v6")
        log(f"  Fallback CIDR IPv6补位: +{len(fb6)} IPs")

    v4_cands = {k: v for k, v in candidates.items() if v["kind"] in ("proxy", "cf4")}
    v6_cands = {k: v for k, v in candidates.items() if v["kind"] not in ("proxy", "cf4")}
    log(
        f"Aggregated candidates: total={len(candidates)} "
        f"(proxy={sum(1 for x in v4_cands.values() if x['kind']=='proxy')}, "
        f"cf4={sum(1 for x in v4_cands.values() if x['kind']=='cf4')}, cf6={len(v6_cands)})"
    )

    # Stage 1: Verify 443 TLS SNI + /cdn-cgi/trace
    log("Stage 1: Running concurrent 443 TLS SNI /cdn-cgi/trace verification...")
    passed_v4, failed_v4 = await stage1_verify(v4_cands, concurrency=80)
    log(
        f"Stage 1 IPv4 result: passed={len(passed_v4)}, failed={len(failed_v4)} "
        f"(proxy={sum(1 for x in passed_v4 if x['kind']=='proxy')}, "
        f"cf4={sum(1 for x in passed_v4 if x['kind']=='cf4')})"
    )

    has_ipv6 = await detect_runner_ipv6()
    passed_v6: List[Dict] = []
    failed_v6: List[str] = []
    if has_ipv6 and v6_cands:
        log("Runner supports IPv6 -> verifying IPv6 candidates via /cdn-cgi/trace...")
        passed_v6, failed_v6 = await stage1_verify(v6_cands, concurrency=40)
        log(f"Stage 1 IPv6 result: passed={len(passed_v6)}, failed={len(failed_v6)}")
    else:
        log("Runner has no IPv6 egress -> preserving curated IPv6 candidates stratified by /48.")
        for item in sorted(v6_cands.values(), key=lambda x: -x["weight"]):
            copied = dict(item)
            copied["colo"] = "V6"
            copied["runner_rtt_ms"] = 999.0
            passed_v6.append(copied)

    # Update blacklist with Stage-1 failures
    now_ts = time.time()
    for ip_s in failed_v4 + failed_v6:
        if ip_s in candidates and not candidates[ip_s].get("pinned"):
            blacklist[ip_s] = now_ts

    all_passed = passed_v4 + passed_v6

    # Stage 2: Optional Globalping China TCP-443 Refinement
    enable_gp = os.environ.get("ENABLE_GLOBALPING", "auto").strip().lower()
    gp_token = os.environ.get("GLOBALPING_TOKEN", "").strip()
    gp_isp = os.environ.get("GLOBALPING_ISP", "").strip()
    gp_cities = os.environ.get("GLOBALPING_CITIES", "").strip()
    gp_eyeball = os.environ.get("GLOBALPING_EYEBALL_ONLY", "true").strip().lower() != "false"
    gp_budget = int(os.environ.get("MAX_GLOBALPING_BUDGET", str(quotas.get("globalping_max_budget", 220))))
    gp_probes = int(os.environ.get("GLOBALPING_PROBES_PER_IP", str(quotas.get("globalping_probes_per_ip", 2))))

    should_run_gp = (enable_gp == "true") or (enable_gp == "auto" and bool(gp_token))
    if should_run_gp and not os.environ.get("DRY_RUN_SKIP_GP"):
        all_passed, cn_dead = await stage2_globalping_refine(
            all_passed,
            token=gp_token,
            isp_hint=gp_isp,
            cities_hint=gp_cities,
            eyeball_only=gp_eyeball,
            probes_per_ip=gp_probes,
            max_budget=gp_budget,
            hot_colos=set(quotas.get("hot_colos", [])),
            secondary_colos=set(quotas.get("secondary_colos", [])),
        )
        for ip_s in cn_dead:
            blacklist[ip_s] = now_ts
    else:
        log("Stage 2 (Globalping): skipped (set GLOBALPING_TOKEN secret to enable China TCP-443 refinement).")

    # Stage 3: Stratified Final Selection
    final_pool = select_final_pool(all_passed, quotas)
    if not final_pool:
        log("ERROR: Final pool is empty! Aborting without overwriting existing pool.")
        return 1

    # Write outputs
    POOL_DIR.mkdir(parents=True, exist_ok=True)
    updated_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    txt_lines: List[str] = []
    json_nodes: List[Dict] = []
    colo_counts: Dict[str, int] = defaultdict(int)

    for item in final_pool:
        tag = format_tag(item)
        ip_s = item["ip"]
        host_disp = f"[{ip_s}]" if ":" in ip_s else ip_s
        txt_lines.append(f"{host_disp}:443#{tag}")
        colo_counts[item.get("colo", "UNK") if item["kind"] == "proxy" else item["kind"].upper()] += 1
        json_nodes.append({
            "ip": ip_s,
            "port": 443,
            "kind": item["kind"],
            "colo": item.get("colo", ""),
            "subnet": item["subnet"],
            "tag": tag,
            "cn_rtt_ms": item.get("cn_rtt_ms"),
            "cn_loss": item.get("cn_loss"),
            "weight": item.get("weight", 1),
        })

    OUT_TXT.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    OUT_JSON.write_text(
        json.dumps(
            {
                "updated": updated_iso,
                "count": len(json_nodes),
                "summary": dict(sorted(colo_counts.items())),
                "nodes": json_nodes,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    save_blacklist(blacklist)

    log(f"SUCCESS: Wrote {len(json_nodes)} endpoints -> {OUT_TXT.name} & {OUT_JSON.name}")
    log(f"Distribution: {dict(sorted(colo_counts.items()))}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
