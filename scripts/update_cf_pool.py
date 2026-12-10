#!/usr/bin/env python3
"""
Cloudflare Multi-ASN & Multi-Colo IP Pool Scrubber (Zero external dependencies)
Pipeline:
  Stage 0: Carry forward active/peak-stable IPs (pool/history.json) + aggregate curated feeds (max-weight dedup)
  Stage 1: High-concurrency 443 TLS SNI (speed.cloudflare.com) -> /cdn-cgi/trace verification & colo extraction
  Stage 2: Multi-token Globalping CN per-ISP TCP-443 refinement (CT/CU/CM independent 0%-loss & RTT judgment)
  Stage 3: 4-quadrant balanced selection + peak-hour stability scoring + interleaved output + anomaly guard
"""

import asyncio
import ipaddress
import json
import os
import random
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
SOURCES_PATH = Path(__file__).resolve().parent / "sources.json"
POOL_DIR = ROOT / "pool"
OUT_TXT = POOL_DIR / "cf_ips.txt"
OUT_JSON = POOL_DIR / "cf_ips.json"
BLACKLIST_PATH = POOL_DIR / "blacklist.json"
HISTORY_PATH = POOL_DIR / "history.json"

PROBE_SNI = "speed.cloudflare.com"
PROBE_PATH = "/cdn-cgi/trace"
USER_AGENT = "Mozilla/5.0 CF-MultiASN-Pool/6.2"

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


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def is_bjt_peak_hour() -> bool:
    """Beijing Time 19:00 - 23:59 is China international egress peak congestion window."""
    bjt = datetime.now(timezone.utc) + timedelta(hours=8)
    return 19 <= bjt.hour <= 23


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


def subnet_key(ip_obj: ipaddress._BaseAddress, kind: str, prefix_override: int = 0) -> str:
    if ip_obj.version == 6:
        net = ipaddress.ip_network(f"{ip_obj}/48", strict=False)
        return str(net.network_address) + "/48"
    prefix = prefix_override if prefix_override else (20 if kind == "cf4" else 16)
    net = ipaddress.ip_network(f"{ip_obj}/{prefix}", strict=False)
    return f"{net.network_address}/{prefix}"


def classify_probe_isp(probe: Dict) -> str:
    net = str(probe.get("network", "")).lower()
    asn = str(probe.get("asn", "")).lower()
    if any(k in net or asn == k for k in ISP_ALIASES["电信"]):
        return "电信"
    if any(k in net or asn == k for k in ISP_ALIASES["联通"]):
        return "联通"
    if any(k in net or asn == k for k in ISP_ALIASES["移动"]):
        return "移动"
    return "其他"


def format_isp_badge(isps: List[str]) -> str:
    s = set(isps)
    ordered = [x for x in ("电信", "联通", "移动") if x in s]
    if len(ordered) == 3:
        return "三网"
    if ordered:
        return "".join(ordered)
    return ""


def region_max_rtt(item: Dict, quotas: Dict) -> float:
    kind = item.get("kind", "")
    if kind in ("cf4", "cf6", "proxy6"):
        return float(quotas.get("max_rtt_cf_ms", 220))
    colo = item.get("colo", "")
    asia_set = set(quotas.get("jpkr_colos", [])) | set(quotas.get("asia_sub_colos", []))
    uswest_set = set(quotas.get("uswest_colos", ["SJC", "LAX", "SEA"]))
    if colo in asia_set:
        return float(quotas.get("max_rtt_asia_ms", 220))
    if colo in uswest_set:
        return float(quotas.get("max_rtt_uswest_ms", 240))
    return float(quotas.get("max_rtt_other_ms", 280))


def fetch_text(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(2 * 1024 * 1024)
        return raw.decode("utf-8", errors="ignore")


def parse_feed_ips(text: str, allow_v4: bool = True, allow_v6: bool = True) -> List[Tuple[str, str]]:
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


def sample_diverse_from_list(entries: List[Tuple[str, str]], cap: int, granularity: int = 0) -> List[Tuple[str, str]]:
    if cap <= 0 or len(entries) <= cap:
        return entries
    buckets: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    for ip_str, hint in entries:
        obj = ipaddress.ip_address(ip_str)
        k = subnet_key(obj, classify_ip(obj), granularity)
        buckets[k].append((ip_str, hint))
    keys = list(buckets.keys())
    random.shuffle(keys)
    picked: List[Tuple[str, str]] = []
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
    items = sorted(bl.items(), key=lambda kv: kv[1], reverse=True)[:5000]
    BLACKLIST_PATH.write_text(json.dumps(dict(items), indent=2) + "\n", encoding="utf-8")


def load_history(days: int) -> Dict[str, Dict]:
    """Load rolling active & peak-stable IP history (falls back to previous cf_ips.json on first upgrade)."""
    cutoff = time.time() - days * 86400
    hist: Dict[str, Dict] = {}
    if HISTORY_PATH.exists():
        try:
            raw = json.loads(HISTORY_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for ip_s, meta in raw.items():
                    if isinstance(meta, dict) and float(meta.get("last_good", 0)) > cutoff:
                        hist[ip_s] = meta
        except Exception:
            pass
    # Seed from existing active pool if not already tracked
    if OUT_JSON.exists():
        try:
            prev = json.loads(OUT_JSON.read_text(encoding="utf-8"))
            now_ts = time.time()
            for node in (prev.get("nodes") or []):
                ip_s = str(node.get("ip", "")).strip()
                if ip_s and ip_s not in hist:
                    hist[ip_s] = {
                        "pass_streak": 1,
                        "peak_passes": 0,
                        "total_passes": 1,
                        "last_good": now_ts,
                        "active": True,
                    }
        except Exception:
            pass
    return hist


def save_history(hist: Dict[str, Dict]) -> None:
    POOL_DIR.mkdir(parents=True, exist_ok=True)
    # Keep top 400 most recent / reliable historical winners
    items = sorted(
        hist.items(),
        key=lambda kv: (kv[1].get("active", False), kv[1].get("peak_passes", 0), kv[1].get("pass_streak", 0), kv[1].get("last_good", 0)),
        reverse=True,
    )[:400]
    HISTORY_PATH.write_text(json.dumps(dict(items), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load_prev_pool_count() -> int:
    if not OUT_JSON.exists():
        return 0
    try:
        return int(json.loads(OUT_JSON.read_text(encoding="utf-8")).get("count", 0))
    except Exception:
        return 0


async def probe_cf_trace(ip_str: str, timeout: float = 3.5) -> Optional[Dict]:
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
    return (await probe_cf_trace("2606:4700:4700::1111", timeout=3.0)) is not None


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


# ==================== Multi-Token Globalping Pool & Stage 2 ====================
class GlobalpingTokenPool:
    """Thread-safe multi-account token rotation & automatic rate-limit failover."""

    def __init__(self, tokens: List[str], min_reserve: int = 12):
        self._lock = threading.Lock()
        self._min_reserve = min_reserve
        self._entries = [{"token": t, "exhausted": False, "remaining": 500} for t in tokens]
        self._idx = 0

    @property
    def count(self) -> int:
        return len(self._entries)

    def first_token(self) -> str:
        return self._entries[0]["token"] if self._entries else ""

    def acquire(self) -> Optional[Tuple[int, str]]:
        with self._lock:
            n = len(self._entries)
            if n == 0:
                return None
            for _ in range(n):
                i = self._idx % n
                self._idx += 1
                e = self._entries[i]
                if not e["exhausted"]:
                    return i, e["token"]
            return None

    def report(self, slot_idx: int, remaining: Optional[int], hit_429: bool = False) -> None:
        with self._lock:
            if slot_idx < 0 or slot_idx >= len(self._entries):
                return
            e = self._entries[slot_idx]
            if hit_429:
                e["exhausted"] = True
                e["remaining"] = 0
                return
            if remaining is not None:
                e["remaining"] = remaining
                if remaining < self._min_reserve:
                    e["exhausted"] = True

    def all_exhausted(self) -> bool:
        with self._lock:
            return all(e["exhausted"] for e in self._entries) if self._entries else True


def parse_globalping_tokens() -> List[str]:
    """Collect tokens from GLOBALPING_TOKEN (supports comma/newline list), GLOBALPING_TOKEN_2, GLOBALPING_TOKEN_3..."""
    raw_vars = [
        os.environ.get("GLOBALPING_TOKEN", ""),
        os.environ.get("GLOBALPING_TOKEN_2", ""),
        os.environ.get("GLOBALPING_TOKEN_3", ""),
        os.environ.get("GLOBALPING_TOKEN_4", ""),
    ]
    tokens: List[str] = []
    seen: Set[str] = set()
    for val in raw_vars:
        for tok in re.split(r"[\s,，;；]+", val.strip()):
            tok = tok.strip()
            if tok and tok not in seen:
                seen.add(tok)
                tokens.append(tok)
    return tokens


def gp_request(method: str, path: str, token: str, payload: Optional[Dict] = None, timeout: int = 15) -> Tuple[int, Dict, Dict]:
    url = f"https://api.globalping.io/v1{path}"
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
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

    picked: List[Dict] = []
    seen_isps: Set[str] = set()
    seen_slots: Set[Tuple[str, int]] = set()
    random.shuffle(matched)

    for pass_num in (1, 2):
        for p in matched:
            if len(picked) >= probes_per_ip:
                break
            loc = p.get("location") or {}
            isp_lbl = classify_probe_isp(loc)
            slot = (str(loc.get("city", "")), int(loc.get("asn") or 0))
            if slot in seen_slots:
                continue
            if pass_num == 1 and isp_lbl in seen_isps:
                continue
            seen_slots.add(slot)
            seen_isps.add(isp_lbl)
            picked.append(p)
    if not picked:
        picked = matched[:probes_per_ip]

    locations: List[Dict] = []
    chosen_desc: List[str] = []
    for p in picked:
        loc = p.get("location") or {}
        tags = p.get("tags") or []
        isp_lbl = classify_probe_isp(loc)
        spec: Dict = {"country": "CN", "limit": 1}
        if loc.get("city"):
            spec["city"] = loc["city"]
        if loc.get("asn"):
            spec["asn"] = int(loc["asn"])
        if "eyeball-network" in tags:
            spec["tags"] = ["eyeball-network"]
        locations.append(spec)
        chosen_desc.append(f"{loc.get('city','?')}/{isp_lbl}/AS{loc.get('asn','?')}({'家宽' if 'eyeball-network' in tags else '机房'})")

    log(f"Globalping: {len(cn_probes)} CN online -> matched {len(matched)} [{mode_desc}], using {len(locations)} probe(s): {', '.join(chosen_desc)}")
    return locations, len(cn_probes)


def run_single_globalping(ip_str: str, locations: List[Dict], token_pool: GlobalpingTokenPool) -> Optional[Dict]:
    """Dispatch TCP-443 measurement using next healthy token in pool (auto-retry on 429 with another token)."""
    payload = {
        "type": "ping",
        "target": ip_str,
        "locations": locations,
        "measurementOptions": {"protocol": "TCP", "port": 443, "packets": 3},
    }
    mid = None
    used_token = ""
    for _ in range(max(1, token_pool.count)):
        acq = token_pool.acquire()
        if acq is None:
            return {"rate_limited": True}
        slot_idx, tok = acq
        status, hdrs, data = gp_request("POST", "/measurements", tok, payload=payload, timeout=15)
        rem = None
        if "x-ratelimit-remaining" in hdrs:
            try:
                rem = int(hdrs["x-ratelimit-remaining"])
            except ValueError:
                pass
        if status == 429:
            token_pool.report(slot_idx, 0, hit_429=True)
            continue
        token_pool.report(slot_idx, rem, hit_429=False)
        if status in (200, 202) and "id" in data:
            mid = data["id"]
            used_token = tok
            break
        return None

    if not mid:
        return {"rate_limited": True} if token_pool.all_exhausted() else None

    for _ in range(12):
        time.sleep(1.2)
        st2, _, res = gp_request("GET", f"/measurements/{mid}", used_token, timeout=15)
        if st2 != 200:
            continue
        if res.get("status") != "in-progress":
            results = res.get("results") or []
            if not results:
                return None
            isp_stats: Dict[str, Dict] = {}
            all_losses: List[float] = []
            for r in results:
                probe = r.get("probe") or {}
                isp_lbl = classify_probe_isp(probe)
                stats = (r.get("result") or {}).get("stats") or {}
                loss = float(stats["loss"]) / 100.0 if stats.get("loss") is not None else 1.0
                avg = float(stats["avg"]) if stats.get("avg") is not None and float(stats["avg"]) > 0 else 9999.0
                all_losses.append(loss)
                prev = isp_stats.get(isp_lbl)
                if prev is None or (loss, avg) < (prev["loss"], prev["rtt"]):
                    isp_stats[isp_lbl] = {"loss": round(loss, 3), "rtt": round(avg, 1)}
            avg_loss = sum(all_losses) / len(all_losses) if all_losses else 1.0
            return {
                "cn_loss": round(avg_loss, 3),
                "isp_stats": isp_stats,
                "cn_probes": len(results),
            }
    return None


def evaluate_isp_quality(item: Dict, quotas: Dict) -> None:
    isp_stats = item.get("isp_stats")
    if not isp_stats:
        return
    max_rtt = region_max_rtt(item, quotas)
    good_isps: List[str] = []
    good_rtts: Dict[str, float] = {}
    for isp_lbl in ("电信", "联通", "移动", "其他"):
        st = isp_stats.get(isp_lbl)
        if not st:
            continue
        if st["loss"] <= 0.01 and st["rtt"] <= max_rtt:
            good_isps.append(isp_lbl)
            good_rtts[isp_lbl] = st["rtt"]
    item["good_isps"] = good_isps
    item["isp_rtts"] = good_rtts
    if good_rtts:
        item["cn_rtt_ms"] = round(sum(good_rtts.values()) / len(good_rtts), 1)
    else:
        valid_rtts = [st["rtt"] for st in isp_stats.values() if st["loss"] < 0.99 and st["rtt"] < 9000]
        item["cn_rtt_ms"] = round(min(valid_rtts), 1) if valid_rtts else 9999.0


async def stage2_globalping_refine(
    items: List[Dict],
    token_pool: GlobalpingTokenPool,
    isp_hint: str,
    cities_hint: str,
    eyeball_only: bool,
    probes_per_ip: int,
    max_budget: int,
    quotas: Dict,
) -> Tuple[List[Dict], List[str]]:
    locations, online_cn = await asyncio.to_thread(
        discover_cn_locations, token_pool.first_token(), isp_hint, cities_hint, eyeball_only, probes_per_ip
    )
    if not locations or online_cn == 0:
        log("Globalping: no active CN probes available -> gracefully keeping Stage 1 results.")
        return items, []

    actual_probes = sum(int(loc.get("limit", 1)) for loc in locations)
    max_ips = max(12, max_budget // max(1, actual_probes))

    uswest = set(quotas.get("uswest_colos", ["SJC", "LAX", "SEA"]))
    jpkr = set(quotas.get("jpkr_colos", ["NRT", "KIX", "ICN"]))
    asia_sub = set(quotas.get("asia_sub_colos", ["HKG", "TPE", "SIN", "MFM", "KUL", "BKK"]))
    secondary = set(quotas.get("secondary_colos", []))

    v4_items = [x for x in items if x["kind"] in ("proxy", "cf4")]
    v6_items = [x for x in items if x["kind"] not in ("proxy", "cf4")]

    # Priority 0: Pinned + Active/Peak-Stable History carry-over (re-verify every round so good IPs never vanish!)
    carry_pool = sorted(
        [x for x in items if x.get("pinned") or x.get("hist_active") or x.get("peak_passes", 0) > 0],
        key=lambda x: (0 if x.get("pinned") else 1, -x.get("peak_passes", 0), -x.get("pass_streak", 0)),
    )
    # Cap carry-over to <=45% of shortlist so there is ALWAYS plenty of room to explore fresh candidates
    carry_cap = min(len(carry_pool), max(15, int(max_ips * 0.45)))
    shortlist: List[Dict] = carry_pool[:carry_cap]
    chosen_ips: Set[str] = {x["ip"] for x in shortlist}

    def pick_diverse(pool: List[Dict], limit: int, per_colo_cap: int = 999, use_sub24: bool = False) -> List[Dict]:
        pool_sorted = sorted(
            [x for x in pool if x["ip"] not in chosen_ips],
            key=lambda x: (-x.get("pass_streak", 0), -x.get("weight", 1), x.get("runner_rtt_ms", 999.0)),
        )
        out: List[Dict] = []
        seen_sub: Set[str] = set()
        per_colo: Dict[str, int] = defaultdict(int)
        for x in pool_sorted:
            if len(out) >= limit:
                break
            c = x.get("colo", "")
            if per_colo[c] >= per_colo_cap:
                continue
            sk = x["subnet24"] if use_sub24 else x["subnet"]
            if sk in seen_sub:
                continue
            seen_sub.add(sk)
            per_colo[c] += 1
            chosen_ips.add(x["ip"])
            out.append(x)
        return out

    # Balanced 4-Quadrant Exploration Budget for remaining slots
    rem_slots = max(12, max_ips - len(shortlist))
    uswest_pool = [x for x in v4_items if x["kind"] == "proxy" and x["colo"] in uswest]
    jpkr_pool = [x for x in v4_items if x["kind"] == "proxy" and x["colo"] in jpkr]
    asiasub_pool = [x for x in v4_items if x["kind"] == "proxy" and x["colo"] in asia_sub]
    eu_pool = [x for x in v4_items if x["kind"] == "proxy" and x["colo"] in secondary]
    cf4_pool = [x for x in v4_items if x["kind"] == "cf4"]

    shortlist.extend(pick_diverse(uswest_pool, int(rem_slots * 0.22), per_colo_cap=12))
    shortlist.extend(pick_diverse(jpkr_pool, int(rem_slots * 0.16), per_colo_cap=10, use_sub24=True))
    shortlist.extend(pick_diverse(asiasub_pool, int(rem_slots * 0.12), per_colo_cap=8, use_sub24=True))
    shortlist.extend(pick_diverse(eu_pool, int(rem_slots * 0.18), per_colo_cap=6))
    shortlist.extend(pick_diverse(cf4_pool, int(rem_slots * 0.16)))
    shortlist.extend(pick_diverse(v6_items, max(8, min(32, int(rem_slots * 0.16)))))

    # Top up any remaining slots evenly across all pools
    for extra_pool in (uswest_pool, jpkr_pool, eu_pool, cf4_pool, asiasub_pool, v6_items):
        if len(shortlist) >= max_ips:
            break
        for x in sorted(extra_pool, key=lambda i: (-i.get("weight", 1), i.get("runner_rtt_ms", 999.0))):
            if len(shortlist) >= max_ips:
                break
            if x["ip"] not in chosen_ips:
                shortlist.append(x)
                chosen_ips.add(x["ip"])

    v6_shortlist = [x for x in shortlist if x["kind"] in ("cf6", "proxy6")]
    log(
        f"Stage 2 (Globalping x{token_pool.count} token(s), budget={max_budget}): probing {len(shortlist)} IPs "
        f"(carry={carry_cap}, uswest={sum(1 for x in shortlist if x['kind']=='proxy' and x['colo'] in uswest)}, "
        f"jpkr={sum(1 for x in shortlist if x['kind']=='proxy' and x['colo'] in jpkr)}, "
        f"asia={sum(1 for x in shortlist if x['kind']=='proxy' and x['colo'] in asia_sub)}, "
        f"eu={sum(1 for x in shortlist if x['kind']=='proxy' and x['colo'] in secondary)}, "
        f"cf4={sum(1 for x in shortlist if x['kind']=='cf4')}, v6={len(v6_shortlist)}) x {actual_probes} probes..."
    )

    concurrency = min(14, 6 + token_pool.count * 3)
    sem = asyncio.Semaphore(concurrency)
    cn_dead_v4: List[str] = []
    cn_dead_v6: List[str] = []

    async def probe_one(item: Dict) -> None:
        if token_pool.all_exhausted():
            return
        async with sem:
            if token_pool.all_exhausted():
                return
            res = await asyncio.to_thread(run_single_globalping, item["ip"], locations, token_pool)
            if not res or res.get("rate_limited"):
                return
            item["cn_loss"] = res["cn_loss"]
            item["isp_stats"] = res["isp_stats"]
            item["cn_probes"] = res["cn_probes"]
            evaluate_isp_quality(item, quotas)
            if res["cn_loss"] >= 0.99 and not item.get("pinned"):
                if item["kind"] in ("proxy", "cf4"):
                    cn_dead_v4.append(item["ip"])
                else:
                    cn_dead_v6.append(item["ip"])

    await asyncio.gather(*(probe_one(x) for x in shortlist))
    if token_pool.all_exhausted():
        log("Globalping: all token quotas hit safety reserve; using collected measurements.")

    v6_pass = sum(1 for x in v6_shortlist if x.get("good_isps"))
    if v6_shortlist and sum(1 for x in v6_shortlist if "cn_loss" in x and x["cn_loss"] < 0.99) == 0:
        log("Globalping: selected CN probes returned 0 IPv6 replies -> preserving curated IPv6 pool.")
        for x in v6_shortlist:
            for k in ("cn_loss", "isp_stats", "cn_probes", "good_isps", "isp_rtts", "cn_rtt_ms"):
                x.pop(k, None)
        cn_dead_v6 = []

    tested_count = sum(1 for x in shortlist if "isp_stats" in x)
    pass_count = sum(1 for x in shortlist if x.get("good_isps"))
    log(f"Stage 2 complete: measured {tested_count}/{len(shortlist)}, passed_0loss_rtt={pass_count} (v6_ok={v6_pass}/{len(v6_shortlist)}), CN-100%-loss={len(cn_dead_v4)+len(cn_dead_v6)}")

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
    uswest_colos = list(quotas.get("uswest_colos", ["SJC", "LAX", "SEA"]))
    jpkr_colos = list(quotas.get("jpkr_colos", ["NRT", "KIX", "ICN"]))
    asia_sub_colos = list(quotas.get("asia_sub_colos", ["HKG", "TPE", "SIN", "MFM", "KUL", "BKK"]))
    sec_colos = list(quotas.get("secondary_colos", ["FRA", "AMS", "LHR", "CDG", "ORD", "IAD", "EWR", "DFW", "YVR"]))

    uswest_max = int(quotas.get("uswest_colo_max", 4))
    jpkr_max = int(quotas.get("jpkr_colo_max", 3))
    asia_sub_max = int(quotas.get("asia_sub_colo_max", 3))
    asia_max_per_16 = int(quotas.get("asia_max_per_16", 2))
    sec_max = int(quotas.get("secondary_colo_max", 2))
    cf4_max = int(quotas.get("cf_v4_max", 10))
    cf6_max = int(quotas.get("cf_v6_max", 8))
    max_total = int(quotas.get("max_total", 60))

    gp_ran = any("isp_stats" in x for x in items)

    def passes_admission(x: Dict) -> bool:
        if x.get("pinned"):
            return True
        if "isp_stats" in x:
            return bool(x.get("good_isps"))
        return not gp_ran

    def rank_key(x: Dict) -> Tuple:
        good_n = len(x.get("good_isps") or [])
        peak_bonus = min(3, int(x.get("peak_passes", 0)))  # Reward proven peak-hour survivors without locking out new winners
        streak_bonus = min(2, int(x.get("pass_streak", 0)) // 2)
        rtt = x.get("cn_rtt_ms", 999.0) if good_n > 0 else 9999.0
        return (
            0 if x.get("pinned") else 1,
            -good_n,          # 3网 > 2网 > 1网
            -peak_bonus,      # Proven peak-hour survivors prioritized
            -streak_bonus,    # Consecutive stability
            rtt,
            -x.get("weight", 1),
            x.get("runner_rtt_ms", 999.0),
        )

    strict_viable = [x for x in items if passes_admission(x)]
    unmeasured_pool = [x for x in items if "isp_stats" not in x and not x.get("pinned")]

    buckets: Dict[str, List[Dict]] = defaultdict(list)
    used_ips: Set[str] = set()
    used_sub16_count: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    used_sub24_per_colo: Dict[str, Set[str]] = defaultdict(set)
    used_cf4_sub: Set[str] = set()
    used_cf6_sub: Set[str] = set()

    def total_picked() -> int:
        return sum(len(v) for v in buckets.values())

    def add_to_bucket(bucket_name: str, x: Dict) -> bool:
        if x["ip"] in used_ips or total_picked() >= max_total:
            return False
        buckets[bucket_name].append(x)
        used_ips.add(x["ip"])
        return True

    # 1. Pinned
    for x in sorted([i for i in strict_viable if i.get("pinned")], key=rank_key):
        add_to_bucket("0_pinned", x)

    proxies = sorted([i for i in strict_viable if i["kind"] == "proxy"], key=rank_key)

    # 2. US West (SJC/LAX/SEA): up to 4 per colo, distinct /16
    for colo in uswest_colos:
        picked = 0
        for x in proxies:
            if picked >= uswest_max:
                break
            if x["colo"] != colo or x["ip"] in used_ips:
                continue
            if used_sub16_count[colo][x["subnet"]] >= 1:
                continue
            if add_to_bucket(f"1_us_{colo}", x):
                used_sub16_count[colo][x["subnet"]] += 1
                picked += 1

    # 3. Official CF4 (10, distinct /20)
    for x in sorted([i for i in strict_viable if i["kind"] == "cf4"], key=rank_key):
        if len(buckets["2_cf4"]) >= cf4_max:
            break
        if x["subnet"] in used_cf4_sub:
            continue
        if add_to_bucket("2_cf4", x):
            used_cf4_sub.add(x["subnet"])

    # 4. Official CF6 (8, distinct /48; fallback to curated unmeasured if probes lacked IPv6)
    cf6_list = sorted([i for i in strict_viable if i["kind"] in ("cf6", "proxy6")], key=rank_key)
    if not cf6_list:
        cf6_list = sorted([i for i in unmeasured_pool if i["kind"] in ("cf6", "proxy6")], key=rank_key)
    for x in cf6_list:
        if len(buckets["3_cf6"]) >= cf6_max:
            break
        if x["subnet"] in used_cf6_sub:
            continue
        if add_to_bucket("3_cf6", x):
            used_cf6_sub.add(x["subnet"])

    # 5. JP / KR Core (NRT/KIX/ICN): up to 3 per colo, up to 2 per /16 (distinct /24)
    for colo in jpkr_colos:
        picked = 0
        for x in proxies:
            if picked >= jpkr_max:
                break
            if x["colo"] != colo or x["ip"] in used_ips:
                continue
            if x["subnet24"] in used_sub24_per_colo[colo] or used_sub16_count[colo][x["subnet"]] >= asia_max_per_16:
                continue
            if add_to_bucket(f"4_jpkr_{colo}", x):
                used_sub24_per_colo[colo].add(x["subnet24"])
                used_sub16_count[colo][x["subnet"]] += 1
                picked += 1

    # 6. HK / TW / SG & SE Asia (HKG/TPE/SIN/...): up to 3 per colo, up to 2 per /16 (distinct /24)
    for colo in asia_sub_colos:
        picked = 0
        for x in proxies:
            if picked >= asia_sub_max:
                break
            if x["colo"] != colo or x["ip"] in used_ips:
                continue
            if x["subnet24"] in used_sub24_per_colo[colo] or used_sub16_count[colo][x["subnet"]] >= asia_max_per_16:
                continue
            if add_to_bucket(f"5_asia_{colo}", x):
                used_sub24_per_colo[colo].add(x["subnet24"])
                used_sub16_count[colo][x["subnet"]] += 1
                picked += 1

    # 7. Europe & Secondary (FRA/AMS/LHR/CDG/...): up to 2 per colo, distinct /16
    for colo in sec_colos:
        picked = 0
        for x in proxies:
            if picked >= sec_max:
                break
            if x["colo"] != colo or x["ip"] in used_ips:
                continue
            if used_sub16_count[colo][x["subnet"]] >= 1:
                continue
            if add_to_bucket(f"6_eu_{colo}", x):
                used_sub16_count[colo][x["subnet"]] += 1
                picked += 1

    # Interleaved output order:
    #   First all pinned, then round-robin rank #1 from every active bucket (ordered by bucket's best rank_key),
    #   then rank #2, #3... so Fallback & every region's champion sit up front and backups are never pushed off!
    ordered: List[Dict] = list(buckets.pop("0_pinned", []))
    b_lists = [sorted(v, key=rank_key) for v in buckets.values() if v]
    b_lists.sort(key=lambda lst: rank_key(lst[0]))
    idx = 0
    while True:
        added_any = False
        for lst in b_lists:
            if idx < len(lst):
                ordered.append(lst[idx])
                added_any = True
        if not added_any:
            break
        idx += 1

    return ordered[:max_total]


def format_tag(item: Dict) -> str:
    kind = item["kind"]
    colo = item.get("colo", "")
    prefix = "反代" if kind == "proxy" else ("CF6" if kind in ("cf6", "proxy6") else "CF4")
    parts = [prefix]
    if colo and kind == "proxy":
        parts.append(colo)
    isp_badge = format_isp_badge(item.get("good_isps") or [])
    if isp_badge:
        parts.append(isp_badge)
    if item.get("cn_rtt_ms") and item["cn_rtt_ms"] < 1000:
        parts.append(f"{int(round(item['cn_rtt_ms']))}ms")
    return "-".join(parts)


async def main() -> int:
    cfg = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    quotas = cfg.get("quotas", {})
    bl_hours = int(quotas.get("blacklist_hours", 48))
    hist_days = int(quotas.get("history_days", 7))
    peak_now = is_bjt_peak_hour()

    blacklist = load_blacklist(bl_hours)
    history = load_history(hist_days)
    prev_count = load_prev_pool_count()
    log(f"Loaded state: blacklist={len(blacklist)} ({bl_hours}h), history={len(history)} ({hist_days}d), prev_pool={prev_count}, peak_bjt={peak_now}")

    candidates: Dict[str, Dict] = {}

    def register_ip(ip_str: str, weight: int, source_name: str, pinned: bool = False, hint: str = "") -> None:
        if not pinned and ip_str in blacklist:
            return
        obj = is_valid_public_ip(ip_str)
        if not obj:
            return
        norm = str(obj)
        kind = classify_ip(obj)
        h_meta = history.get(norm, {})
        if norm in candidates:
            # Take max weight across sources (prevents mirrored lists from inflating weight artificially)
            candidates[norm]["weight"] = max(candidates[norm]["weight"], weight)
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
                "subnet24": subnet_key(obj, kind, 24) if obj.version == 4 else subnet_key(obj, kind),
                "weight": weight,
                "sources": [source_name],
                "pinned": pinned,
                "hint": hint,
                "pass_streak": int(h_meta.get("pass_streak", 0)),
                "peak_passes": int(h_meta.get("peak_passes", 0)),
                "hist_active": bool(h_meta.get("active", False)),
            }

    # 0A. Register pinned IPs & carry-over historical winners (even if dropped by upstream feeds)
    for raw_pin in cfg.get("pinned_ips", []):
        for ip_s, hint in parse_feed_ips(str(raw_pin)):
            register_ip(ip_s, weight=10, source_name="pinned", pinned=True, hint=hint)

    for ip_s, h_meta in history.items():
        if h_meta.get("active") or h_meta.get("peak_passes", 0) > 0:
            register_ip(ip_s, weight=5, source_name="history-carry")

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
        gran = int(f.get("granularity", 0))
        allow_v6 = group_name == "cf_v6_curated"
        allow_v4 = not allow_v6
        try:
            text = await asyncio.to_thread(fetch_text, url, 12)
            entries = parse_feed_ips(text, allow_v4=allow_v4, allow_v6=allow_v6)
            if cap > 0 and len(entries) > cap:
                entries = sample_diverse_from_list(entries, cap, gran)
            for ip_s, hint in entries:
                register_ip(ip_s, weight=weight, source_name=name, hint=hint or f.get("hint_region", ""))
            log(f"  Feed [{group_name}] {name}: +{len(entries)} IPs")
        except Exception as e:
            log(f"  Feed [{group_name}] {name}: FAILED ({e})")

    log(f"Stage 0: Fetching {len(all_feeds)} curated multi-ASN feeds...")
    await asyncio.gather(*(load_feed(g, f) for g, f in all_feeds))

    cf4_cur = sum(1 for x in candidates.values() if x["kind"] == "cf4")
    cf6_cur = sum(1 for x in candidates.values() if x["kind"] in ("cf6", "proxy6"))
    if cf4_cur < int(quotas.get("cf_v4_max", 10)) * 2:
        for ip_s in generate_fallback_cidr_ips(cfg.get("fallback_cidrs_v4", []), 4, blacklist):
            register_ip(ip_s, weight=1, source_name="fallback-cidr-v4")
    if cf6_cur < int(quotas.get("cf_v6_max", 8)):
        for ip_s in generate_fallback_cidr_ips(cfg.get("fallback_cidrs_v6", []), 2, blacklist):
            register_ip(ip_s, weight=1, source_name="fallback-cidr-v6")

    v4_cands = {k: v for k, v in candidates.items() if v["kind"] in ("proxy", "cf4")}
    v6_cands = {k: v for k, v in candidates.items() if v["kind"] not in ("proxy", "cf4")}
    log(
        f"Aggregated candidates: total={len(candidates)} "
        f"(proxy={sum(1 for x in v4_cands.values() if x['kind']=='proxy')}, "
        f"cf4={sum(1 for x in v4_cands.values() if x['kind']=='cf4')}, cf6={len(v6_cands)})"
    )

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
        passed_v6, failed_v6 = await stage1_verify(v6_cands, concurrency=40)
    else:
        log("Runner has no IPv6 egress -> forwarding curated IPv6 candidates to Stage 2 CN probes.")
        for item in sorted(v6_cands.values(), key=lambda x: (-x["pass_streak"], -x["weight"])):
            copied = dict(item)
            copied["colo"] = "V6"
            copied["runner_rtt_ms"] = 999.0
            passed_v6.append(copied)

    now_ts = time.time()
    for ip_s in failed_v4 + failed_v6:
        if ip_s in candidates and not candidates[ip_s].get("pinned"):
            blacklist[ip_s] = now_ts
            if ip_s in history:
                history[ip_s]["pass_streak"] = 0
                history[ip_s]["active"] = False

    all_passed = passed_v4 + passed_v6

    # Stage 2: Multi-Token Globalping Refinement
    enable_gp = os.environ.get("ENABLE_GLOBALPING", "auto").strip().lower()
    tokens = parse_globalping_tokens()
    gp_isp = os.environ.get("GLOBALPING_ISP", "").strip()
    gp_cities = os.environ.get("GLOBALPING_CITIES", "").strip()
    gp_eyeball = os.environ.get("GLOBALPING_EYEBALL_ONLY", "true").strip().lower() != "false"
    gp_probes = int(os.environ.get("GLOBALPING_PROBES_PER_IP", str(quotas.get("globalping_probes_per_ip", 3))))
    per_tok_budget = int(quotas.get("globalping_budget_per_token", 420))
    env_budget = os.environ.get("MAX_GLOBALPING_BUDGET", "").strip()
    gp_budget = int(env_budget) if env_budget.isdigit() else max(per_tok_budget, per_tok_budget * max(1, len(tokens)))

    should_run_gp = (enable_gp == "true") or (enable_gp == "auto" and bool(tokens))
    if should_run_gp and not os.environ.get("DRY_RUN_SKIP_GP"):
        token_pool = GlobalpingTokenPool(tokens if tokens else [""], min_reserve=gp_probes * 4)
        all_passed, cn_dead = await stage2_globalping_refine(
            all_passed,
            token_pool=token_pool,
            isp_hint=gp_isp,
            cities_hint=gp_cities,
            eyeball_only=gp_eyeball,
            probes_per_ip=gp_probes,
            max_budget=gp_budget,
            quotas=quotas,
        )
        for ip_s in cn_dead:
            blacklist[ip_s] = now_ts
            if ip_s in history:
                history[ip_s]["pass_streak"] = 0
                history[ip_s]["active"] = False
    else:
        log("Stage 2 (Globalping): skipped.")

    # Update rolling history for all Stage-2 measured IPs
    for item in all_passed:
        if "isp_stats" not in item:
            continue
        ip_s = item["ip"]
        if item.get("good_isps"):
            prev_h = history.get(ip_s, {"pass_streak": 0, "peak_passes": 0, "total_passes": 0})
            history[ip_s] = {
                "pass_streak": int(prev_h.get("pass_streak", 0)) + 1,
                "peak_passes": int(prev_h.get("peak_passes", 0)) + (1 if peak_now else 0),
                "total_passes": int(prev_h.get("total_passes", 0)) + 1,
                "last_good": now_ts,
                "active": False,
            }
            item["pass_streak"] = history[ip_s]["pass_streak"]
            item["peak_passes"] = history[ip_s]["peak_passes"]
        elif ip_s in history:
            history[ip_s]["pass_streak"] = 0
            history[ip_s]["active"] = False

    final_pool = select_final_pool(all_passed, quotas)

    # Anomaly protection: never overwrite a healthy existing pool with a collapsed/broken run
    min_acceptable = max(15, int(prev_count * 0.45)) if prev_count >= 25 else 1
    if len(final_pool) < min_acceptable and OUT_JSON.exists():
        log(f"GUARD: Current run yielded only {len(final_pool)} IPs (prev={prev_count}, min_acceptable={min_acceptable}) -> preserving previous trusted pool!")
        save_blacklist(blacklist)
        save_history(history)
        return 0

    if not final_pool:
        log("ERROR: Final pool is empty! Aborting.")
        return 1

    # Mark final selected IPs as active in history
    active_ips = {item["ip"] for item in final_pool}
    for ip_s, meta in history.items():
        meta["active"] = ip_s in active_ips
    for item in final_pool:
        ip_s = item["ip"]
        if ip_s not in history:
            history[ip_s] = {"pass_streak": 1, "peak_passes": 1 if peak_now else 0, "total_passes": 1, "last_good": now_ts, "active": True}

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
            "isps": item.get("good_isps") or [],
            "isp_rtts": item.get("isp_rtts") or {},
            "cn_rtt_ms": item.get("cn_rtt_ms"),
            "cn_loss": item.get("cn_loss"),
            "pass_streak": item.get("pass_streak", 0),
            "peak_passes": item.get("peak_passes", 0),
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
    save_history(history)

    log(f"SUCCESS: Wrote {len(json_nodes)} endpoints -> {OUT_TXT.name} & {OUT_JSON.name} (history={len(history)})")
    log(f"Distribution: {dict(sorted(colo_counts.items()))}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
