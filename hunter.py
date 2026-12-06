#!/usr/bin/env python3
"""
WoolPool Proxy Hunter
Scrapes public HTTP/HTTPS proxies from multiple live sources every 30 minutes,
runs a loose 2-stage latency filter, and tracks per-platform usability across:
  - trace.moe
  - catbox.moe
  - yandex.com/images

Retention rule:
  A proxy banned/blocked on one platform stays in the pool for the others.
  A proxy is only removed when it is dead or unusable on ALL platforms.
"""

import asyncio
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import aiohttp
from bs4 import BeautifulSoup

# --- Loose Latency Configuration ---
FAST_MS = 2500          # <= 2500ms passes immediately
MAX_LOOSE_MS = 5500     # 2501..5500ms gets a 2nd-chance retest; > 5500ms is dropped
BASE_TIMEOUT_S = 6.0    # Socket/request timeout slightly above MAX_LOOSE_MS
TARGET_TIMEOUT_S = 8.0  # Per-platform check timeout
CONCURRENCY = 120
MAX_NEW_CANDIDATES = 1800
MAX_POOL_SIZE = 400

PROXY_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b")

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )
}

# Multiple always-updating proxy sources
RAW_TEXT_SOURCES = [
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
    "https://www.proxy-list.download/api/v1/get?type=http",
    "https://www.proxy-list.download/api/v1/get?type=https",
    "https://api.openproxylist.xyz/http.txt",
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
    "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
]

HTML_TABLE_SOURCES = [
    "https://free-proxy-list.net/",
    "https://www.sslproxies.org/",
]

GEONODE_SOURCE = (
    "https://proxylist.geonode.com/api/proxy-list"
    "?limit=300&page=1&sort_by=lastChecked&sort_type=desc&protocols=http%2Chttps"
)

BASE_CHECK_URL = "http://httpbin.org/ip"

TARGETS = {
    "tracemoe": "https://api.trace.moe/me",
    "catbox": "https://catbox.moe/",
    "yandex": "https://yandex.com/images/",
}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_existing_pool(path: str = "proxies.json") -> Dict[str, dict]:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        items = data.get("proxies", []) if isinstance(data, dict) else []
        return {item["proxy"]: item for item in items if isinstance(item, dict) and "proxy" in item}
    except Exception as exc:
        print(f"[WARN] Could not load {path}: {exc}")
        return {}


async def fetch_text(session: aiohttp.ClientSession, url: str) -> str:
    try:
        async with session.get(url, headers=HEADERS, timeout=aiohttp.ClientTimeout(total=15)) as resp:
            if resp.status == 200:
                return await resp.text(errors="ignore")
    except Exception as exc:
        print(f"[SCRAPE WARN] {url} -> {exc}")
    return ""


async def scrape_all_sources(session: aiohttp.ClientSession) -> List[str]:
    found = set()

    # 1. Raw text lists
    raw_tasks = [fetch_text(session, u) for u in RAW_TEXT_SOURCES]
    raw_results = await asyncio.gather(*raw_tasks)
    for txt in raw_results:
        for m in PROXY_RE.findall(txt):
            found.add(m)

    # 2. HTML table sites (free-proxy-list, sslproxies)
    html_tasks = [fetch_text(session, u) for u in HTML_TABLE_SOURCES]
    html_results = await asyncio.gather(*html_tasks)
    for html in html_results:
        if not html:
            continue
        soup = BeautifulSoup(html, "html.parser")
        for row in soup.select("table tbody tr"):
            cols = [td.get_text(strip=True) for td in row.find_all("td")]
            if len(cols) >= 2 and re.match(r"^\d+\.\d+\.\d+\.\d+$", cols[0]) and cols[1].isdigit():
                found.add(f"{cols[0]}:{cols[1]}")

    # 3. Geonode JSON API
    geo_txt = await fetch_text(session, GEONODE_SOURCE)
    if geo_txt:
        try:
            geo = json.loads(geo_txt)
            for entry in geo.get("data", []):
                ip = entry.get("ip")
                port = entry.get("port")
                if ip and port:
                    found.add(f"{ip}:{port}")
        except Exception:
            pass

    proxies = sorted(found)
    print(f"[SCRAPE] Collected {len(proxies)} unique candidate proxies across {len(RAW_TEXT_SOURCES) + len(HTML_TABLE_SOURCES) + 1} sources.")
    return proxies


async def probe_once(session: aiohttp.ClientSession, proxy: str, url: str, timeout_s: float) -> Tuple[bool, int, int, str]:
    proxy_url = f"http://{proxy}"
    t0 = time.perf_counter()
    try:
        async with session.get(
            url,
            proxy=proxy_url,
            headers=HEADERS,
            timeout=aiohttp.ClientTimeout(total=timeout_s),
            allow_redirects=True,
        ) as resp:
            ms = int((time.perf_counter() - t0) * 1000)
            body_snippet = ""
            if resp.status < 400:
                body_snippet = (await resp.text(errors="ignore"))[:600].lower()
            return True, resp.status, ms, body_snippet
    except Exception:
        ms = int((time.perf_counter() - t0) * 1000)
        return False, 0, ms, ""


async def check_base_latency(session: aiohttp.ClientSession, sem: asyncio.Semaphore, proxy: str) -> Optional[int]:
    """
    Loose latency check:
      - <= 2500ms: immediate pass
      - 2501..5500ms: retest a 2nd time; pass if 2nd attempt <= 5500ms
      - > 5500ms or dead: reject
    """
    async with sem:
        ok, status, ms, _ = await probe_once(session, proxy, BASE_CHECK_URL, BASE_TIMEOUT_S)
        if ok and status < 400 and ms <= FAST_MS:
            return ms

        # Bad/slow ms or borderline flake -> second-chance retest
        if (ok and status < 400 and ms <= MAX_LOOSE_MS) or (not ok and ms < MAX_LOOSE_MS):
            ok2, status2, ms2, _ = await probe_once(session, proxy, BASE_CHECK_URL, BASE_TIMEOUT_S)
            if ok2 and status2 < 400 and ms2 <= MAX_LOOSE_MS:
                return min(ms, ms2) if ok else ms2

        return None


def is_platform_healthy(target: str, ok: bool, status: int, ms: int, snippet: str) -> bool:
    if not ok or ms > MAX_LOOSE_MS + 1500:
        return False
    if target == "tracemoe":
        return status == 200
    if target == "catbox":
        return status in (200, 301, 302) and "cf-browser-verification" not in snippet and "just a moment" not in snippet
    if target == "yandex":
        return status in (200, 302) and "showcaptcha" not in snippet and "smartcaptcha" not in snippet
    return status < 400


async def check_platforms(
    session: aiohttp.ClientSession,
    sem: asyncio.Semaphore,
    proxy: str,
    base_ms: int,
    prev_entry: Optional[dict],
) -> Optional[dict]:
    async with sem:
        results = await asyncio.gather(
            *(probe_once(session, proxy, url, TARGET_TIMEOUT_S) for url in TARGETS.values())
        )

    prev_targets = (prev_entry or {}).get("targets", {})
    targets_out = {}
    any_ok = False

    for target_name, (ok, status, ms, snippet) in zip(TARGETS.keys(), results):
        healthy = is_platform_healthy(target_name, ok, status, ms, snippet)
        # Retry once if borderline slow/flaky on a platform
        if not healthy and ok and ms <= MAX_LOOSE_MS:
            ok2, status2, ms2, snippet2 = await probe_once(session, proxy, TARGETS[target_name], TARGET_TIMEOUT_S)
            if is_platform_healthy(target_name, ok2, status2, ms2, snippet2):
                healthy = True
                ms = ms2

        prev_fails = int(prev_targets.get(target_name, {}).get("fails", 0))
        if healthy:
            any_ok = True
            targets_out[target_name] = {"ok": True, "ms": ms, "fails": 0}
        else:
            targets_out[target_name] = {"ok": False, "ms": 0, "fails": prev_fails + 1}

    # Only leave the pool once unusable for everyone or straight-up dead
    if not any_ok:
        return None

    return {
        "proxy": proxy,
        "url": f"http://{proxy}",
        "latency_ms": base_ms,
        "targets": targets_out,
        "last_checked": now_iso(),
    }


async def sync_firebase_if_configured(payload: dict) -> None:
    rtdb_url = os.environ.get("FIREBASE_RTDB_URL", "").strip().rstrip("/")
    rtdb_secret = os.environ.get("FIREBASE_RTDB_SECRET", "").strip()
    if not rtdb_url:
        return
    endpoint = f"{rtdb_url}/proxy_pool.json" + (f"?auth={rtdb_secret}" if rtdb_secret else "")
    try:
        async with aiohttp.ClientSession() as session:
            async with session.put(endpoint, json=payload, timeout=aiohttp.ClientTimeout(total=15)) as resp:
                print(f"[FIREBASE] Synced proxy_pool -> HTTP {resp.status}")
    except Exception as exc:
        print(f"[FIREBASE WARN] Sync failed: {exc}")


async def main() -> None:
    existing_pool = load_existing_pool("proxies.json")
    print(f"[INIT] Existing pool size: {len(existing_pool)}")

    connector = aiohttp.TCPConnector(limit=CONCURRENCY, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        scraped = await scrape_all_sources(session)

        # Always re-verify existing pool proxies first, then test fresh candidates
        ordered_candidates = list(existing_pool.keys())
        seen = set(ordered_candidates)
        for p in scraped:
            if p not in seen:
                ordered_candidates.append(p)
                seen.add(p)
                if len(ordered_candidates) >= MAX_NEW_CANDIDATES:
                    break

        sem = asyncio.Semaphore(CONCURRENCY)
        print(f"[TEST] Running loose 2-stage latency probe on {len(ordered_candidates)} proxies...")
        base_tasks = [check_base_latency(session, sem, p) for p in ordered_candidates]
        base_latencies = await asyncio.gather(*base_tasks)

        alive = [
            (p, ms)
            for p, ms in zip(ordered_candidates, base_latencies)
            if ms is not None
        ]
        alive.sort(key=lambda x: x[1])
        alive = alive[:MAX_POOL_SIZE]
        print(f"[TEST] {len(alive)} proxies passed loose latency check (<= {MAX_LOOSE_MS}ms). Testing platforms...")

        platform_tasks = [
            check_platforms(session, sem, p, ms, existing_pool.get(p))
            for p, ms in alive
        ]
        checked = await asyncio.gather(*platform_tasks)

    final_pool = [entry for entry in checked if entry is not None]
    final_pool.sort(key=lambda e: e["latency_ms"])

    summary = {
        "updated_at": now_iso(),
        "total": len(final_pool),
        "counts": {
            t: sum(1 for e in final_pool if e["targets"][t]["ok"])
            for t in TARGETS
        },
        "thresholds": {
            "fast_ms": FAST_MS,
            "max_loose_ms": MAX_LOOSE_MS,
        },
        "proxies": final_pool,
    }

    with open("proxies.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    with open("proxies_all.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(e["proxy"] for e in final_pool) + ("\n" if final_pool else ""))

    for t in TARGETS:
        usable = sorted(
            (e for e in final_pool if e["targets"][t]["ok"]),
            key=lambda e: e["targets"][t]["ms"],
        )
        with open(f"proxies_{t}.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(e["proxy"] for e in usable) + ("\n" if usable else ""))

    print(
        f"[DONE] Saved {summary['total']} proxies | "
        f"tracemoe={summary['counts']['tracemoe']} "
        f"catbox={summary['counts']['catbox']} "
        f"yandex={summary['counts']['yandex']}"
    )

    await sync_firebase_if_configured(summary)


if __name__ == "__main__":
    asyncio.run(main())
