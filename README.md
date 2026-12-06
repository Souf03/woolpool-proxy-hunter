# WoolPool Proxy Hunter

Automated GitHub Actions proxy scraper & per-platform health pool for the **WoolPool Detective Tool** (`trace.moe`, `catbox.moe`, `yandex.com/images`).

## How It Works
1. **Runs every 30 minutes** via GitHub Actions (`*/30 * * * *`) + manual `workflow_dispatch`.
2. **Scrapes 11 live proxy feeds** (ProxyScrape, Proxy-List.download, OpenProxyList, Geonode, Free-Proxy-List, SSLProxies, TheSpeedX, clarketm, monosans, ShiftyTR).
3. **Loose 2-stage latency filter:**
   - `<= 2500 ms`: instant pass
   - `2501–5500 ms`: retested a second time before accepting or dropping
   - `> 5500 ms` or dead: rejected
4. **Per-platform health tracking (`tracemoe`, `catbox`, `yandex`):**
   - A proxy banned/blocked on one platform **stays in the pool** for the others.
   - Proxies are only removed once unusable on **all 3 platforms** or completely dead.

## Live Pool Endpoints (Raw GitHub)
- Full structured JSON: `https://raw.githubusercontent.com/Souf03/woolpool-proxy-hunter/main/proxies.json`
- All alive proxies: `https://raw.githubusercontent.com/Souf03/woolpool-proxy-hunter/main/proxies_all.txt`
- `trace.moe` pool: `https://raw.githubusercontent.com/Souf03/woolpool-proxy-hunter/main/proxies_tracemoe.txt`
- `catbox.moe` pool: `https://raw.githubusercontent.com/Souf03/woolpool-proxy-hunter/main/proxies_catbox.txt`
- `yandex` pool: `https://raw.githubusercontent.com/Souf03/woolpool-proxy-hunter/main/proxies_yandex.txt`
