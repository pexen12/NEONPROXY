<div align="center">

# ⚡ NEONPROXY

**Scrape. Probe. Verify. Score. Export.**
The proxy checker that doesn't waste your time.

![Python](https://img.shields.io/badge/python-3.9%2B-00e5ff?style=for-the-badge&logo=python&logoColor=white)
![asyncio](https://img.shields.io/badge/engine-raw%20sockets-9b6bff?style=for-the-badge)
![Platform](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-00ff9d?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-ffd166?style=for-the-badge)

<!-- ![screenshot](docs/screenshot.png) -->

</div>

---

## Why NEONPROXY?

Free proxy lists are 95% garbage. NEONPROXY throws the garbage out **fast** and tells you exactly how good the rest is.

- ⚡ **Raw-socket engine:** speaks HTTP, SOCKS4 and SOCKS5 directly over `asyncio`, with up to 8000 parallel probes.
- 🧠 **Fixes mislabeled proxies:** fingerprints the real protocol, so a SOCKS5 listed as HTTP still counts.
- 🕵️ **Real verification:** detects hijacked responses and classifies **elite / anonymous / transparent**.
- 🔒 **Clean HTTPS test:** a TLS-verified handshake through the proxy (full check on Python 3.11+).
- 🏆 **Scores every proxy 0–100** from latency, anonymity, HTTPS and speed.
- 🎨 **Neon GUI:** live stats, chart, filters, sortable table, one-click copy.

## Quick start

```bash
git clone https://github.com/YOUR_USERNAME/neonproxy.git
cd neonproxy
python neonproxy.py
```

Dependencies (`aiohttp`, `customtkinter`) install themselves. On Linux you also need `python3-tk`. Press **START**, and that's it.

## How it works

```
40+ sources  →  dedupe  →  ⚡ probe (connect + fingerprint)  →  🔬 verify  →  🏆 score  →  💾 export
                              kills dead proxies in ms          real request     0–100       named files
```

## What you get

Every run writes a folder with files named by **type and count**:

```
results/2026-12-02_20-45-04/
├── ALL_412.txt            ├── ELITE_90.txt
├── TOP_100_100.txt        ├── HTTPS_OK_301.txt
├── HTTP_233.txt           ├── FAST_under_1s_57.txt
├── SOCKS4_61.txt          ├── WITH_PROTOCOL_412.txt
├── SOCKS5_118.txt         ├── results.csv · results.json
└── summary.txt            └── (+ results/latest/ always mirrors the newest run)
```

*Example names and numbers. Yours depend on the run.*

## Extras

Custom sources and file import · strict mode (2 judges) · speed test · country lookup · re-check of previously good proxies · auto-repeat every N minutes · settings saved between runs.

## Tips

- Free lists usually give a few percent working proxies. That's normal.
- Timeouts everywhere? Lower *Probe workers* to 500–1000.
- Only open `ip:port` proxies are supported (no authentication).

## ⚠️ Disclaimer

Use it only with proxies you're allowed to use, and respect the terms of the sources and services involved. No responsibility for misuse.

## 📜 License

MIT. Add a `LICENSE` file to the repo root.

<div align="center">

**Saved you time? Drop a ⭐**

</div>
