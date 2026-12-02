#!/usr/bin/env python3
"""
NEONPROXY v2 - ultra-fast proxy scraper & checker (HTTP / SOCKS4 / SOCKS5)

    python neonproxy.py

Pipeline (all raw asyncio sockets - no per-proxy HTTP sessions):
  1. SCRAPE   ~40 sources in parallel (raw lists, HTML tables, JSON APIs) + your own files
  2. PROBE    TCP connect + protocol fingerprint in ONE connection (kills ~90% of dead
              proxies in milliseconds and finds mislabeled SOCKS/HTTP proxies)
  3. VERIFY   real request through the proxy: hijack/ad-injection detection, anonymity
              level (elite / anonymous / transparent), clean-TLS HTTPS test, optional
              speed test, optional strict mode (2 independent judges), score 0-100
  4. EXPORT   named files with counts, CSV/JSON, TOP-100, latest/ mirror, history
"""
import sys, subprocess, importlib


def _ensure(mod, pip_name):
    try:
        importlib.import_module(mod)
    except ImportError:
        print(f"Installing {pip_name} ...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", pip_name])


for _m, _p in (("aiohttp", "aiohttp"), ("customtkinter", "customtkinter")):
    _ensure(_m, _p)

import asyncio, csv, json, os, queue, random, re, shutil, socket, ssl, statistics, struct
import threading, time
import tkinter as tk
from collections import Counter
from datetime import datetime
from tkinter import ttk, messagebox, filedialog

import aiohttp
import customtkinter as ctk

# raise open-file limit on Linux/macOS -> more parallel sockets
try:
    import resource
    _s, _h = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (65535 if _h == resource.RLIM_INFINITY else _h, _h))
except Exception:
    pass

APPDIR = os.path.dirname(os.path.abspath(__file__))
SETTINGS_FILE = os.path.join(APPDIR, "neonproxy_settings.json")

# ───────────────────────────── CONSTANTS ─────────────────────────────
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
HDR = {"User-Agent": UA, "Accept": "*/*"}
JUDGES = [("httpbin.org", "/get"), ("httpbingo.org", "/get"), ("postman-echo.com", "/get")]
HTTPS_HOST, HTTPS_PATH = "api.ipify.org", "/?format=json"
SPEED_HOST, SPEED_PATH = "speed.cloudflare.com", "/__down?bytes=250000"
PROXY_HEADERS = {"via", "x-forwarded-for", "forwarded", "x-real-ip", "client-ip",
                 "x-proxy-id", "proxy-connection", "x-forwarded"}
SSL_CTX = ssl.create_default_context()
TLS_OK = hasattr(asyncio.StreamWriter, "start_tls")  # Python 3.11+

DEFAULT_SOURCES = """# format:  type|url      (type: http / socks4 / socks5 / auto)      # = comment
# 'auto' = unknown type, protocol is fingerprinted automatically. Schemes like socks5://ip:port inside lists are honoured.
http|https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt
socks4|https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt
socks5|https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt
http|https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt
socks4|https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt
socks5|https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt
http|https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt
http|https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt
socks4|https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks4.txt
socks5|https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt
socks5|https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt
http|https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt
socks4|https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt
socks5|https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt
http|https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt
socks4|https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4_RAW.txt
socks5|https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt
http|https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http.txt
socks4|https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks4.txt
socks5|https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/socks5.txt
http|https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt
socks4|https://raw.githubusercontent.com/prxchk/proxy-list/main/socks4.txt
socks5|https://raw.githubusercontent.com/prxchk/proxy-list/main/socks5.txt
http|https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt
socks4|https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks4.txt
socks5|https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt
http|https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/http/http.txt
socks4|https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/socks4/socks4.txt
socks5|https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/socks5/socks5.txt
http|https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt
socks4|https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt
socks5|https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt
http|https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt
socks4|https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks4.txt
socks5|https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt
http|https://api.proxyscrape.com/v2/?request=getproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all
socks4|https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks4&timeout=10000&country=all
socks5|https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=10000&country=all
http|https://www.proxy-list.download/api/v1/get?type=http
http|https://www.proxy-list.download/api/v1/get?type=https
socks4|https://www.proxy-list.download/api/v1/get?type=socks4
socks5|https://www.proxy-list.download/api/v1/get?type=socks5
auto|https://free-proxy-list.net/
auto|https://www.sslproxies.org/
auto|https://www.us-proxy.org/
auto|https://www.socks-proxy.net/
auto|https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&sort_by=lastChecked&sort_type=desc
auto|https://proxylist.geonode.com/api/proxy-list?limit=500&page=2&sort_by=lastChecked&sort_type=desc
auto|https://proxylist.geonode.com/api/proxy-list?limit=500&page=3&sort_by=lastChecked&sort_type=desc
"""

_IP = r"(?:\d{1,3}\.){3}\d{1,3}"
RE_LINE = re.compile(rf"(?:\b(socks5h?|socks4a?|https?)://)?(?<![\d.])({_IP}):(\d{{2,5}})(?!\d)", re.I)
RE_TABLE = re.compile(rf"(?<![\d.])({_IP})\s*</td>\s*<td[^>]*>\s*(\d{{2,5}})\b", re.I)
RE_JSON = re.compile(rf'"ip"\s*:\s*"({_IP})"[^{{}}]*?"port"\s*:\s*"?(\d{{2,5}})', re.I)
SCHEME = {"socks5": "socks5", "socks5h": "socks5", "socks4": "socks4", "socks4a": "socks4",
          "http": "http", "https": "http"}


def valid_addr(ip, port):
    o = [int(x) for x in ip.split(".")]
    if max(o) > 255 or o[0] in (0, 10, 127) or o[0] >= 224:
        return False
    if (o[0] == 192 and o[1] == 168) or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 169 and o[1] == 254):
        return False
    return 1 <= int(port) <= 65535


def parse_proxies(text):
    """-> set of (ip, port, hint_or_None)"""
    out = set()
    for scheme, ip, port in RE_LINE.findall(text):
        if valid_addr(ip, port):
            out.add((ip, int(port), SCHEME.get(scheme.lower()) if scheme else None))
    for rx in (RE_TABLE, RE_JSON):
        for ip, port in rx.findall(text):
            if valid_addr(ip, port):
                out.add((ip, int(port), None))
    return out


def parse_sources(text):
    res = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "|" not in line:
            continue
        t, url = line.split("|", 1)
        t = t.strip().lower()
        t = "http" if t == "https" else t
        if t in ("http", "socks4", "socks5", "auto") and url.strip().startswith("http"):
            res.append((t, url.strip()))
    return res


# ───────────────────────── RAW PROXY PROTOCOLS ─────────────────────────
async def tmo(coro, deadline):
    t = deadline - time.monotonic()
    if t <= 0:
        coro.close()
        raise asyncio.TimeoutError()
    return await asyncio.wait_for(coro, t)


def dechunk(b):
    out = b""
    while b:
        i = b.find(b"\r\n")
        if i < 0:
            break
        try:
            n = int(b[:i].split(b";")[0], 16)
        except ValueError:
            break
        if n == 0:
            break
        out += b[i + 2:i + 2 + n]
        b = b[i + 2 + n + 2:]
    return out


async def read_http(r, deadline, max_body=1_000_000):
    buf = b""
    while True:
        chunk = await tmo(r.read(16384), deadline)
        if not chunk:
            break
        buf += chunk
        i = buf.find(b"\r\n\r\n")
        if i >= 0:
            head = buf[:i].decode("latin1").lower()
            body = buf[i + 4:]
            m = re.search(r"content-length:\s*(\d+)", head)
            if m and len(body) >= int(m.group(1)):
                break
            if "transfer-encoding: chunked" in head and body.endswith(b"0\r\n\r\n"):
                break
        if len(buf) > max_body + 65536:
            break
    i = buf.find(b"\r\n\r\n")
    if i < 0:
        raise ValueError("bad http response")
    lines = buf[:i].decode("latin1").split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", lines[0])
    if not m:
        raise ValueError("not http")
    hdrs = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    body = buf[i + 4:]
    if "chunked" in hdrs.get("transfer-encoding", "").lower():
        body = dechunk(body)
    return int(m.group(1)), hdrs, body


async def socks5_tunnel(r, w, host, port, dl):
    w.write(b"\x05\x01\x00")
    await tmo(w.drain(), dl)
    if await tmo(r.readexactly(2), dl) != b"\x05\x00":
        raise ValueError("socks5 auth required/refused")
    h = host.encode()
    w.write(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
    await tmo(w.drain(), dl)
    rep = await tmo(r.readexactly(4), dl)
    if rep[0] != 5 or rep[1] != 0:
        raise ValueError("socks5 connect failed")
    if rep[3] == 1:
        await tmo(r.readexactly(6), dl)
    elif rep[3] == 4:
        await tmo(r.readexactly(18), dl)
    elif rep[3] == 3:
        n = (await tmo(r.readexactly(1), dl))[0]
        await tmo(r.readexactly(n + 2), dl)
    else:
        raise ValueError("socks5 bad atyp")


async def socks4_tunnel(r, w, host_ip, port, dl):
    if not host_ip:
        raise ValueError("socks4 needs target ip")
    w.write(b"\x04\x01" + struct.pack(">H", port) + socket.inet_aton(host_ip) + b"\x00")
    await tmo(w.drain(), dl)
    rep = await tmo(r.readexactly(8), dl)
    if rep[0] != 0 or rep[1] != 0x5A:
        raise ValueError("socks4 refused")


async def http_connect(r, w, host, port, dl):
    w.write(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {UA}\r\n\r\n".encode())
    await tmo(w.drain(), dl)
    buf = b""
    while b"\r\n\r\n" not in buf:
        c = await tmo(r.read(4096), dl)
        if not c:
            raise ValueError("connect closed")
        buf += c
        if len(buf) > 16384:
            raise ValueError("connect header too big")
    if not re.match(rb"HTTP/\d(?:\.\d)? 200", buf):
        raise ValueError("connect refused")


def build_get(host, path, absolute):
    target = f"http://{host}{path}" if absolute else path
    return (f"GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n").encode()


async def proxy_get(proto, ip, port, host, path, timeout, host_ip=None, tls=False):
    """GET host+path through the proxy using raw sockets -> (status, headers, body, ms)."""
    deadline = time.monotonic() + timeout
    t0 = time.perf_counter()
    w = None
    try:
        r, w = await tmo(asyncio.open_connection(ip, port), deadline)
        dport = 443 if tls else 80
        if proto == "socks5":
            await socks5_tunnel(r, w, host, dport, deadline)
        elif proto == "socks4":
            await socks4_tunnel(r, w, host_ip, dport, deadline)
        elif tls:
            await http_connect(r, w, host, dport, deadline)
        if tls:
            if not TLS_OK:  # Python < 3.11: tunnel-only check
                return 200, {}, b'{"ip":"tunnel-only"}', int((time.perf_counter() - t0) * 1000)
            await tmo(w.start_tls(SSL_CTX, server_hostname=host), deadline)
        w.write(build_get(host, path, absolute=(proto == "http" and not tls)))
        await tmo(w.drain(), deadline)
        st, h, body = await read_http(r, deadline)
        return st, h, body, int((time.perf_counter() - t0) * 1000)
    finally:
        if w is not None:
            try:
                w.close()
            except Exception:
                pass


class Config:
    def __init__(self, **kw):
        self.__dict__.update(kw)


# ───────────────────────────── ENGINE ─────────────────────────────
class Engine:
    def __init__(self, cfg, events):
        self.cfg, self.ev = cfg, events
        self.stop_flag = False
        self.running = False
        self.phase = "idle"
        self.t_start = self.t_end = 0.0
        self.unique = self.total = self.done = self.open = self.vdone = self.alive = 0
        self.src_total = self.src_done = 0
        self.by_proto = {"http": 0, "socks4": 0, "socks5": 0}
        self.by_anon = {"elite": 0, "anonymous": 0, "transparent": 0}
        self.https_ok = 0
        self.results = []
        self.judges = {}
        self.hip = {}
        self.real_ip = ""
        self.folder = None
        self.live = None

    def log(self, m):
        self.ev.put(("log", m))

    def start(self):
        self.running = True
        threading.Thread(target=lambda: asyncio.run(self.run()), daemon=True).start()

    def stop(self):
        self.stop_flag = True

    # ---------- main flow ----------
    async def run(self):
        self.t_start = time.time()
        folder = None
        try:
            self.folder = os.path.join(self.cfg.outdir, datetime.now().strftime("%Y-%m-%d_%H-%M-%S"))
            os.makedirs(self.folder, exist_ok=True)
            self.phase = "scrape"
            cands = await self.scrape()
            for ip, port, hint in self.cfg.extra:
                cands.setdefault((ip, port), set()).add(hint or "auto")
            if self.cfg.extra:
                self.log(f"+ {len(self.cfg.extra)} imported proxies")
            if self.cfg.recheck:
                n = 0
                for h in self.load_history():
                    k = (h["ip"], h["port"])
                    if k not in cands:
                        n += 1
                    cands.setdefault(k, set()).add(h["proto"])
                self.log(f"+ history re-check: {n} extra proxies from previous runs")
            self.unique = len(cands)
            if cands and not self.stop_flag:
                self.phase = "check"
                if await self.baseline():
                    self.live = open(os.path.join(self.folder, "live_alive.txt"), "a", encoding="utf-8")
                    await self.pipeline(cands)
                    self.live.close()
                    if self.cfg.country and self.results and not self.stop_flag:
                        await self.geo()
            elif not cands:
                self.log("No candidates to check.")
            self.phase = "save"
            if self.results:
                folder = self.save()
            else:
                self.log("No working proxies found - nothing to save.")
        except Exception as e:
            self.log(f"CRITICAL ERROR: {e!r}")
            if self.results:
                try:
                    folder = self.save()
                except Exception as e2:
                    self.log(f"save failed: {e2!r}")
        finally:
            self.t_end = time.time()
            self.phase = "done"
            self.running = False
            self.ev.put(("done", folder))

    # ---------- scraping ----------
    async def scrape(self):
        cands = {}
        sources = self.cfg.sources
        self.src_total = len(sources)
        if sources:
            self.log(f"Scraping {len(sources)} sources...")
        sem = asyncio.Semaphore(40)
        timeout = aiohttp.ClientTimeout(total=25)
        async with aiohttp.ClientSession(timeout=timeout, headers=HDR) as s:
            async def one(tag, url):
                async with sem:
                    short = url.split("//")[-1][:68]
                    try:
                        if self.stop_flag:
                            return
                        txt = None
                        for attempt in range(2):
                            try:
                                async with s.get(url) as r:
                                    txt = await r.text(errors="ignore")
                                break
                            except Exception:
                                if attempt:
                                    raise
                                await asyncio.sleep(1)
                        found = parse_proxies(txt)
                        for ip, port, scheme in found:
                            cands.setdefault((ip, port), set()).add(scheme or tag)
                        self.log(f"✔ {len(found):>6}  {tag:<6} {short}")
                    except Exception as e:
                        self.log(f"✘ failed  {tag:<6} {short} ({type(e).__name__})")
                    finally:
                        self.src_done += 1
            await asyncio.gather(*(one(t, u) for t, u in sources))
        return cands

    # ---------- baseline: own IP + judge headers + DNS ----------
    async def baseline(self):
        loop = asyncio.get_running_loop()
        timeout = aiohttp.ClientTimeout(total=12)
        async with aiohttp.ClientSession(timeout=timeout, headers=HDR) as s:
            for host, path in JUDGES:
                try:
                    async with s.get(f"http://{host}{path}") as r:
                        d = await r.json(content_type=None)
                    infos = await loop.getaddrinfo(host, 80, family=socket.AF_INET, type=socket.SOCK_STREAM)
                    self.judges[host] = {"host": host, "path": path, "ip": infos[0][4][0],
                                         "base": {k.lower() for k in d.get("headers", {})}}
                    if not self.real_ip and d.get("origin"):
                        self.real_ip = str(d["origin"]).split(",")[0].strip()
                    self.log(f"Judge OK: {host}")
                except Exception as e:
                    self.log(f"Judge unavailable: {host} ({type(e).__name__})")
            if not self.real_ip:
                try:
                    async with s.get("https://api.ipify.org") as r:
                        self.real_ip = (await r.text()).strip()
                except Exception:
                    pass
        for host in (HTTPS_HOST, SPEED_HOST):
            try:
                infos = await loop.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
                self.hip[host] = infos[0][4][0]
            except Exception:
                pass
        if not self.judges:
            self.log("No judge reachable - check your internet connection.")
            return False
        self.log(f"Your real IP: {self.real_ip or 'unknown'} (used for leak detection)")
        return True

    # ---------- stage 1+2 pipeline ----------
    async def probe(self, ip, port):
        """TCP connect + protocol fingerprint on one connection -> (connect_ms, fp)"""
        w = None
        t0 = time.perf_counter()
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), self.cfg.conn_timeout)
            ms = int((time.perf_counter() - t0) * 1000)
            fp = None
            if self.cfg.detect:
                try:
                    w.write(b"\x05\x01\x00\r\n\r\n")
                    await asyncio.wait_for(w.drain(), 1.5)
                    data = await asyncio.wait_for(r.read(16), 2.0)
                    if data[:1] == b"\x05":
                        fp = "socks5"
                    elif data[:5] == b"HTTP/":
                        fp = "http"
                    elif data[:1] == b"\x00" and len(data) >= 2:
                        fp = "socks4"
                except Exception:
                    pass
            return ms, fp
        except Exception:
            return None, None
        finally:
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass

    def order(self, hints, fp):
        sel = self.cfg.protos
        if self.cfg.detect and fp:
            return [fp] if fp in sel else []
        hs = [h for h in ("http", "socks5", "socks4") if h in hints and h in sel]
        if "auto" in hints:  # unknown type: try everything that is enabled
            hs += [p for p in ("socks5", "http", "socks4") if p in sel and p not in hs]
        return hs

    async def pipeline(self, cands):
        items = list(cands.items())
        random.shuffle(items)
        self.total = len(items)
        n1 = max(1, min(self.cfg.conn_workers, len(items)))
        n2 = max(1, self.cfg.threads)
        self.log(f"Probing {self.total} unique proxies | {n1} probe workers, {n2} verify workers, "
                 f"timeout {self.cfg.timeout}s")
        q1, q2 = asyncio.Queue(), asyncio.Queue()
        for it in items:
            q1.put_nowait(it)

        async def stage1():
            while not self.stop_flag:
                try:
                    (ip, port), hints = q1.get_nowait()
                except asyncio.QueueEmpty:
                    return
                ms, fp = await self.probe(ip, port)
                self.done += 1
                if ms is not None:
                    self.open += 1
                    q2.put_nowait((ip, port, hints, ms, fp))

        async def stage2():
            while True:
                item = await q2.get()
                if item is None:
                    return
                if self.stop_flag:
                    continue
                ip, port, hints, ms, fp = item
                res = None
                for proto in self.order(hints, fp):
                    try:
                        res = await self.verify(ip, port, proto, ms)
                    except Exception:
                        res = None
                    if res:
                        break
                self.vdone += 1
                if res:
                    self.alive += 1
                    self.by_proto[res["proto"]] += 1
                    self.by_anon[res["anon"]] += 1
                    if res["https"]:
                        self.https_ok += 1
                    self.results.append(res)
                    self.live.write(f"{res['proto']}://{ip}:{port}\n")
                    self.live.flush()
                    self.ev.put(("alive", res))

        workers = [asyncio.create_task(stage2()) for _ in range(n2)]
        await asyncio.gather(*(stage1() for _ in range(n1)))
        for _ in workers:
            q2.put_nowait(None)
        await asyncio.gather(*workers)
        if self.stop_flag:
            self.log("Stopped by user.")

    def _analyze(self, st, body, J):
        if st != 200:
            return None
        text = body.decode("utf-8", "ignore")
        try:
            d = json.loads(text)
        except Exception:
            return None
        if not isinstance(d, dict) or "headers" not in d or J["host"] not in str(d.get("url", "")):
            return None  # hijacked / injected / junk response
        exit_ip = str(d.get("origin", "")).split(",")[0].strip()
        if self.real_ip and self.real_ip in text:
            return "transparent", exit_ip
        keys = {k.lower() for k in d["headers"]}
        if (keys - J["base"]) & PROXY_HEADERS:
            return "anonymous", exit_ip
        return "elite", exit_ip

    @staticmethod
    def _score(r):
        s = max(0.0, 60 - r["latency"] / 50)
        s += {"elite": 20, "anonymous": 10, "transparent": 0}[r["anon"]]
        if r["https"]:
            s += 10
        if r["speed"]:
            s += min(10, r["speed"] / 100)
        return int(min(100, s))

    async def verify(self, ip, port, proto, conn_ms):
        cfg, T = self.cfg, self.cfg.timeout
        hosts = list(self.judges)
        random.shuffle(hosts)
        J = self.judges[hosts[0]]
        st, _, body, ms = await proxy_get(proto, ip, port, J["host"], J["path"], T, J["ip"])
        info = self._analyze(st, body, J)
        if not info:
            return None
        anon, exit_ip = info
        lat = ms
        if cfg.strict and len(hosts) > 1:
            J2 = self.judges[hosts[1]]
            st2, _, b2, ms2 = await proxy_get(proto, ip, port, J2["host"], J2["path"], T, J2["ip"])
            if not self._analyze(st2, b2, J2):
                return None
            lat = (ms + ms2) // 2
        https = None
        if cfg.https:
            try:
                st3, _, b3, _ = await proxy_get(proto, ip, port, HTTPS_HOST, HTTPS_PATH, T,
                                                self.hip.get(HTTPS_HOST), tls=True)
                https = st3 == 200 and b'"ip"' in b3
            except Exception:
                https = False
        speed = None
        if cfg.speed:
            try:
                st4, _, b4, ms4 = await proxy_get(proto, ip, port, SPEED_HOST, SPEED_PATH, T * 2,
                                                  self.hip.get(SPEED_HOST))
                speed = int(len(b4) / 1024 / (max(ms4, 1) / 1000)) if st4 == 200 and len(b4) > 10000 else 0
            except Exception:
                speed = 0
        res = {"ip": ip, "port": port, "proto": proto, "latency": lat, "connect": conn_ms,
               "anon": anon, "https": https, "speed": speed, "exit_ip": exit_ip, "country": ""}
        res["score"] = self._score(res)
        return res

    # ---------- geo ----------
    async def geo(self):
        self.log("Looking up countries (ip-api.com, 15 requests/min)...")
        items = sorted(self.results, key=lambda r: -r["score"])[:1500]
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout) as s:
            for i in range(0, len(items), 100):
                if self.stop_flag:
                    break
                chunk = items[i:i + 100]
                try:
                    async with s.post("http://ip-api.com/batch?fields=query,country",
                                      json=[r["ip"] for r in chunk]) as r:
                        data = await r.json(content_type=None)
                    m = {d.get("query"): d.get("country", "") for d in data}
                    for r_ in chunk:
                        r_["country"] = m.get(r_["ip"], "")
                except Exception as e:
                    self.log(f"geo error: {type(e).__name__}")
                    break
                if i + 100 < len(items):
                    await asyncio.sleep(4.2)

    # ---------- history ----------
    def _hist_path(self):
        return os.path.join(self.cfg.outdir, "known_good.json")

    def load_history(self):
        try:
            with open(self._hist_path(), encoding="utf-8") as f:
                return [h for h in json.load(f) if h.get("proto") in ("http", "socks4", "socks5")]
        except Exception:
            return []

    def save_history(self, res):
        merged = {(h["ip"], h["port"], h["proto"]): h for h in self.load_history()}
        for r in res:
            merged[(r["ip"], r["port"], r["proto"])] = {"ip": r["ip"], "port": r["port"], "proto": r["proto"]}
        data = list(merged.values())[-20000:]
        with open(self._hist_path(), "w", encoding="utf-8") as f:
            json.dump(data, f)

    # ---------- export ----------
    def save(self):
        res = sorted(self.results, key=lambda r: (-r["score"], r["latency"]))
        d = self.folder
        by_lat = sorted(res, key=lambda r: r["latency"])
        groups = {
            "ALL": res,
            "TOP_100": res[:100],
            "HTTP": [r for r in res if r["proto"] == "http"],
            "SOCKS4": [r for r in res if r["proto"] == "socks4"],
            "SOCKS5": [r for r in res if r["proto"] == "socks5"],
            "HTTPS_OK": [r for r in res if r["https"]],
            "ELITE": [r for r in res if r["anon"] == "elite"],
            "ANONYMOUS": [r for r in res if r["anon"] == "anonymous"],
            "TRANSPARENT": [r for r in res if r["anon"] == "transparent"],
            "FAST_under_1s": [r for r in by_lat if r["latency"] < 1000],
            "FAST_under_300ms": [r for r in by_lat if r["latency"] < 300],
        }
        if self.cfg.speed:
            groups["FASTEST_DOWNLOAD"] = sorted([r for r in res if r["speed"]], key=lambda r: -r["speed"])[:100]
        rows = []
        for name, items in groups.items():
            if not items:
                continue
            fn = f"{name}_{len(items)}.txt"
            with open(os.path.join(d, fn), "w", encoding="utf-8") as f:
                f.write("\n".join(f"{r['ip']}:{r['port']}" for r in items))
            rows.append((name, len(items), fn))
        fn = f"WITH_PROTOCOL_{len(res)}.txt"
        with open(os.path.join(d, fn), "w", encoding="utf-8") as f:
            f.write("\n".join(f"{r['proto']}://{r['ip']}:{r['port']}" for r in res))
        rows.append(("WITH_PROTOCOL", len(res), fn))

        with open(os.path.join(d, "results.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["ip", "port", "type", "latency_ms", "connect_ms", "score", "anonymity",
                        "https", "speed_kbs", "exit_ip", "country"])
            for r in res:
                w.writerow([r["ip"], r["port"], r["proto"], r["latency"], r["connect"], r["score"],
                            r["anon"], r["https"], r["speed"], r["exit_ip"], r["country"]])
        with open(os.path.join(d, "results.json"), "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1, ensure_ascii=False)

        lats = [r["latency"] for r in res]
        dur = int((self.t_end or time.time()) - self.t_start)
        with open(os.path.join(d, "summary.txt"), "w", encoding="utf-8") as f:
            f.write(f"NEONPROXY  {datetime.now():%Y-%m-%d %H:%M:%S}\n")
            f.write(f"Sources: {self.src_total} | Unique proxies: {self.unique} | Open ports: {self.open} | "
                    f"Working: {len(res)} ({100 * len(res) / max(1, self.unique):.2f}%) | Time: {dur}s\n")
            f.write(f"Latency: avg {int(statistics.mean(lats))} ms, median {int(statistics.median(lats))} ms, "
                    f"best {min(lats)} ms\n")
            top = Counter(r["country"] for r in res if r["country"]).most_common(10)
            if top:
                f.write("Top countries: " + ", ".join(f"{c} ({n})" for c, n in top) + "\n")
            f.write(f"\n{'NAME':<18}{'COUNT':>8}   FILE\n" + "-" * 64 + "\n")
            for name, n, fn in rows:
                f.write(f"{name:<18}{n:>8}   {fn}\n")
        try:
            os.remove(os.path.join(d, "live_alive.txt"))
        except OSError:
            pass
        try:
            self.save_history(res)
        except Exception as e:
            self.log(f"history save failed: {e!r}")
        try:
            latest = os.path.join(self.cfg.outdir, "latest")
            shutil.rmtree(latest, ignore_errors=True)
            shutil.copytree(d, latest)
        except Exception:
            pass
        self.log(f"Saved {len(res)} working proxies to: {d}")
        return d


# ───────────────────────────── GUI ─────────────────────────────
BG, SIDE, CARD, BORDER = "#070b15", "#0c1222", "#111a2e", "#1f2a47"
ACCENT, GREEN, RED, PURPLE, YELLOW, PINK = "#00e5ff", "#00ff9d", "#ff4d6d", "#9b6bff", "#ffd166", "#ff7ad9"
TEXT, MUTED = "#e6ecff", "#6f7ea6"
MAX_ROWS = 6000
HIST = 240


def fmt_num(n):
    return f"{n:,}".replace(",", " ")


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        self.title("NEONPROXY ⚡ v2")
        self.geometry("1380x880")
        self.minsize(1180, 740)
        self.configure(fg_color=BG)
        self.events = queue.Queue()
        self.engine = None
        self.last_folder = None
        self.rows_data = []
        self.shown = 0
        self.sort_col, self.sort_rev = "score", True
        self.hist_speed, self.hist_alive = [], []
        self.last_t, self.last_done, self.speed = time.time(), 0, 0.0
        self.user_stopped = False
        self.loop_job, self.next_run = None, 0
        self.extra = set()
        self._build()
        self.load_settings()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(120, self.poll)

    # ---------- UI helpers ----------
    def _sec(self, parent, text):
        ctk.CTkLabel(parent, text=text, font=("Segoe UI", 11, "bold"),
                     text_color=MUTED).pack(anchor="w", padx=20, pady=(14, 2))

    def _sw(self, parent, text, default, color=ACCENT):
        v = ctk.BooleanVar(value=default)
        ctk.CTkSwitch(parent, text=text, variable=v, progress_color=color,
                      text_color=TEXT).pack(anchor="w", padx=20, pady=3)
        return v

    def _slider(self, parent, title, lo, hi, val):
        fr = ctk.CTkFrame(parent, fg_color="transparent")
        fr.pack(fill="x", padx=18, pady=(4, 6))
        top = ctk.CTkFrame(fr, fg_color="transparent")
        top.pack(fill="x")
        ctk.CTkLabel(top, text=title, text_color=TEXT, font=("Segoe UI", 12)).pack(side="left")
        lab = ctk.CTkLabel(top, text=str(val), text_color=ACCENT, font=("Segoe UI", 12, "bold"))
        lab.pack(side="right")
        s = ctk.CTkSlider(fr, from_=lo, to=hi, number_of_steps=hi - lo, progress_color=ACCENT,
                          button_color=ACCENT, button_hover_color="#33edff",
                          command=lambda x: lab.configure(text=str(int(x))))
        s.set(val)
        s.pack(fill="x", pady=(4, 0))
        return s, lab

    def _card(self, parent, title, color, size):
        f = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=14, border_width=1, border_color=BORDER)
        ctk.CTkLabel(f, text=title, font=("Segoe UI", 10, "bold"),
                     text_color=MUTED).pack(anchor="w", padx=14, pady=(8, 0))
        lab = ctk.CTkLabel(f, text="0", font=("Segoe UI", size, "bold"), text_color=color)
        lab.pack(anchor="w", padx=14, pady=(0, 8))
        return f, lab

    # ---------- build ----------
    def _build(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        side = ctk.CTkFrame(self, width=320, fg_color=SIDE, corner_radius=0)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)
        ctk.CTkLabel(side, text="⚡ NEONPROXY", font=("Segoe UI", 28, "bold"),
                     text_color=ACCENT).pack(anchor="w", padx=22, pady=(22, 0))
        ctk.CTkLabel(side, text="probe • verify • score • export", font=("Segoe UI", 12),
                     text_color=MUTED).pack(anchor="w", padx=24, pady=(0, 8))

        btns = ctk.CTkFrame(side, fg_color="transparent")
        btns.pack(side="bottom", fill="x", pady=(4, 16))
        self.btn_start = ctk.CTkButton(btns, text="▶  START", height=46, corner_radius=12,
                                       font=("Segoe UI", 15, "bold"), fg_color=ACCENT,
                                       hover_color="#33edff", text_color="#001018", command=self.start)
        self.btn_start.pack(fill="x", padx=20, pady=(4, 8))
        self.btn_stop = ctk.CTkButton(btns, text="■  STOP (saves what it found)", height=38, corner_radius=12,
                                      fg_color="#2a1520", hover_color="#3d1c2b", text_color=RED,
                                      state="disabled", command=self.stop)
        self.btn_stop.pack(fill="x", padx=20, pady=4)
        ctk.CTkButton(btns, text="📂  Open results folder", height=36, corner_radius=12, fg_color=CARD,
                      hover_color=BORDER, text_color=TEXT, command=self.open_folder
                      ).pack(fill="x", padx=20, pady=4)

        sc = ctk.CTkScrollableFrame(side, fg_color="transparent", scrollbar_button_color=BORDER)
        sc.pack(fill="both", expand=True, padx=2)

        self._sec(sc, "SPEED")
        self.sl_conn, self.lb_conn = self._slider(sc, "Probe workers", 200, 8000, 2000)
        self.sl_threads, self.lb_threads = self._slider(sc, "Verify workers", 50, 2000, 400)
        self.sl_timeout, self.lb_timeout = self._slider(sc, "Timeout (s)", 2, 20, 6)

        self._sec(sc, "PROTOCOLS")
        self.v_http = self._sw(sc, "HTTP", True)
        self.v_s4 = self._sw(sc, "SOCKS4", True)
        self.v_s5 = self._sw(sc, "SOCKS5", True)

        self._sec(sc, "TESTS")
        self.v_https = self._sw(sc, "Clean HTTPS test (TLS verified)", True, PURPLE)
        self.v_strict = self._sw(sc, "Strict mode (2 judges)", False, PURPLE)
        self.v_speed = self._sw(sc, "Download speed test (slower)", False, PURPLE)
        self.v_geo = self._sw(sc, "Country lookup (slower)", False, PURPLE)

        self._sec(sc, "SMART")
        self.v_detect = self._sw(sc, "Auto-detect protocol (fixes mislabeled)", True, GREEN)
        self.v_recheck = self._sw(sc, "Re-check proxies that worked before", True, GREEN)
        self.v_loop = self._sw(sc, "Auto-repeat every N minutes", False, GREEN)
        self.v_loop.trace_add("write", lambda *a: None if self.v_loop.get() else self.cancel_loop())
        fr = ctk.CTkFrame(sc, fg_color="transparent")
        fr.pack(fill="x", padx=20)
        ctk.CTkLabel(fr, text="minutes:", text_color=MUTED).pack(side="left")
        self.e_loop = ctk.CTkEntry(fr, width=60, fg_color=CARD, border_color=BORDER, text_color=TEXT)
        self.e_loop.insert(0, "30")
        self.e_loop.pack(side="left", padx=8)

        self._sec(sc, "OUTPUT FOLDER")
        fr = ctk.CTkFrame(sc, fg_color="transparent")
        fr.pack(fill="x", padx=18)
        self.e_out = ctk.CTkEntry(fr, fg_color=CARD, border_color=BORDER, text_color=TEXT)
        self.e_out.insert(0, os.path.join(APPDIR, "results"))
        self.e_out.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(fr, text="…", width=34, fg_color=CARD, hover_color=BORDER,
                      command=self.browse).pack(side="left", padx=(6, 0))

        main = ctk.CTkFrame(self, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=16, pady=14)
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(4, weight=1)

        self.v = {}
        r1 = ctk.CTkFrame(main, fg_color="transparent")
        r1.grid(row=0, column=0, sticky="ew")
        for i, (k, t, c) in enumerate([("unique", "UNIQUE", ACCENT), ("tested", "PROBED", TEXT),
                                       ("open", "OPEN PORTS", PURPLE), ("alive", "WORKING", GREEN),
                                       ("speed", "PROBES / s", YELLOW), ("time", "TIME", PINK)]):
            r1.grid_columnconfigure(i, weight=1, uniform="a")
            f, lab = self._card(r1, t, c, 24)
            f.grid(row=0, column=i, padx=4, sticky="ew")
            self.v[k] = lab
        r2 = ctk.CTkFrame(main, fg_color="transparent")
        r2.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        for i, (k, t, c) in enumerate([("http", "HTTP", ACCENT), ("socks4", "SOCKS4", PURPLE),
                                       ("socks5", "SOCKS5", PINK), ("https", "HTTPS ✔", GREEN),
                                       ("elite", "ELITE", GREEN), ("anonymous", "ANONYMOUS", YELLOW),
                                       ("transparent", "TRANSPARENT", RED)]):
            r2.grid_columnconfigure(i, weight=1, uniform="b")
            f, lab = self._card(r2, t, c, 17)
            f.grid(row=0, column=i, padx=4, sticky="ew")
            self.v[k] = lab

        cf = ctk.CTkFrame(main, fg_color=CARD, corner_radius=14, border_width=1, border_color=BORDER)
        cf.grid(row=2, column=0, sticky="ew", pady=(10, 0), padx=4)
        self.chart = tk.Canvas(cf, height=86, bg=CARD, highlightthickness=0)
        self.chart.pack(fill="x", padx=6, pady=6)

        pf = ctk.CTkFrame(main, fg_color="transparent")
        pf.grid(row=3, column=0, sticky="ew", pady=(10, 8), padx=4)
        pf.grid_columnconfigure(1, weight=1)
        self.dot = ctk.CTkLabel(pf, text="●", text_color=MUTED, font=("Segoe UI", 16))
        self.dot.grid(row=0, column=0, padx=(0, 8))
        self.pbar = ctk.CTkProgressBar(pf, height=14, corner_radius=8, fg_color=CARD, progress_color=ACCENT)
        self.pbar.set(0)
        self.pbar.grid(row=0, column=1, sticky="ew")
        self.lbl_phase = ctk.CTkLabel(pf, text="Ready.", text_color=MUTED, font=("Segoe UI", 12))
        self.lbl_phase.grid(row=0, column=2, padx=(12, 0))

        tabs = ctk.CTkTabview(main, fg_color=CARD, segmented_button_fg_color=SIDE,
                              segmented_button_selected_color=ACCENT,
                              segmented_button_selected_hover_color="#33edff",
                              segmented_button_unselected_color=SIDE, text_color=TEXT,
                              border_width=1, border_color=BORDER)
        tabs.grid(row=4, column=0, sticky="nsew")
        for n in ("Results", "Sources", "Log"):
            tabs.add(n)
        tabs._segmented_button.configure(text_color="#001018")

        # results tab
        tf = tabs.tab("Results")
        tf.grid_rowconfigure(1, weight=1)
        tf.grid_columnconfigure(0, weight=1)
        fb = ctk.CTkFrame(tf, fg_color="transparent")
        fb.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.e_search = ctk.CTkEntry(fb, placeholder_text="🔎 filter ip / country", width=200,
                                     fg_color=SIDE, border_color=BORDER, text_color=TEXT)
        self.e_search.pack(side="left")
        self.e_search.bind("<KeyRelease>", lambda e: self.refilter())
        om = dict(fg_color=SIDE, button_color=BORDER, button_hover_color="#2a3a66", text_color=TEXT, width=118)
        self.om_type = ctk.CTkOptionMenu(fb, values=["ALL", "HTTP", "SOCKS4", "SOCKS5"],
                                         command=lambda _: self.refilter(), **om)
        self.om_type.pack(side="left", padx=6)
        self.om_anon = ctk.CTkOptionMenu(fb, values=["ALL", "ELITE", "ANONYMOUS", "TRANSPARENT"],
                                         command=lambda _: self.refilter(), **om)
        self.om_anon.pack(side="left")
        self.v_httpsonly = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(fb, text="HTTPS only", variable=self.v_httpsonly, command=self.refilter,
                        text_color=TEXT, fg_color=ACCENT, hover_color="#33edff").pack(side="left", padx=10)
        self.lbl_show = ctk.CTkLabel(fb, text="0 shown", text_color=MUTED)
        self.lbl_show.pack(side="left", padx=6)
        ctk.CTkButton(fb, text="Save visible…", width=110, fg_color=SIDE, hover_color=BORDER,
                      command=self.save_visible).pack(side="right")
        ctk.CTkButton(fb, text="Copy visible", width=110, fg_color=SIDE, hover_color=BORDER,
                      command=lambda: self.copy_text(self.visible_text("ip"))).pack(side="right", padx=6)

        st = ttk.Style()
        st.theme_use("clam")
        st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                     rowheight=24, borderwidth=0, font=("Consolas", 10))
        st.configure("Treeview.Heading", background="#1a2338", foreground=ACCENT,
                     font=("Segoe UI", 10, "bold"), relief="flat")
        st.map("Treeview", background=[("selected", "#22305a")])
        self.cols = ("ip", "port", "type", "ms", "score", "anon", "https", "kbs", "country")
        self.tree = ttk.Treeview(tf, columns=self.cols, show="headings", selectmode="extended")
        for c, w in zip(self.cols, (160, 62, 76, 70, 64, 110, 62, 74, 150)):
            self.tree.heading(c, text=c.upper(), command=lambda c=c: self.sort_by(c))
            self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("fast", foreground=GREEN)
        self.tree.tag_configure("mid", foreground=YELLOW)
        self.tree.tag_configure("slow", foreground="#ff8a9b")
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.grid(row=1, column=0, sticky="nsew")
        sb.grid(row=1, column=1, sticky="ns")
        self.menu = tk.Menu(self, tearoff=0, bg=CARD, fg=TEXT, activebackground=ACCENT,
                            activeforeground="#001018", bd=0)
        self.menu.add_command(label="Copy ip:port", command=lambda: self.copy_text(self.selected_text("ip")))
        self.menu.add_command(label="Copy proto://ip:port", command=lambda: self.copy_text(self.selected_text("url")))
        self.menu.add_command(label="Copy full row", command=lambda: self.copy_text(self.selected_text("row")))
        self.tree.bind("<Button-3>", self.popup)
        self.tree.bind("<Button-2>", self.popup)
        self.tree.bind("<Double-1>", lambda e: self.copy_text(self.selected_text("ip")))

        # sources tab
        sf = tabs.tab("Sources")
        sf.grid_rowconfigure(0, weight=1)
        sf.grid_columnconfigure(0, weight=1)
        self.tb_src = ctk.CTkTextbox(sf, fg_color=SIDE, text_color=TEXT, font=("Consolas", 11), wrap="none")
        self.tb_src.grid(row=0, column=0, sticky="nsew")
        self.tb_src.insert("1.0", DEFAULT_SOURCES)
        bar = ctk.CTkFrame(sf, fg_color="transparent")
        bar.grid(row=1, column=0, sticky="ew", pady=6)
        bk = dict(fg_color=SIDE, hover_color=BORDER, text_color=TEXT)
        ctk.CTkButton(bar, text="Import proxy file…", command=self.import_file, **bk).pack(side="left")
        ctk.CTkButton(bar, text="Paste from clipboard", command=self.import_clip, **bk).pack(side="left", padx=6)
        ctk.CTkButton(bar, text="Clear imported", command=self.clear_extra, **bk).pack(side="left")
        self.lbl_extra = ctk.CTkLabel(bar, text="imported: 0", text_color=MUTED)
        self.lbl_extra.pack(side="left", padx=10)
        ctk.CTkButton(bar, text="Restore default sources", command=self.reset_sources, **bk).pack(side="right")

        # log tab
        lf = tabs.tab("Log")
        lf.grid_rowconfigure(0, weight=1)
        lf.grid_columnconfigure(0, weight=1)
        self.tb_log = ctk.CTkTextbox(lf, fg_color=SIDE, text_color="#9fe8ff", font=("Consolas", 11),
                                     state="disabled")
        self.tb_log.grid(row=0, column=0, sticky="nsew")

    # ---------- settings ----------
    def load_settings(self):
        try:
            with open(SETTINGS_FILE, encoding="utf-8") as f:
                s = json.load(f)
        except Exception:
            return
        try:
            for sl, lb, key in ((self.sl_conn, self.lb_conn, "conn"), (self.sl_threads, self.lb_threads, "threads"),
                                (self.sl_timeout, self.lb_timeout, "timeout")):
                if key in s:
                    sl.set(s[key])
                    lb.configure(text=str(int(s[key])))
            for var, key in ((self.v_http, "http"), (self.v_s4, "s4"), (self.v_s5, "s5"), (self.v_https, "https"),
                             (self.v_strict, "strict"), (self.v_speed, "speed"), (self.v_geo, "geo"),
                             (self.v_detect, "detect"), (self.v_recheck, "recheck"), (self.v_loop, "loop")):
                if key in s:
                    var.set(bool(s[key]))
            if s.get("loop_min"):
                self.e_loop.delete(0, "end")
                self.e_loop.insert(0, str(s["loop_min"]))
            if s.get("outdir"):
                self.e_out.delete(0, "end")
                self.e_out.insert(0, s["outdir"])
            if s.get("sources"):
                self.tb_src.delete("1.0", "end")
                self.tb_src.insert("1.0", s["sources"])
        except Exception:
            pass

    def save_settings(self):
        s = {"conn": int(self.sl_conn.get()), "threads": int(self.sl_threads.get()),
             "timeout": int(self.sl_timeout.get()), "http": self.v_http.get(), "s4": self.v_s4.get(),
             "s5": self.v_s5.get(), "https": self.v_https.get(), "strict": self.v_strict.get(),
             "speed": self.v_speed.get(), "geo": self.v_geo.get(), "detect": self.v_detect.get(),
             "recheck": self.v_recheck.get(), "loop": self.v_loop.get(), "loop_min": self.e_loop.get(),
             "outdir": self.e_out.get(), "sources": self.tb_src.get("1.0", "end")}
        try:
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(s, f, indent=1)
        except Exception:
            pass

    def on_close(self):
        self.save_settings()
        if self.engine and self.engine.running:
            self.engine.stop()
        self.destroy()

    # ---------- actions ----------
    def browse(self):
        d = filedialog.askdirectory()
        if d:
            self.e_out.delete(0, "end")
            self.e_out.insert(0, d)

    def open_folder(self):
        path = self.last_folder or self.e_out.get()
        os.makedirs(path, exist_ok=True)
        if sys.platform.startswith("win"):
            os.startfile(path)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])

    def reset_sources(self):
        self.tb_src.delete("1.0", "end")
        self.tb_src.insert("1.0", DEFAULT_SOURCES)

    def _add_extra(self, text):
        n0 = len(self.extra)
        self.extra |= parse_proxies(text)
        self.lbl_extra.configure(text=f"imported: {fmt_num(len(self.extra))} (+{len(self.extra) - n0})")

    def import_file(self):
        p = filedialog.askopenfilename()
        if p:
            try:
                with open(p, encoding="utf-8", errors="ignore") as f:
                    self._add_extra(f.read())
            except Exception as e:
                messagebox.showerror("NEONPROXY", str(e))

    def import_clip(self):
        try:
            self._add_extra(self.clipboard_get())
        except Exception:
            messagebox.showinfo("NEONPROXY", "Clipboard is empty.")

    def clear_extra(self):
        self.extra.clear()
        self.lbl_extra.configure(text="imported: 0")

    def cancel_loop(self):
        if self.loop_job:
            try:
                self.after_cancel(self.loop_job)
            except Exception:
                pass
        self.loop_job, self.next_run = None, 0

    def start(self):
        if self.engine and self.engine.running:
            return
        self.cancel_loop()
        self.user_stopped = False
        protos = [p for p, v in (("http", self.v_http), ("socks4", self.v_s4), ("socks5", self.v_s5)) if v.get()]
        if not protos:
            messagebox.showwarning("NEONPROXY", "Select at least one protocol.")
            return
        sources = parse_sources(self.tb_src.get("1.0", "end"))
        if not sources and not self.extra:
            messagebox.showwarning("NEONPROXY", "No valid sources and nothing imported.")
            return
        timeout = int(self.sl_timeout.get())
        cfg = Config(threads=int(self.sl_threads.get()), conn_workers=int(self.sl_conn.get()),
                     timeout=timeout, conn_timeout=min(timeout, 5), protos=protos,
                     https=self.v_https.get(), strict=self.v_strict.get(), speed=self.v_speed.get(),
                     country=self.v_geo.get(), detect=self.v_detect.get(), recheck=self.v_recheck.get(),
                     sources=sources, extra=sorted(self.extra, key=str), outdir=self.e_out.get())
        self.save_settings()
        self.tree.delete(*self.tree.get_children())
        self.rows_data.clear()
        self.shown = 0
        self.hist_speed.clear()
        self.hist_alive.clear()
        self.speed, self.last_done, self.last_t = 0.0, 0, time.time()
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.engine = Engine(cfg, self.events)
        self.engine.start()

    def stop(self):
        self.user_stopped = True
        self.cancel_loop()
        if self.engine:
            self.engine.stop()
            self.btn_stop.configure(state="disabled")

    def finished(self, folder):
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.title("NEONPROXY ⚡ v2")
        if folder:
            self.last_folder = folder
        self.bell()
        if self.v_loop.get() and not self.user_stopped:
            try:
                mins = max(1, int(self.e_loop.get()))
            except ValueError:
                mins = 30
            self.next_run = time.time() + mins * 60
            self.loop_job = self.after(mins * 60000, self.start)
            self.log(f"Auto-repeat: next run in {mins} min")

    # ---------- results table ----------
    def matches(self, r):
        t = self.om_type.get()
        if t != "ALL" and r["proto"].upper() != t:
            return False
        a = self.om_anon.get()
        if a != "ALL" and r["anon"].upper() != a:
            return False
        if self.v_httpsonly.get() and not r["https"]:
            return False
        s = self.e_search.get().strip().lower()
        if s and s not in f"{r['ip']}:{r['port']} {r['country']} {r['proto']}".lower():
            return False
        return True

    def insert_row(self, r):
        tag = "fast" if r["latency"] < 1000 else ("mid" if r["latency"] < 3000 else "slow")
        https = "—" if r["https"] is None else ("✔" if r["https"] else "✘")
        kbs = "—" if r["speed"] is None else r["speed"]
        self.tree.insert("", "end", iid=str(r["_i"]), tags=(tag,), values=(
            r["ip"], r["port"], r["proto"].upper(), r["latency"], r["score"], r["anon"], https, kbs, r["country"]))
        self.shown += 1

    def add_row(self, r):
        r = dict(r)
        r["_i"] = len(self.rows_data)
        self.rows_data.append(r)
        if self.shown < MAX_ROWS and self.matches(r):
            self.insert_row(r)

    def sortkey(self, col):
        def num(x):
            return -1 if x is None else x
        return {"ip": lambda r: tuple(int(o) for o in r["ip"].split(".")), "port": lambda r: r["port"],
                "type": lambda r: r["proto"], "ms": lambda r: r["latency"], "score": lambda r: r["score"],
                "anon": lambda r: r["anon"], "https": lambda r: num(r["https"]),
                "kbs": lambda r: num(r["speed"]), "country": lambda r: r["country"]}[col]

    def sort_by(self, col):
        self.sort_rev = not self.sort_rev if col == self.sort_col else (col in ("score", "kbs"))
        self.sort_col = col
        self.refilter()

    def refilter(self):
        self.tree.delete(*self.tree.get_children())
        self.shown = 0
        data = sorted((r for r in self.rows_data if self.matches(r)),
                      key=self.sortkey(self.sort_col), reverse=self.sort_rev)
        for r in data[:MAX_ROWS]:
            self.insert_row(r)

    def fmt(self, r, mode):
        if mode == "ip":
            return f"{r['ip']}:{r['port']}"
        if mode == "url":
            return f"{r['proto']}://{r['ip']}:{r['port']}"
        return (f"{r['proto']}://{r['ip']}:{r['port']}  {r['latency']}ms  score {r['score']}  {r['anon']}  "
                f"https={r['https']}  {r['country']}")

    def selected_text(self, mode):
        return "\n".join(self.fmt(self.rows_data[int(i)], mode) for i in self.tree.selection())

    def visible_text(self, mode):
        return "\n".join(self.fmt(self.rows_data[int(i)], mode) for i in self.tree.get_children())

    def copy_text(self, text):
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)

    def save_visible(self):
        txt = self.visible_text("ip")
        if not txt:
            return
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="proxies.txt")
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(txt)

    def popup(self, e):
        iid = self.tree.identify_row(e.y)
        if iid:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self.menu.tk_popup(e.x_root, e.y_root)

    def log(self, msg):
        self.tb_log.configure(state="normal")
        self.tb_log.insert("end", f"[{datetime.now():%H:%M:%S}] {msg}\n")
        if int(self.tb_log.index("end-1c").split(".")[0]) > 3000:
            self.tb_log.delete("1.0", "500.0")
        self.tb_log.see("end")
        self.tb_log.configure(state="disabled")

    # ---------- refresh loop ----------
    def poll(self):
        try:
            for _ in range(600):
                kind, *a = self.events.get_nowait()
                if kind == "log":
                    self.log(a[0])
                elif kind == "alive":
                    self.add_row(a[0])
                elif kind == "done":
                    self.finished(a[0])
        except queue.Empty:
            pass
        self.refresh_stats()
        self.after(120, self.poll)

    def draw_chart(self):
        c = self.chart
        w, h = c.winfo_width(), c.winfo_height()
        c.delete("all")
        if w < 60:
            return
        for k in (1, 2, 3):
            c.create_line(0, h * k / 4, w, h * k / 4, fill="#172036")

        def plot(data, color, fill):
            n = len(data)
            if n < 2:
                return 0
            mx = max(max(data), 1)
            pts = []
            for i, v in enumerate(data):
                pts += [1 + i * (w - 2) / (n - 1), h - 6 - (v / mx) * (h - 24)]
            c.create_polygon([1, h] + pts + [w - 1, h], fill=fill, outline="")
            c.create_line(pts, fill=color, width=2, smooth=True)
            return mx
        m2 = plot(self.hist_alive, GREEN, "#0a2c25")
        m1 = plot(self.hist_speed, ACCENT, "#0b2a38")
        c.create_text(10, 10, anchor="w", text=f"probes/s  peak {int(m1)}", fill=ACCENT, font=("Segoe UI", 9, "bold"))
        c.create_text(w - 10, 10, anchor="e", text=f"working  {int(m2)}", fill=GREEN, font=("Segoe UI", 9, "bold"))

    def refresh_stats(self):
        e = self.engine
        now = time.time()
        if self.next_run and not (e and e.running):
            self.lbl_phase.configure(text=f"Next auto-run in {max(0, int(self.next_run - now)) // 60:02d}:"
                                          f"{max(0, int(self.next_run - now)) % 60:02d}")
        if not e:
            return
        if now - self.last_t >= 1:
            self.speed = (e.done - self.last_done) / (now - self.last_t)
            self.last_done, self.last_t = e.done, now
            self.hist_speed.append(self.speed)
            self.hist_alive.append(e.alive)
            del self.hist_speed[:-HIST], self.hist_alive[:-HIST]
            self.draw_chart()
        v = self.v
        v["unique"].configure(text=fmt_num(e.unique))
        v["tested"].configure(text=f"{fmt_num(e.done)} / {fmt_num(e.total)}")
        v["open"].configure(text=fmt_num(e.open))
        v["alive"].configure(text=fmt_num(e.alive))
        v["speed"].configure(text=fmt_num(int(self.speed)))
        el = int((e.t_end or now) - e.t_start) if e.t_start else 0
        v["time"].configure(text=f"{el // 60:02d}:{el % 60:02d}")
        for k in ("http", "socks4", "socks5"):
            v[k].configure(text=str(e.by_proto[k]))
        for k in ("elite", "anonymous", "transparent"):
            v[k].configure(text=str(e.by_anon[k]))
        v["https"].configure(text=str(e.https_ok))
        if e.running:
            self.dot.configure(text_color=ACCENT if int(now * 2) % 2 else GREEN)
        else:
            self.dot.configure(text_color=MUTED)
        if e.phase == "scrape":
            self.pbar.set(e.src_done / e.src_total if e.src_total else 0)
            self.lbl_phase.configure(text=f"Scraping sources {e.src_done}/{e.src_total}")
        elif e.phase == "check":
            frac = e.done / e.total if e.total else 0
            self.pbar.set(frac)
            self.lbl_phase.configure(text=f"Probing {frac * 100:.1f}%  •  verify queue {e.open - e.vdone}")
            self.title(f"NEONPROXY ⚡ {frac * 100:.0f}% • {e.alive} working")
        elif e.phase == "save":
            self.lbl_phase.configure(text="Saving...")
        elif e.phase == "done" and not self.next_run:
            self.pbar.set(1 if e.total and e.done >= e.total else self.pbar.get())
            self.lbl_phase.configure(text=f"Done ✔  {e.alive} working proxies")


if __name__ == "__main__":
    App().mainloop()
