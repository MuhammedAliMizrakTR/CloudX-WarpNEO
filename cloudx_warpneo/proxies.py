"""Orta-vekil (middle proxy) kaynaklari ve UDP aktarim testi.

WARP'in cikis ulkesi, trafik Cloudflare agina *girdigi* nokta tarafindan
belirlenir. Bir ulkeye cikis yapmak istiyorsak, WireGuard UDP paketlerini
o ulkedeki bir vekil uzerinden WARP uc noktasina iletmemiz gerekir. Bunun
icin vekilin:

1. SOCKS5 CONNECT yapabilmesi (kayit/trace icin),
2. UDP ASSOCIATE ile UDP aktarimi yapabilmesi (WireGuard paketleri icin)

gerekir. Bu modul ucretsiz SOCKS5 listelerini ceker, vekillerin ulkesini
Cloudflare trace uzerinden belirler ve UDP aktarimini 1.1.1.1 DNS ile test
eder.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import struct
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

from .api import parse_proxy
from .geo import COUNTRIES, normalize_country

# Halka acik SOCKS5 listeleri (metin formatinda ip:port satirlari).
PROXY_SOURCES: List[str] = [
    "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5.txt",
]

TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
DNS_TEST_HOST, DNS_TEST_PORT = "1.1.1.1", 53


@dataclass
class ProxyEntry:
    host: str
    port: int
    source: str = ""
    country: str = ""
    tcp_ok: bool = False
    udp_ok: bool = False
    rtt_ms: float = 0.0
    error: str = ""

    @property
    def url(self) -> str:
        return "socks5://%s:%d" % (self.host, self.port)

    def label(self) -> str:
        code, name, known = normalize_country(self.country)
        geo = "%s %s" % (code, name) if code else "??"
        flags = []
        if self.tcp_ok:
            flags.append("tcp")
        if self.udp_ok:
            flags.append("udp")
        return "%-22s %-22s %-8s %6.1fms %s" % (
            self.url, geo, "/".join(flags) or "-", self.rtt_ms,
            self.error or "")


# --------------------------------------------------------------------------
# Liste cekme / ayristirma
# --------------------------------------------------------------------------

def parse_proxy_line(line: str, source: str = "") -> Optional[ProxyEntry]:
    """``ip:port`` / ``ip:port@user:pass`` / ``socks5://ip:port`` satirini coz."""
    text = (line or "").strip()
    if not text or text.startswith("#"):
        return None
    if "@" in text:  # kimlik dogrulamali vekilleri bu arac desteklemez
        return None
    try:
        parsed = urllib.parse.urlsplit(text if "://" in text else "socks5://" + text)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not host or not port or not (0 < port < 65536):
        return None
    return ProxyEntry(host=host, port=port, source=source)


def fetch_proxy_list(url: str, timeout: float = 15.0) -> List[ProxyEntry]:
    """Tek SOCKS5 listesini indir."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        return []
    conn = http.client.HTTPSConnection(
        parsed.hostname, parsed.port or 443, timeout=timeout,
        context=ssl.create_default_context())
    entries: List[ProxyEntry] = []
    try:
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn.request("GET", path, headers={"User-Agent": "CloudX-WarpNEO"})
        response = conn.getresponse()
        if response.status != 200:
            return []
        body = response.read().decode("utf-8", "replace")
    except Exception:
        return []
    finally:
        conn.close()
    for line in body.splitlines():
        entry = parse_proxy_line(line, source=url)
        if entry:
            entries.append(entry)
    return entries


def fetch_proxies(urls: Optional[Sequence[str]] = None,
                  timeout: float = 15.0) -> List[ProxyEntry]:
    """Tum listeleri cek ve tekrarlari at."""
    seen = set()
    out: List[ProxyEntry] = []
    for url in (urls or PROXY_SOURCES):
        for entry in fetch_proxy_list(url, timeout=timeout):
            key = (entry.host, entry.port)
            if key not in seen:
                seen.add(key)
                out.append(entry)
    return out


# --------------------------------------------------------------------------
# Vekil uzerinden trace (ulke tespiti)
# --------------------------------------------------------------------------

def proxy_trace(entry: ProxyEntry, timeout: float = 8.0,
                url: str = TRACE_URL) -> Dict[str, str]:
    """Vekil uzerinden Cloudflare trace cek -> ip/loc/colo bilgisi."""
    from .api import _http_connect_socket, _socks5_socket, USER_AGENT
    parsed = urllib.parse.urlsplit(url)
    try:
        proxy = parse_proxy(entry.url)
        if proxy["kind"] == "socks5":
            raw = _socks5_socket(proxy, parsed.hostname, parsed.port or 443,
                                 timeout)
        else:
            raw = _http_connect_socket(proxy, parsed.hostname,
                                       parsed.port or 443, timeout)
    except Exception:
        return {}
    try:
        tls = ssl.create_default_context().wrap_socket(
            raw, server_hostname=parsed.hostname)
        conn = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 443, timeout=timeout)
        conn.sock = tls
        conn.request("GET", parsed.path or "/",
                     headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        response = conn.getresponse()
        body = response.read().decode("utf-8", "replace")
        if response.status != 200:
            return {}
        out = {}
        for line in body.splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                out[key.strip()] = value.strip()
        return out
    except Exception:
        return {}
    finally:
        try:
            raw.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# SOCKS5 UDP ASSOCIATE ile UDP aktarim testi
# --------------------------------------------------------------------------

def _socks5_udp_associate(proxy: Dict, timeout: float):
    """SOCKS5 UDP ASSOCIATE: (kontrol soketi, relay adresi) dondurur."""
    sock = socket.create_connection((proxy["host"], proxy["port"]), timeout)
    sock.settimeout(timeout)
    user, pw = proxy["username"], proxy["password"]
    if user:
        sock.sendall(b"\x05\x01\x02")
        if sock.recv(2)[1] != 2:
            sock.close()
            raise OSError("SOCKS5 auth yok")
        sock.sendall(b"\x01" + bytes([len(user)]) + user.encode() +
                     bytes([len(pw)]) + pw.encode())
        if sock.recv(2)[1] != 0:
            sock.close()
            raise OSError("SOCKS5 auth basarisiz")
    else:
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2)[1] != 0:
            sock.close()
            raise OSError("SOCKS5 no-auth yok")

    # DST.ADDR 0.0.0.0:0 -> sunucu bize relay adresini soyler
    sock.sendall(b"\x05\x03\x00\x01" + bytes(4) + struct.pack(">H", 0))
    head = _recv(sock, 4)
    if not head or head[1] != 0:
        sock.close()
        raise OSError("UDP ASSOCIATE reddedildi (reply=%s)"
                      % (head[1] if head else "yok"))
    atyp = head[3]
    if atyp == 1:
        relay_ip = socket.inet_ntop(socket.AF_INET, _recv(sock, 4))
    elif atyp == 4:
        relay_ip = socket.inet_ntop(socket.AF_INET6, _recv(sock, 16))
    elif atyp == 3:
        length = _recv(sock, 1)[0]
        relay_ip = _recv(sock, length).decode("latin-1")
    else:
        relay_ip = "0.0.0.0"
    relay_port = struct.unpack(">H", _recv(sock, 2))[0]
    return sock, (relay_ip, relay_port)


def _recv(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _dns_query(name: str, txid: Optional[int] = None) -> bytes:
    """Basit A kaydi DNS sorgusu (UDP aktarim testi icin)."""
    import os
    txid = txid if txid is not None else int.from_bytes(os.urandom(2), "big")
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode()
                     for p in name.split(".") if p) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def check_udp_relay(entry: ProxyEntry, timeout: float = 6.0) -> bool:
    """Vekilin UDP aktarimi yapip yapamadigini DNS ile test et."""
    try:
        proxy = parse_proxy(entry.url)
    except Exception:
        return False
    control = None
    udp = None
    try:
        control, relay = _socks5_udp_associate(proxy, timeout)
        family = socket.AF_INET
        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.settimeout(timeout)
        query = _dns_query("one.one.one.one")
        packet = (b"\x00\x00\x00\x01" + _encode_addr(DNS_TEST_HOST)
                  + struct.pack(">H", DNS_TEST_PORT) + query)
        udp.sendto(packet, relay)
        data, _ = udp.recvfrom(2048)
        if len(data) < 12:
            return False
        # SOCKS5 UDP basligini at (10..22 bayt), DNS yanitinda soru sayisi>0
        if data[2:4] != b"\x00\x00":
            return False
        return len(data) > 12
    except Exception:
        return False
    finally:
        for sock in (udp, control):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


def _encode_addr(host: str) -> bytes:
    try:
        return socket.inet_aton(host)
    except OSError:
        raise


# --------------------------------------------------------------------------
# Kesif (discovery)
# --------------------------------------------------------------------------

def discover(country: str = "", limit: int = 20, sources: Optional[Sequence[str]] = None,
             timeout: float = 8.0, concurrency: int = 24,
             require_udp: bool = True, progress=None) -> List[ProxyEntry]:
    """Vekilleri tara; istenen ulkedeki ve UDP aktarimi yapabilenleri dondur.

    Akis: liste cek -> (paralel) ulke tespiti -> ulke filtresi ->
    UDP aktarim testi -> hiza gore sirala.
    """
    wanted, wanted_name, known = normalize_country(country)
    if wanted and not known:
        raise ValueError("bilinmeyen ulke kodu: %s" % country)

    entries = fetch_proxies(sources, timeout=timeout)
    if not entries:
        return []
    if progress:
        progress("%d vekil adayi bulundu, ulkeler belirleniyor..." % len(entries))

    # 1) ulke tespiti (TCP + trace)
    candidates: List[ProxyEntry] = []
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(proxy_trace, e, timeout): e for e in entries}
        for future in as_completed(futures):
            entry = futures[future]
            try:
                trace = future.result()
            except Exception:
                trace = {}
            if not trace:
                continue
            entry.tcp_ok = True
            entry.country = (trace.get("loc") or "").upper()
            candidates.append(entry)

    if progress:
        progress("%d vekil TCP ile erisilebilir" % len(candidates))
    if wanted:
        candidates = [e for e in candidates if e.country == wanted]
    if not candidates:
        return []

    # 2) UDP aktarim testi
    survivors: List[ProxyEntry] = []
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(check_udp_relay, e, timeout): e for e in candidates}
        for future in as_completed(futures):
            entry = futures[future]
            try:
                entry.udp_ok = bool(future.result())
            except Exception:
                entry.udp_ok = False
            if entry.udp_ok or not require_udp:
                survivors.append(entry)

    survivors.sort(key=lambda e: (not e.udp_ok, e.rtt_ms))
    if progress:
        progress("%d vekil UDP aktarimi yapabiliyor" % len(survivors))
    return survivors[:limit]


def countries_of(entries: Iterable[ProxyEntry]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for entry in entries:
        if entry.country:
            counts[entry.country] = counts.get(entry.country, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def country_name(code: str) -> str:
    return COUNTRIES.get((code or "").upper(), "")
