"""WARP uc nokta (endpoint) envanteri ve gercek UDP tarayicisi.

Tarayici nasil calisir?
-----------------------
Cloudflare'in WARP uc noktalari yalnizce *kayitli* acik anahtarlarin el
sikismasini yanitlar. Bu yuzden "ping" atmak ise yaramaz; gecerli bir
WireGuard handshake initiation uretip yanit bekleriz:

* Yanit tipi 2 (handshake response) -> uc nokta canli ve bizim cihazimiz
  kabul ediliyor. En iyi sonuc.
* Yanit tipi 3 (cookie reply) -> uc nokta canli, sunucu su anda yuklu.
  Yine de kullanilabilir.
* Yanit yok / ICMP -> uc nokta engelli, UDP 2408 kapatilmis veya anycast
  yolu kapali.

Bu sayede sansurlu bir agda hangi WARP IP/port kombinasyonunun acik
oldugunu gercekten olcuyoruz (scriptleme degil, protokol duzeyinde).
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from .wireguard import build_handshake_initiation, parse_wg_message

# Tuketici WARP uc noktalarina ait bilinen anycast bloklari
WARP_IPV4_BLOCKS = ("162.159.192.0/28", "162.159.193.0/28")
WARP_IPV6_HOSTS = (
    "[2606:4700:d0::a29f:17]",
    "[2606:4700:d0::a29f:897]",
    "[2606:4700:d0::a29f:8a5]",
)
# MASQUE / WebSocket tüneli icin kullanilan host
ENGAGE_HOST = "engage.cloudflareclient.com"

DEFAULT_PORTS = (2408,)


def _expand_cidr(cidr: str, limit: int = 16) -> List[str]:
    """Kucuk CIDR'u IP listesine cevir (stdlib ipaddress)."""
    import ipaddress
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
    return [str(h) for h in hosts[:limit]]


def default_scan_targets(ports: Sequence[int] = DEFAULT_PORTS,
                         include_engage: bool = True) -> List[str]:
    """Bilinen WARP uc noktalarindan 'host:port' aday listesi uret."""
    targets: List[str] = []
    for block in WARP_IPV4_BLOCKS:
        for ip in _expand_cidr(block):
            for port in ports:
                targets.append("%s:%d" % (ip, port))
    for host in WARP_IPV6_HOSTS:
        for port in ports:
            targets.append("%s:%d" % (host, port))
    if include_engage:
        for port in ports:
            targets.append("%s:%d" % (ENGAGE_HOST, port))
    return list(dict.fromkeys(targets))


@dataclass
class ScanResult:
    host: str
    port: int
    reachable: bool = False
    rtt_ms: float = 0.0
    kind: str = ""            # handshake_response / cookie_reply / transport
    error: str = ""
    raw_type: int = 0

    @property
    def target(self) -> str:
        host = self.host if ":" not in self.host else "[%s]" % self.host
        return "%s:%d" % (host, self.port)

    def quality(self) -> str:
        if not self.reachable:
            return "kapali/engelli"
        if self.kind == "handshake_response":
            return "mukemmel (tam el sikisma)"
        if self.kind == "cookie_reply":
            return "iyi (sunucu yuklu)"
        return "kismi"


def _resolve(host: str, port: int):
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_UDP)
    except OSError as exc:
        raise OSError("DNS cozumleme basarisiz: %s (%s)" % (host, exc))
    if not infos:
        raise OSError("DNS cozumleme sonucu bos: %s" % host)
    return infos[0][0], infos[0][4]


def probe(target: str, private_key: str, peer_public_key: str,
          timeout: float = 2.0, sender_index: Optional[int] = None,
          payload: Optional[bytes] = None) -> ScanResult:
    """Tek hedefe WireGuard handshake initiation gonder, yanit bekle."""
    host, port = _split_target(target)
    try:
        family, sockaddr = _resolve(host, port)
    except OSError as exc:
        return ScanResult(host=host, port=port, error=str(exc))

    message = payload or build_handshake_initiation(
        private_key, peer_public_key, sender_index=sender_index)

    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.perf_counter()
    try:
        sock.sendto(message, sockaddr)
        data, _addr = sock.recvfrom(2048)
    except socket.timeout:
        return ScanResult(host=host, port=port,
                          error="zaman asimi (%.1fs)" % timeout)
    except OSError as exc:
        return ScanResult(host=host, port=port, error=str(exc))
    finally:
        sock.close()

    rtt = (time.perf_counter() - started) * 1000.0
    info = parse_wg_message(data)
    return ScanResult(
        host=host, port=port,
        reachable=bool(info.get("kind") in ("handshake_response", "cookie_reply")),
        rtt_ms=round(rtt, 2),
        kind=info.get("kind", ""),
        raw_type=info.get("type", 0),
        error="" if info.get("kind") in ("handshake_response", "cookie_reply")
        else "beklenmeyen yanit (tip=%s, %d bayt)" % (info.get("kind"), info.get("size", 0)),
    )


def _split_target(target: str):
    text = (target or "").strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port or 2408)
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        try:
            return host, int(port)
        except ValueError:
            return text, 2408
    return text, 2408


def scan(targets: Iterable[str], private_key: str, peer_public_key: str,
         timeout: float = 2.0, concurrency: int = 16,
         on_result: Optional[Callable[[ScanResult], None]] = None,
         stop_on_success: int = 0) -> List[ScanResult]:
    """Coklu hedefi paralel tara; sonuclari RTT sirasina gore dondur."""
    target_list = [t for t in targets if t]
    if not target_list:
        return []
    results: List[ScanResult] = []
    workers = max(1, min(concurrency, len(target_list)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(probe, target, private_key, peer_public_key, timeout):
            target for target in target_list
        }
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:  # pragma: no cover - savunmasi
                result = ScanResult(host=futures[future], port=0, error=str(exc))
            results.append(result)
            if on_result:
                on_result(result)
            if stop_on_success and result.reachable:
                for pending in futures:
                    pending.cancel()
                break
    results.sort(key=lambda r: (not r.reachable, r.rtt_ms or 9e9))
    return results


def summarize(results: Sequence[ScanResult]) -> Dict[str, int]:
    ok = [r for r in results if r.reachable]
    return {
        "total": len(results),
        "reachable": len(ok),
        "best_rtt_ms": round(min((r.rtt_ms for r in ok), default=0.0), 2),
    }


def pick_endpoint(results: Sequence[ScanResult]) -> Optional[ScanResult]:
    """En dusuk gecikmeli, tam el sikisma yanit veren uc noktayi sec."""
    best = None
    for result in results:
        if not result.reachable:
            continue
        if best is None:
            best = result
            continue
        # tam yanit > cookie reply; sonra RTT
        rank = (0 if result.kind == "handshake_response" else 1, result.rtt_ms)
        best_rank = (0 if best.kind == "handshake_response" else 1, best.rtt_ms)
        if rank < best_rank:
            best = result
    return best
