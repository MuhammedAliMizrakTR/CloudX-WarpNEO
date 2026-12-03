"""Cloudflare WARP tuketici (consumer) API istemcisi.

Hesapsiz kayit
--------------
Cloudflare'in tuketici WARP API'si (``api.cloudflareclient.com``) bir
*cihaz* kaydeder; e-posta, sifre, Zero Trust aboneligi gerektirmez. Kayit
govdesi yalnizca kendi urettigimiz Curve25519 acik anahtarimizi ve cihaz
meta verisini tasir; donuste WireGuard adresleri + uc nokta + bir device
token doner.

Referans: wgcf (MIT) / 1.1.1.1 Android uygulamasinin ag davranisi.

Sansur notlari
--------------
* ``api_ip`` ile API'yi IP'ye sabitleyebilirsiniz (DNS zehirlenmesine
  karsi). SNI dogru hostname olarak korunur.
* ``proxy`` ile kaydi calisan bir SOCKS5/HTTP-CONNECT vekili uzerinden
  yapabilirsiniz (API engelliyse once kayit, sonra dogrudan baglanma).
* Yanitlarda Cloudflare kenar (edge) hatalari cozulurek insan okunur
  ipuclarina donusturulur.
"""

from __future__ import annotations

import base64
import datetime as _dt
import http.client
import json
import socket
import ssl
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .wireguard import WARP_PEER_PUBLIC_KEY, parse_endpoint, valid_public_key

# --- API sabitleri ----------------------------------------------------------
API_HOST = "api.cloudflareclient.com"
API_PORT = 443
API_VERSION = "v0a5641"
CLIENT_VERSION = "a-6.38.9-5641"
USER_AGENT = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENT,
    "CF-Client-Version": CLIENT_VERSION,
    "Accept": "application/json",
    "Connection": "Keep-Alive",
    "Content-Type": "application/json; charset=UTF-8",
}

# WARP tuketici API'sinin bilinen IP'leri. DNS cozumu basarisiz/zehirlenmis
# olursa bunlar denenir (1.1.1.1 uygulamasinin sabit listesine benzer).
FALLBACK_API_IPS = [
    "104.19.236.24",
    "104.19.237.24",
    "162.159.137.105",
    "162.159.138.105",
]

TRACE_HOSTS = [
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://cloudflare.com/cdn-cgi/trace",
    "https://1.1.1.1/cdn-cgi/trace",
]

# Bilinen hata metinleri -> ipucu
_ERROR_HINTS = [
    ("network access not allowed",
     "Cloudflare kenari bu istegi reddetti. En yaygin neden: istegi bir "
     "Cloudflare Worker icinden yapmak. Worker'lar Cloudflare'in kendi "
     "agindaki hedeflere (api.cloudflareclient.com, WARP uc noktalari) "
     "fetch() yapamaz. Kaydi dogrudan ya da normal bir SOCKS5 vekili "
     "uzerinden yapin."),
    ("access denied",
     "Erisim reddedildi. IP/ASN veya bolge bazli bir WAF kurali ya da "
     "TLS parmak izi uyusmazligi olabilir. Baska bir agdan veya "
     "calisan bir vekil uzerinden deneyin."),
    ("invalid client version",
     "CF-Client-Version degeri API tarafindan kabul edilmedi. "
     "cloudx api-version/CF-Client-Version degerini guncelleyin."),
    ("not authorized",
     "Device token gecersiz. Profili yeniden kayit edin."),
]


class WarpApiError(Exception):
    """Cloudflare WARP API hatasi (insan okunur ipucuyla)."""

    def __init__(self, message: str, status: int = 0, body: str = "",
                 hint: str = "", url: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body
        self.hint = hint
        self.url = url

    def __str__(self) -> str:
        out = self.args[0] if self.args else ""
        if self.status:
            out = "HTTP %s: %s" % (self.status, out)
        if self.body:
            out += " | govde: %s" % _short(self.body, 240)
        if self.hint:
            out += "\n  ipucu: " + self.hint
        return out


def _short(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def _hint_for(body: str) -> str:
    low = body.lower()
    for needle, hint in _ERROR_HINTS:
        if needle in low:
            return hint
    return ""


# --------------------------------------------------------------------------
# Veri modelleri
# --------------------------------------------------------------------------

@dataclass
class Endpoint:
    host: str = ""
    v4: str = ""
    v6: str = ""
    ports: List[int] = field(default_factory=list)

    def candidates(self) -> List[str]:
        """Bu uc noktadan uretilebilecek 'host:port' adaylari."""
        out: List[str] = []
        hosts = [h for h in (self.host, self.v4, self.v6) if h]
        ports = self.ports or [2408]
        for h in hosts:
            for p in ports:
                if ":" in h and not h.startswith("["):
                    out.append("[%s]:%d" % (h, p))
                else:
                    out.append("%s:%d" % (h, p))
        # tekrarlari at, sirayi koru
        return list(dict.fromkeys(out))

    @property
    def primary(self) -> Tuple[str, int]:
        host = self.host or self.v4 or self.v6 or "162.159.192.1"
        port = (self.ports or [2408])[0]
        return parse_endpoint(host, port)


@dataclass
class WarpDeviceConfig:
    addresses_v4: List[str] = field(default_factory=list)
    addresses_v6: List[str] = field(default_factory=list)
    peers: List[Dict] = field(default_factory=list)
    services: Dict = field(default_factory=dict)
    client_id: str = ""

    def peer_public_key(self) -> str:
        for peer in self.peers:
            pk = peer.get("public_key")
            if pk and valid_public_key(pk):
                return pk
        return WARP_PEER_PUBLIC_KEY

    def endpoints(self) -> List[Endpoint]:
        out = []
        for peer in self.peers:
            ep = peer.get("endpoint") or {}
            out.append(Endpoint(
                host=ep.get("host", "") or "",
                v4=ep.get("v4", "") or "",
                v6=ep.get("v6", "") or "",
                ports=[int(p) for p in (ep.get("ports") or [])],
            ))
        return out


@dataclass
class Registration:
    device_id: str
    token: str
    public_key: str
    config: Optional[WarpDeviceConfig] = None
    account: Dict = field(default_factory=dict)
    license_key: str = ""
    warp_plus: bool = False

    @property
    def is_warp_plus(self) -> bool:
        return bool(self.warp_plus)


# --------------------------------------------------------------------------
# Ag katmani: IP sabitleme + SNI + SOCKS5 / HTTP-CONNECT vekil
# --------------------------------------------------------------------------

def parse_proxy(url: str) -> Dict:
    """``socks5://user:pass@host:port`` / ``http://host:port`` -> sozluk."""
    url = url.strip()
    if "://" not in url:
        url = "socks5://" + url
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        kind = "socks5"
    elif scheme in ("http", "https", "connect"):
        kind = "http"
    else:
        raise ValueError("desteklenmeyen vekil turu: %s (socks5:// veya "
                         "http:// kullanin)" % scheme)
    host = parsed.hostname
    if not host:
        raise ValueError("vekil host'u cozulenmedi: %r" % url)
    return {
        "kind": kind,
        "host": host,
        "port": parsed.port or (1080 if kind == "socks5" else 8080),
        "username": parsed.username or "",
        "password": parsed.password or "",
    }


def _socks5_socket(proxy: Dict, target_host: str, target_port: int,
                   timeout: float) -> socket.socket:
    """SOCKS5 CONNECT ile hedefe TCP tüneli kur."""
    sock = socket.create_connection((proxy["host"], proxy["port"]), timeout)
    sock.settimeout(timeout)
    user, pw = proxy["username"], proxy["password"]
    if user:
        sock.sendall(b"\x05\x01\x02")
        got = sock.recv(2)
        if len(got) < 2 or got[1] != 2:
            sock.close()
            raise WarpApiError("SOCKS5 vekil kullanici adi/sifre kimlik "
                               "dogrulamasini kabul etmedi")
        cred = b"\x01" + bytes([len(user)]) + user.encode() + \
            bytes([len(pw)]) + pw.encode()
        sock.sendall(cred)
        auth = sock.recv(2)
        if len(auth) < 2 or auth[1] != 0:
            sock.close()
            raise WarpApiError("SOCKS5 kimlik dogrulamasi basarisiz")
    else:
        sock.sendall(b"\x05\x01\x00")
        got = sock.recv(2)
        if len(got) < 2 or got[1] != 0:
            sock.close()
            raise WarpApiError("SOCKS5 vekil 'no auth' yontemini kabul etmedi")

    host_bytes = target_host.encode("idna") if _is_ascii(target_host) \
        else target_host.encode()
    req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + \
        struct_pack_port(target_port)
    sock.sendall(req)
    head = _recv_exact(sock, 4)
    if head is None or head[1] != 0:
        sock.close()
        raise WarpApiError("SOCKS5 CONNECT basarisiz (reply %s)"
                           % (head[1] if head else "yok"))
    atyp = head[3]
    if atyp == 1:
        _recv_exact(sock, 4)
    elif atyp == 3:
        ln = _recv_exact(sock, 1)
        if ln:
            _recv_exact(sock, ln[0])
    elif atyp == 4:
        _recv_exact(sock, 16)
    _recv_exact(sock, 2)
    sock.settimeout(timeout)
    return sock


def struct_pack_port(port: int) -> bytes:
    return port.to_bytes(2, "big")


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def _is_ascii(text: str) -> bool:
    try:
        text.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


def _http_connect_socket(proxy: Dict, target_host: str, target_port: int,
                         timeout: float) -> socket.socket:
    """HTTP CONNECT tüneli (kabuk: 'http://host:port')."""
    sock = socket.create_connection((proxy["host"], proxy["port"]), timeout)
    sock.settimeout(timeout)
    lines = [
        "CONNECT %s:%d HTTP/1.1" % (target_host, target_port),
        "Host: %s:%d" % (target_host, target_port),
        "Proxy-Connection: keep-alive",
    ]
    if proxy["username"]:
        token = base64.b64encode(
            ("%s:%s" % (proxy["username"], proxy["password"])).encode()
        ).decode("ascii")
        lines.append("Proxy-Authorization: Basic " + token)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())

    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    status_line = head.split("\r\n", 1)[0]
    if " 200 " not in status_line and not status_line.endswith(" 200"):
        sock.close()
        raise WarpApiError("HTTP vekil CONNECT basarisiz: %s" % status_line)
    return sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """SNI'yi dogru hostname'a sabitleyerek (IP uzerinden baglanan) HTTPS."""

    def __init__(self, host: str, port: int, sock_factory, sni: str, **kw):
        super().__init__(host, port, **kw)
        self._sock_factory = sock_factory
        self._sni = sni

    def connect(self):  # noqa: D102 - http.client arayuzu
        raw = self._sock_factory()
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock = self._context.wrap_socket(raw, server_hostname=self._sni)


def resolve_api_ips(host: str = API_HOST, forced_ip: str = "") -> List[str]:
    """API host'u icin denenebilir IP listesi (sabitleme destekli)."""
    if forced_ip:
        return [forced_ip.strip().strip("[]")]
    ips: List[str] = []
    try:
        infos = socket.getaddrinfo(host, API_PORT, proto=socket.IPPROTO_TCP)
        ips = list(dict.fromkeys(info[4][0] for info in infos))
    except OSError:
        pass
    for ip in FALLBACK_API_IPS:
        if ip not in ips:
            ips.append(ip)
    return ips


# --------------------------------------------------------------------------
# API istemcisi
# --------------------------------------------------------------------------

class WarpClient:
    """Hesapsiz WARP cihaz kaydi + profil bilgisi istemcisi."""

    def __init__(self, api_ip: str = "", proxy: str = "", timeout: float = 20.0,
                 version: str = API_VERSION,
                 client_version: str = CLIENT_VERSION,
                 user_agent: str = USER_AGENT,
                 verify_tls: bool = True):
        self.api_ip = api_ip
        self.proxy = parse_proxy(proxy) if proxy else None
        self.timeout = timeout
        self.version = version
        self.client_version = client_version
        self.user_agent = user_agent
        self.verify_tls = verify_tls
        self.last_url = ""

    # -- HTTP --------------------------------------------------------------
    def _headers(self, auth_token: str = "") -> Dict[str, str]:
        headers = dict(DEFAULT_HEADERS)
        headers["CF-Client-Version"] = self.client_version
        headers["User-Agent"] = self.user_agent
        if auth_token:
            headers["Authorization"] = "Bearer " + auth_token
        return headers

    def _socket_factory(self, ip: str):
        if self.proxy:
            proxy = self.proxy
            if proxy["kind"] == "socks5":
                return lambda: _socks5_socket(proxy, ip, API_PORT, self.timeout)
            return lambda: _http_connect_socket(proxy, ip, API_PORT, self.timeout)

        def direct():
            return socket.create_connection((ip, API_PORT), self.timeout)

        return direct

    def _request(self, method: str, path: str, body=None,
                 auth_token: str = "") -> Tuple[int, Dict[str, str], bytes]:
        """Tek istek. IP sabitleme/vekil ile birlikte tum adaylari dener."""
        ips = resolve_api_ips(API_HOST, self.api_ip)
        last_error: Optional[Exception] = None
        for ip in ips:
            url = "https://%s%s" % (API_HOST, path)
            self.last_url = url
            try:
                return self._request_once(method, ip, path, body, auth_token)
            except (socket.timeout, ConnectionError, OSError) as exc:
                last_error = exc
                continue
        raise WarpApiError("API'ye ulasilamadi (%s): %s"
                           % (", ".join(ips[:4]), last_error))

    def _request_once(self, method: str, ip: str, path: str, body,
                      auth_token: str) -> Tuple[int, Dict[str, str], bytes]:
        context = ssl.create_default_context()
        if not self.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        conn = _PinnedHTTPSConnection(
            ip, API_PORT, self._socket_factory(ip), API_HOST,
            context=context, timeout=self.timeout)
        try:
            payload = json.dumps(body).encode() if body is not None else None
            conn.request(method, path, body=payload,
                         headers=self._headers(auth_token))
            response = conn.getresponse()
            raw = response.read()
            return response.status, dict(response.getheaders()), raw
        finally:
            conn.close()

    def _json(self, method: str, path: str, body=None,
              auth_token: str = "") -> dict:
        status, headers, raw = self._request(method, path, body, auth_token)
        text = _as_text(raw)
        if status >= 400:
            hint = _hint_for(text)
            raise WarpApiError(_short(text, 200) or "bilinmeyen hata",
                               status=status, body=text, hint=hint)
        try:
            data = json.loads(text)
        except ValueError:
            # Bazi uç noktalar JSON'i text/plain olarak etiketler
            data = json.loads(text.strip()) if text.strip().startswith("{") else {}
        if isinstance(data, dict) and data.get("success") is False:
            raise WarpApiError(_short(json.dumps(data.get("errors") or data), 200),
                               status=status, body=text,
                               hint=_hint_for(text))
        return data

    # -- Uç noktalar -------------------------------------------------------
    def register(self, public_key_b64: str, model: str = "PC",
                 name: str = "", locale: str = "en_US",
                 tos: Optional[str] = None, tunnel_type: str = "wireguard",
                 key_type: str = "curve25519",
                 os_version: str = "16.0.0",
                 install_id: str = "", fcm_token: str = "") -> Registration:
        """Hesapsiz cihaz kaydi -> Registration."""
        if not valid_public_key(public_key_b64):
            raise WarpApiError("gecersiz acik anahtar: %r" % public_key_b64)
        if tos is None:
            tos = _now_rfc3339()
        payload = {
            "fcm_token": fcm_token,
            "install_id": install_id,
            "key": public_key_b64,
            "locale": locale,
            "model": model,
            "name": name or None,
            "serial_number": "",
            "tos": tos,
            "os_version": os_version,
            "key_type": key_type,
            "tunnel_type": tunnel_type,
        }
        payload = {k: v for k, v in payload.items() if v is not None}
        data = self._json("POST", "/%s/reg" % self.version, payload)
        return self._parse_registration(data)

    def client_config(self, auth_token: str) -> WarpDeviceConfig:
        """Cihazin guncel WireGuard yapilandirmasini getir."""
        data = self._json("GET", "/%s/client_config" % self.version,
                          auth_token=auth_token)
        result = data.get("result") if isinstance(data, dict) else None
        if not isinstance(result, dict):
            result = data if isinstance(data, dict) else {}
        return self._parse_config(result)

    def get_device(self, auth_token: str, device_id: str) -> dict:
        data = self._json("GET", "/%s/%s" % (self.version, device_id),
                          auth_token=auth_token)
        return data

    def delete_device(self, auth_token: str, device_id: str) -> bool:
        try:
            self._json("DELETE", "/%s/%s" % (self.version, device_id),
                       auth_token=auth_token)
            return True
        except WarpApiError:
            return False

    def set_license(self, auth_token: str, device_id: str,
                    license_key: str) -> bool:
        """WARP+ lisans anahtarini cihaza bagla (istege bagli)."""
        try:
            self._json("PUT", "/%s/%s" % (self.version, device_id),
                       {"license": license_key}, auth_token=auth_token)
            return True
        except WarpApiError as exc:
            raise WarpApiError("lisans uygulanamadi: %s" % exc,
                               status=exc.status, body=exc.body)

    def get_account(self, auth_token: str, device_id: str) -> dict:
        data = self._json("GET", "/%s/%s/account" % (self.version, device_id),
                          auth_token=auth_token)
        return data

    def endpoints(self, auth_token: str, device_id: str) -> List[Endpoint]:
        """Tum WARP uc noktalarini (peer listesi) getir."""
        try:
            device = self.get_device(auth_token, device_id)
        except WarpApiError:
            return []
        config = device.get("config") or {}
        peers = config.get("peers") or []
        return self._parse_config({"peers": peers}).endpoints()

    # -- Trace -------------------------------------------------------------
    def trace(self, url: str = "") -> Dict[str, str]:
        """cdn-cgi/trace: ip, loc, warp, colo bilgilerini dondurur."""
        for candidate in ([url] if url else TRACE_HOSTS):
            try:
                status, _, raw = _plain_get(candidate, self.timeout)
                if status == 200 and raw:
                    out = {}
                    for line in raw.decode("utf-8", "replace").splitlines():
                        if "=" in line:
                            k, _, v = line.partition("=")
                            out[k.strip()] = v.strip()
                    if out:
                        return out
            except Exception:
                continue
        return {}

    # -- Ayristirma --------------------------------------------------------
    @staticmethod
    def _parse_registration(data: dict) -> Registration:
        config = WarpClient._parse_config(data.get("config") or {})
        account = data.get("account") or {}
        license_key = account.get("license") or ""
        warp_plus = bool(account.get("warp_plus")) or bool(license_key)
        return Registration(
            device_id=data.get("id", ""),
            token=data.get("token", ""),
            public_key=data.get("key", ""),
            config=config,
            account=account,
            license_key=license_key,
            warp_plus=warp_plus,
        )

    @staticmethod
    def _parse_config(raw: dict) -> WarpDeviceConfig:
        interface = raw.get("interface") or {}
        addresses = interface.get("addresses") or {}
        return WarpDeviceConfig(
            addresses_v4=_as_list(addresses.get("v4")),
            addresses_v6=_as_list(addresses.get("v6")),
            peers=raw.get("peers") or [],
            services=raw.get("services") or {},
            client_id=raw.get("client_id", "") or "",
        )


def _as_text(raw) -> str:
    """Yanit govdesini metne cevir (bytes / str / dict / None)."""
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        return raw
    return json.dumps(raw, ensure_ascii=False)


def _as_list(value) -> List[str]:
    if not value:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v]
    return [str(value)]


def _plain_get(url: str, timeout: float):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise WarpApiError("yalnizca HTTPS desteklenir: %s" % url)
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                       timeout=timeout,
                                       context=ssl.create_default_context())
    try:
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn.request("GET", path, headers={"User-Agent": USER_AGENT,
                                          "Accept": "*/*"})
        response = conn.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        conn.close()


def _now_rfc3339() -> str:
    now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
    return now.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def is_license_key(value: str) -> bool:
    """WARP+ lisans anahtari bicimi: XXXXXXXX-XXXXXXXX-XXXXXXXX."""
    parts = (value or "").split("-")
    if len(parts) != 3:
        return False
    return all(len(p) == 8 and p.isalnum() for p in parts)


def unix_now() -> float:
    return time.time()
