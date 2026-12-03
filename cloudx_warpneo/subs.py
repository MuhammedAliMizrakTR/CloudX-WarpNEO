"""Abonelik (subscription) desteği: GitHub'da dolaşan ücretsiz proxy listeleri.

Amaç
----
VPS'i olmayan kullanıcılar için: internette paylaşılan abonelik
linklerinden (base64 liste, URI listesi, Clash YAML) proxy'leri çeker,
ülkelerine göre filtreler, canlı mı diye bakar ve **WARP zincirinin orta
hop'u** olarak kullanır.

```
istemci ──► seçilen sub proxy'si ──► WARP uç noktası ──► çıkış (proxy ülkesi)
```

Neden orta hop WARP'e UDP taşıyabilmeli?
----------------------------------------
WireGuard UDP kullanır. Bu yüzden orta hop'un UDP aktarımı yapabilmesi
gerekir. Bu modül her proxy türünü şu şekilde sınıflandırır:

* SOCKS5 (UDP ASSOCIATE)      → UDP var
* Shadowsocks                 → UDP var
* Trojan                      → UDP var
* Hysteria2 / TUIC            → UDP var (QUIC tabanlı)
* VLESS (xtls-rprx-vision)    → UDP var
* VMess (ws/grpc)             → belirsiz (istemciye bağlı)
* HTTP CONNECT                → UDP yok

"Belirsiz" olanlar için bağlantı kurulup `cloudx trace` ile doğrulanır;
çıkış ülkesi beklenen değilse sıradaki aday denenir.

Sorumluluk reddi: bu modül yalnızca *kamuya açık* abonelik linklerini
okur. Başkasına ait özel/ücretli abonelikleri kullanmak ilgili
sağlayıcının koşullarına tabidir.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .geo import (COUNTRIES, COUNTRIES_ZH, COUNTRIES_ZH_ALIASES,
                  COUNTRY_WORD_INDEX, normalize_country)

SUPPORTED_SCHEMES = (
    "socks5", "socks5h", "socks", "http", "https", "ss", "ssr", "trojan",
    "vmess", "vless", "hysteria2", "hy2", "hysteria", "tuic",
)

# UDP aktarimi bilinen proxy turleri
UDP_YES = {"socks5", "socks5h", "socks", "ss", "trojan", "hysteria2",
           "hy2", "hysteria", "tuic"}
UDP_NO = {"http", "https"}

# Abonelik linki cekerken kullanilan UA (bazi sunucular tarayici ister)
FETCH_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0 Safari/537.36")

# Bayrak emojisi -> ulke kodu (regional indicator)
_FLAG_RE = re.compile("[\U0001F1E6-\U0001F1FF]{2}")


# --------------------------------------------------------------------------
# Veri modeli
# --------------------------------------------------------------------------

@dataclass
class SubProxy:
    scheme: str
    name: str
    host: str
    port: int
    uuid: str = ""
    password: str = ""
    method: str = ""
    params: Dict[str, str] = field(default_factory=dict)
    country: str = ""
    source: str = ""
    geo_guessed: bool = False   # ulke IP coografyasindan mi geldi
    alive: Optional[bool] = None
    rtt_ms: float = 0.0
    error: str = ""

    @property
    def url(self) -> str:
        return self.raw_uri() if hasattr(self, "_raw") else self.raw_uri()

    def raw_uri(self) -> str:
        """Mümkünse orijinal URI'yi geri üret."""
        if getattr(self, "_raw", ""):
            return self._raw
        return "%s://%s:%d" % (self.scheme, self.host, self.port)

    def udp_capable(self) -> bool:
        return classify_udp(self.scheme, self.params)[0]

    def udp_note(self) -> str:
        return classify_udp(self.scheme, self.params)[1]

    def label(self) -> str:
        code, name, known = normalize_country(self.country)
        geo = "%s %s" % (code, name) if code else "??"
        udp = "udp:evet" if self.udp_capable() else "udp:belirsiz"
        return "%-26s %-22s %-14s %s" % (
            (_clean_display(self.name) or self.raw_uri())[:26],
            geo, self.scheme, udp)


_EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF]")


def _clean_display(text: str) -> str:
    """Abonelik adlarindaki emojileri kaldirir.

    Bayrak emojileri (regional indicator ciftleri) UTF-8 destegi olmayan
    konsollarda bozuk gorunuyor; ulke kodu zaten ayri gosteriliyor.
    """
    return _EMOJI_RE.sub("", text or "").strip()


def classify_udp(scheme: str, params: Optional[Dict[str, str]] = None):
    """Proxy'nin WARP zincirinde UDP taşıyıp taşıyamayacağını belirle."""
    scheme = (scheme or "").lower()
    params = params or {}
    if scheme in UDP_NO:
        return False, "HTTP CONNECT UDP tasimaz"
    if scheme in UDP_YES:
        return True, "UDP destekler"
    if scheme == "vless":
        flow = (params.get("flow") or "").lower()
        if "vision" in flow or "xudp" in flow:
            return True, "VLESS %s -> UDP var" % flow
        return False, "VLESS akis UDP gerektirir (xtls-rprx-vision)"
    if scheme == "vmess":
        net = (params.get("type") or params.get("net") or "tcp").lower()
        if net in ("grpc", "ws"):
            return False, "VMess %s UDP tasiyamayabilir" % net
        return False, "VMess UDP destegi istemciye bagli"
    return False, "bilinmeyen tur"


# --------------------------------------------------------------------------
# URI ayrıştırma
# --------------------------------------------------------------------------

def _unquote(text: str) -> str:
    # errors="ignore": bazı abonelik linkleri eksik/bozuk UTF-8 bayt içerir;
    # urllib varsayılan olarak bunları U+FFFD'ye çevirir, biz atmayı tercih
    # ederiz ki ülke kodu ve isim okunur kalsın.
    try:
        return urllib.parse.unquote(text, errors="ignore")
    except Exception:
        return text


def _b64decode_fuzzy(text: str) -> Optional[bytes]:
    """Eksik padding'li / URL-safe base64'i çöz."""
    text = text.strip().replace("-", "+").replace("_", "/")
    text = re.sub(r"\s+", "", text)
    if not text:
        return None
    padding = "=" * (-len(text) % 4)
    try:
        return base64.b64decode(text + padding)
    except (binascii.Error, ValueError):
        return None


def _maybe_base64(text: str) -> Optional[bytes]:
    """İçeriği base64 ise çöz, değilse None."""
    stripped = text.strip()
    if "://" in stripped.splitlines()[0] if stripped.splitlines() else False:
        return None
    if len(stripped) < 16 or not re.fullmatch(r"[A-Za-z0-9+/_\-=\s]+", stripped):
        return None
    decoded = _b64decode_fuzzy(stripped)
    if decoded is None:
        return None
    try:
        as_text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "://" not in as_text and "proxies" not in as_text:
        return None
    return decoded


def decode_sn_link(link: str) -> str:
    """`sn://subscription?<base64+zlib>` baglantisini asil URL'ye coz.

    Telegram'da paylasilan "Subscription Network" kisayollari bu bicimde:
    govde, zlib ile sikistirilmis bir kayit icerir ve icinde hedef abonelik
    URL'si durur. Ornek:
        sn://subscription?eNpFwTEOgCAMAMD2QdLo6GZcfIE7EAQSAYUSdPRz...
        -> https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt
    """
    text = (link or "").strip()
    if not text.lower().startswith("sn://"):
        raise ValueError("sn:// baglantisi degil")
    parsed = urllib.parse.urlsplit(text)
    payload = parsed.query or parsed.path
    if not payload:
        raise ValueError("sn:// baglantisinda yuk (query) yok")
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    except Exception as exc:
        raise ValueError("sn:// yuku cozulemedi: %s" % exc)
    data = raw
    try:
        data = zlib.decompress(raw)
    except zlib.error:
        pass  # bazilari sıkıştırılmamış olabilir
    text_out = data.decode("utf-8", "replace")
    match = re.search(r"https?://[^\s\x00-\x1f\x7f]+", text_out)
    if not match:
        raise ValueError("sn:// yukunun icinde URL bulunamadi")
    return match.group(0).rstrip("\x00")


def parse_uri(line: str, source: str = "") -> Optional[SubProxy]:
    """Tek proxy URI'sini ayrıştır."""
    line = (line or "").strip()
    if not line or line.startswith("#") or "://" not in line:
        return None
    raw = line
    scheme, _, rest = line.partition("://")
    scheme = scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        return None

    if scheme == "vmess":
        return _parse_vmess(rest, source, raw)
    if scheme == "ssr":
        return _parse_ssr(rest, source, raw)
    return _parse_standard(scheme, rest, source, raw)


def _parse_standard(scheme: str, rest: str, source: str,
                    raw: str) -> Optional[SubProxy]:
    """standart `scheme://userinfo@host:port?query#name` URI'lerini çöz."""
    # 1) ad (fragment)
    name = ""
    if "#" in rest:
        rest, _, encoded_name = rest.partition("#")
        name = _unquote(encoded_name)

    # 2) sorgu (query)
    query = ""
    if "?" in rest:
        rest, _, query = rest.partition("?")

    # 3) ss://base64(...)@host:port biçimi (userinfo base64 içinde '@' olabilir)
    userinfo, sep, tail = rest.partition("@")
    if not sep:
        # kullanici bilgisi olmayan URI: "host:port" dogrudan tail'dedir
        tail, userinfo = userinfo, ""
    elif scheme == "ss" and "@" not in userinfo:
        # ss://base64(method:password)@host:port bicimi
        decoded = _b64decode_fuzzy(userinfo)
        if decoded:
            text = decoded.decode("utf-8", "replace").split("#", 1)[0]
            if "@" in text:
                return _parse_standard(scheme, text + "@" + tail, source, raw)

    host, port = _split_host_port(tail)
    if not host or not port:
        return None

    params = _parse_query(query) if query else {}
    uuid = ""
    password = ""
    method = ""

    if scheme in ("trojan", "tuic", "hysteria2", "hy2", "hysteria"):
        password = _unquote(userinfo)
        if scheme == "tuic" and ":" in password:
            uuid, _, password = password.partition(":")
    elif scheme == "ss":
        decoded = _b64decode_fuzzy(userinfo)
        if decoded:
            text = decoded.decode("utf-8", "replace")
            method, _, password = text.partition(":")
        else:
            method, _, password = userinfo.partition(":")
        password = _unquote(password)
    elif scheme in ("socks5", "socks5h", "socks", "http", "https"):
        if userinfo:
            user, _, password = userinfo.partition(":")
            uuid = _unquote(user)
            password = _unquote(password)
    elif scheme == "vless":
        uuid = _unquote(userinfo)

    entry = SubProxy(scheme=scheme, name=name, host=host, port=port,
                     uuid=uuid, password=password, method=method,
                     params=params, source=source)
    entry._raw = raw
    entry.country = guess_country(name, host)
    return entry


def _parse_vmess(payload: str, source: str, raw: str) -> Optional[SubProxy]:
    decoded = _b64decode_fuzzy(payload)
    if not decoded:
        return None
    try:
        data = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    host = str(data.get("add") or "")
    port = int(data.get("port") or 0)
    if not host or not port:
        return None
    params = {
        "type": str(data.get("net") or "tcp"),
        "security": str(data.get("tls") or ""),
        "host": str(data.get("host") or ""),
        "path": str(data.get("path") or ""),
        "sni": str(data.get("sni") or data.get("host") or ""),
        "aid": str(data.get("aid") or "0"),
    }
    if data.get("alpn"):
        params["alpn"] = str(data["alpn"])
    entry = SubProxy(
        scheme="vmess", name=str(data.get("ps") or ""), host=host, port=port,
        uuid=str(data.get("id") or ""), method=str(data.get("scy") or "auto"),
        params=params, source=source)
    entry._raw = raw
    entry.country = guess_country(entry.name, host)
    return entry


def _parse_ssr(payload: str, source: str, raw: str) -> Optional[SubProxy]:
    decoded = _b64decode_fuzzy(payload)
    if not decoded:
        return None
    text = decoded.decode("utf-8", "replace")
    parts = text.split(":", 5)
    if len(parts) < 6:
        return None
    host, port = parts[0], int(parts[1])
    tail = parts[5]
    password_b64, _, extra = tail.partition("/?")
    password = ""
    decoded_pw = _b64decode_fuzzy(password_b64)
    if decoded_pw:
        password = decoded_pw.decode("utf-8", "replace")
    params = _parse_query(extra)
    entry = SubProxy(scheme="ssr", name=_unquote(params.get("remarks", "")),
                     host=host, port=port, password=password,
                     method=parts[3], params=params, source=source)
    entry._raw = raw
    entry.country = guess_country(entry.name, host)
    return entry


def _split_host_port(text: str) -> Tuple[str, int]:
    text = text.strip()
    if text.startswith("["):  # IPv6
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port.isdigit() else 0
    if text.count(":") == 1:
        host, _, port = text.rpartition(":")
        if port.isdigit():
            return host, int(port)
    return text, 0


def _parse_query(query: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for key, value in urllib.parse.parse_qsl(query, keep_blank_values=True):
        out[key.lower()] = _unquote(value)
    return out


# --------------------------------------------------------------------------
# Ülke tahmini
# --------------------------------------------------------------------------

def _flag_to_country(match: str) -> str:
    return "".join(chr(ord(c) - 0x1F1E6 + ord("A")) for c in match)


def guess_country(name: str, host: str = "") -> str:
    """Proxy adından ülke kodu tahmin et (bayrak, 'DE-01', '|DE|', 'Germany')."""
    text = name or ""
    for match in _FLAG_RE.findall(text):
        code = _flag_to_country(match)
        if len(code) == 2 and code.isalpha():
            return code.upper()

    upper = text.upper()
    # 'DE-01', 'DE_01', 'DE 01', '|DE|', '[DE]', '(DE)'
    for pattern in (r"\b([A-Z]{2})\s*[-_|]\s*\d+", r"[|\[(]\s*([A-Z]{2})\s*[|\])]",
                    r"\b([A-Z]{2})\s+\d+\b"):
        match = re.search(pattern, upper)
        if match:
            code = match.group(1)
            if code in COUNTRIES:
                return code

    # 'Germany 01', 'Netherlands-3' gibi tam adlar (Turkce/Ingilizce).
    # Uzunluk filtresi kisa yanlis pozitifleri (AS, IS, OR...) onler.
    for word, code in COUNTRY_WORD_INDEX.items():
        if len(word) > 4 and word in upper:
            return code

    # Cince ulke adlari ('美国', '爱沙尼亚'): GitHub'daki ucretsiz v2ray
    # listelerinin cogu Cince paylasimcilardan geliyor. Cince'de buyuk/kucuk
    # harf yok ve kelime uzunlugu 2-4 karakter oldugu icin uzunluk filtresi
    # uygulanmaz; en uzun ad once denenir ki kisa ad, kendisini iceren daha
    # uzun bir adin icini bozmasin.
    zh_names: Dict[str, str] = {}
    for _code, _name in COUNTRIES_ZH.items():
        zh_names[_name] = _code
    for _name, _code in COUNTRIES_ZH_ALIASES.items():
        zh_names.setdefault(_name, _code)
    for word, code in sorted(zh_names.items(),
                             key=lambda kv: len(kv[0]), reverse=True):
        if len(word) >= 2 and word in text:
            return code
    return ""


# --------------------------------------------------------------------------
# Abonelik çekme
# --------------------------------------------------------------------------

def fetch_subscription(url: str, timeout: float = 20.0,
                       user_agent: str = FETCH_USER_AGENT) -> str:
    """Abonelik linkini indir (HTTPS)."""
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("https", "http"):
        raise ValueError("yalnizca http/https abonelik linki: %s" % url)
    context = ssl.create_default_context() if parsed.scheme == "https" else None
    conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443,
                                       timeout=timeout, context=context) \
        if context else http.client.HTTPConnection(parsed.hostname,
                                                  parsed.port or 80,
                                                  timeout=timeout)
    try:
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn.request("GET", path, headers={
            "User-Agent": user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
        })
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("abonelik sunucusu HTTP %s dondu" % response.status)
        return response.read().decode("utf-8", "replace")
    finally:
        conn.close()


def parse_subscription(text: str, source: str = "") -> List[SubProxy]:
    """Abonelik gövdesini ayrıştır (base64 liste, URI listesi, Clash YAML)."""
    if not text:
        return []
    body = text
    decoded = _maybe_base64(text)
    if decoded:
        body = decoded.decode("utf-8", "replace")

    entries: List[SubProxy] = []
    for line in body.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        entry = parse_uri(line, source=source)
        if entry:
            entries.append(entry)

    if not entries:
        entries = _parse_clash_yaml(body, source=source)
    return _dedupe(entries)


def _dedupe(entries: Sequence[SubProxy]) -> List[SubProxy]:
    seen = set()
    out = []
    for entry in entries:
        key = (entry.scheme, entry.host, entry.port, entry.uuid or entry.password)
        if key in seen:
            continue
        seen.add(key)
        out.append(entry)
    return out


_CLASH_PROXY_RE = re.compile(r"^\s*-\s*\{(.*)\}\s*$")


def _parse_clash_yaml(text: str, source: str = "") -> List[SubProxy]:
    """Clash YAML 'proxies:' bloğundaki satır içi eşlemeleri oku."""
    entries: List[SubProxy] = []
    in_proxies = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("proxies:"):
            in_proxies = True
            continue
        if in_proxies and stripped and not line.startswith((" ", "\t", "-")):
            in_proxies = False
        if not in_proxies:
            continue
        match = _CLASH_PROXY_RE.match(line)
        if not match:
            continue
        fields = _parse_flow_mapping(match.group(1))
        if not fields:
            continue
        entry = _clash_entry(fields, source)
        if entry:
            entries.append(entry)
    return entries


def _parse_flow_mapping(text: str) -> Dict[str, str]:
    """`key: value, key: value` satırını sözlüğe çevir (tırnaklı değerlerle)."""
    out: Dict[str, str] = {}
    buffer = ""
    quote = None
    for char in text:
        if quote:
            if char == quote:
                quote = None
            else:
                buffer += char
            continue
        if char in "\"'":
            quote = char
            continue
        if char == ",":
            _add_field(out, buffer)
            buffer = ""
            continue
        buffer += char
    _add_field(out, buffer)
    return {k: v for k, v in out.items() if v}


def _add_field(out: Dict[str, str], chunk: str) -> None:
    if ":" not in chunk:
        return
    key, _, value = chunk.partition(":")
    key = key.strip().lower()
    value = value.strip()
    if key:
        out[key] = value


def _clash_entry(fields: Dict[str, str], source: str) -> Optional[SubProxy]:
    scheme = (fields.get("type") or "").lower()
    aliases = {"shadowsocks": "ss", "hysteria2": "hysteria2",
               "socks5": "socks5", "http": "http", "vmess": "vmess",
               "vless": "vless", "trojan": "trojan", "tuic": "tuic",
               "ssr": "ssr", "hysteria": "hysteria"}
    scheme = aliases.get(scheme, scheme)
    if scheme not in SUPPORTED_SCHEMES:
        return None
    host = fields.get("server") or ""
    try:
        port = int(fields.get("port") or 0)
    except ValueError:
        return None
    if not host or not port:
        return None
    params: Dict[str, str] = {}
    for key in ("network", "type", "security", "sni", "servername", "host",
                "path", "flow", "alpn", "fingerprint", "plugin", "obfs",
                "obfs-password", "congestion-controller",
                "congestion_control", "udp-relay", "header-type"):
        if key in fields:
            params[key] = fields[key]
    params.setdefault("type", fields.get("network", "tcp"))
    if fields.get("client-fingerprint"):
        params["fingerprint"] = fields["client-fingerprint"]
    entry = SubProxy(
        scheme=scheme, name=fields.get("name", ""), host=host, port=port,
        uuid=fields.get("uuid", "") or fields.get("password", ""),
        password=fields.get("password", ""),
        method=fields.get("cipher", "") or fields.get("method", ""),
        params=params, source=source)
    entry.country = guess_country(entry.name, host)
    return entry


# --------------------------------------------------------------------------
# Canlılık kontrolü
# --------------------------------------------------------------------------

def check_alive(entry: SubProxy, timeout: float = 5.0) -> SubProxy:
    """TCP bağlantı (+ TLS ise el sıkışma) ile canlı mı kontrol et."""
    started = time.perf_counter()
    sock = None
    try:
        infos = socket.getaddrinfo(entry.host, entry.port,
                                   proto=socket.IPPROTO_TCP)
        family, sockaddr = infos[0][0], infos[0][4]
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        sni = entry.params.get("sni") or entry.params.get("servername") \
            or entry.params.get("host") or entry.host
        security = (entry.params.get("security") or "").lower()
        if security in ("tls", "reality", "xtls") or entry.scheme in (
                "trojan", "hysteria2", "hy2", "tuic"):
            try:
                ssl.create_default_context().wrap_socket(
                    sock, server_hostname=sni)
            except Exception:
                pass  # TLS hatasi olabilir; TCP acikligi yeterli bilgi
        entry.alive = True
        entry.rtt_ms = round((time.perf_counter() - started) * 1000.0, 2)
    except Exception as exc:
        entry.alive = False
        entry.error = str(exc)[:80]
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return entry


def filter_alive(entries: Sequence[SubProxy], timeout: float = 5.0,
                 concurrency: int = 12) -> List[SubProxy]:
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        checked = list(pool.map(lambda e: check_alive(e, timeout), entries))
    alive = [e for e in checked if e.alive]
    alive.sort(key=lambda e: e.rtt_ms)
    return alive


# --------------------------------------------------------------------------
# IP coğrafyası (isteğe bağlı)
# --------------------------------------------------------------------------

def geo_ip(ip: str, timeout: float = 5.0) -> str:
    """ip-api.com ile IP'nin ülke kodunu öğren (ücretsiz, anahtarsız)."""
    try:
        conn = http.client.HTTPConnection("ip-api.com", timeout=timeout)
        conn.request("GET", "/json/%s?fields=countryCode" % ip,
                     headers={"User-Agent": "CloudX-WarpNEO"})
        response = conn.getresponse()
        if response.status != 200:
            return ""
        data = json.loads(response.read().decode("utf-8", "replace"))
        return (data.get("countryCode") or "").upper()
    except Exception:
        return ""
    finally:
        try:
            conn.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# sing-box outbound üretimi
# --------------------------------------------------------------------------

def singbox_outbound(entry: SubProxy, tag: str = "sub-proxy") -> Optional[dict]:
    """SubProxy'yi sing-box outbound nesnesine çevir."""
    scheme = entry.scheme.lower()
    tls = (entry.params.get("security") or "").lower() in ("tls", "xtls",
                                                           "reality")
    sni = entry.params.get("sni") or entry.params.get("servername") \
        or entry.params.get("host") or entry.host
    net = (entry.params.get("type") or entry.params.get("network")
           or "tcp").lower()
    ws_path = entry.params.get("path") or "/"
    ws_host = entry.params.get("host") or sni

    outbound_type = {
        "socks5": "socks", "socks5h": "socks", "socks": "socks",
        "ss": "shadowsocks", "hy2": "hysteria2", "https": "http",
    }.get(scheme, scheme)
    base: Dict[str, object] = {"type": outbound_type, "tag": tag,
                               "server": entry.host, "server_port": entry.port}

    if scheme in ("socks5", "socks5h", "socks"):
        base["version"] = "5"
        if entry.uuid:
            base["username"] = entry.uuid
        if entry.password:
            base["password"] = entry.password
        base["udp_over_tcp"] = False
        return base

    if scheme in ("ss",):
        if not entry.method or not entry.password:
            return None
        base["method"] = entry.method
        base["password"] = entry.password
        return base

    if scheme == "ssr":
        return None  # SSR sing-box'ta yok

    if scheme == "trojan":
        if not entry.password:
            return None
        base["password"] = entry.password
        base["tls"] = {"enabled": True, "server_name": sni}
        _apply_transport(base, net, ws_host, ws_path, entry)
        return base

    if scheme == "vless":
        if not entry.uuid:
            return None
        base["uuid"] = entry.uuid
        flow = entry.params.get("flow") or ""
        if flow:
            base["flow"] = flow
        base["tls"] = {"enabled": tls, "server_name": sni}
        if entry.params.get("fingerprint"):
            base["tls"]["utls"] = {"enabled": True,
                                   "fingerprint": entry.params["fingerprint"]}
        _apply_transport(base, net, ws_host, ws_path, entry)
        return base

    if scheme == "vmess":
        if not entry.uuid:
            return None
        base["uuid"] = entry.uuid
        base["security"] = entry.method or "auto"
        base["tls"] = {"enabled": tls, "server_name": sni}
        _apply_transport(base, net, ws_host, ws_path, entry)
        return base

    if scheme in ("hysteria2", "hy2", "hysteria"):
        if not entry.password:
            return None
        base["password"] = entry.password
        base["tls"] = {"enabled": True, "server_name": sni}
        if entry.params.get("obfs") and entry.params.get("obfs-password"):
            base["obfs"] = {"type": entry.params["obfs"],
                            "password": entry.params["obfs-password"]}
        return base

    if scheme == "tuic":
        if not entry.uuid:
            return None
        base["uuid"] = entry.uuid
        base["password"] = entry.password
        base["tls"] = {"enabled": True, "server_name": sni}
        congestion = entry.params.get("congestion-control") \
            or entry.params.get("congestion_control")
        if congestion:
            base["congestion_control"] = congestion
        return base

    if scheme in ("http", "https"):
        base["type"] = "http"
        if entry.uuid:
            base["username"] = entry.uuid
        if entry.password:
            base["password"] = entry.password
        return base

    return None


def _apply_transport(base: dict, net: str, host: str, path: str,
                     entry: SubProxy) -> None:
    if net in ("ws", "websocket"):
        headers = {}
        if host:
            headers["Host"] = host
        base["transport"] = {"type": "ws", "path": path, "headers": headers}
    elif net == "grpc":
        service = path.lstrip("/") or ""
        base["transport"] = {"type": "grpc", "service_name": service}
    elif net in ("h2", "http"):
        base["transport"] = {"type": "http", "host": [host] if host else [],
                             "path": path}
    # tcp/h2/quic icin ek ayar gerekmez


def xray_outbound(entry: SubProxy, tag: str = "sub-proxy") -> Optional[dict]:
    """SubProxy'yi Xray outbound nesnesine çevir (desteklenen türler için)."""
    scheme = entry.scheme.lower()
    if scheme in ("socks5", "socks5h", "socks"):
        servers = [{"address": entry.host, "port": entry.port}]
        if entry.uuid:
            servers[0]["users"] = [{"user": entry.uuid,
                                    "pass": entry.password}]
        return {"tag": tag, "protocol": "socks", "settings": {"servers": servers}}
    if scheme == "ss":
        return {"tag": tag, "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": entry.host, "port": entry.port,
                    "method": entry.method, "password": entry.password}]}}
    if scheme == "trojan":
        return {"tag": tag, "protocol": "trojan",
                "settings": {"servers": [{
                    "address": entry.host, "port": entry.port,
                    "password": entry.password}]}}
    if scheme == "vless":
        return {"tag": tag, "protocol": "vless",
                "settings": {"vnext": [{
                    "address": entry.host, "port": entry.port,
                    "users": [{"id": entry.uuid,
                               "encryption": "none",
                               "flow": entry.params.get("flow") or ""}]}]}}
    return None


# --------------------------------------------------------------------------
# Bilinen ücretsiz abonelik kaynakları (elle küratörlü)
# --------------------------------------------------------------------------
# Bu liste elle seçildi: her biri gerçekten güncel, geniş ve farklı şema
# içeriyor. `cloudx sub sources` ile gösterilir, `cloudx sub add <ad>` ile
# eklenebilir. Kaynaklar topluluk paylaşımıdır — kalıcılık garanti edilmez.
SUB_SOURCES: Dict[str, Dict[str, str]] = {
    "alirewa": {
        "url": "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt",
        "note": "trojan + vless, 15 dk'da bir güncellenir",
    },
    "dabao": {
        "url": "https://raw.githubusercontent.com/DaBao-Lee/V2RayN-NodeShare/main/base64",
        "note": "vless/ss/socks/trojan/hysteria2, Çince ad + ülke",
    },
    "miladtahanian": {
        "url": "https://raw.githubusercontent.com/miladtahanian/Config-Collector/main/mixed_iran.txt",
        "note": "vless/vmess/ss/trojan, 315+ proxy (en büyük liste)",
    },
    "pawdroid": {
        "url": "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
        "note": "ss/vless/hysteria2, 6 saatte bir güncellenir",
    },
    "barry-far": {
        "url": "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
        "note": "ss ağırlıklı, 202+ proxy, bayrak emojili adlar",
    },
    "matin": {
        "url": "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/sub1.txt",
        "note": "15 dk'da bir güncellenir, küçük liste",
    },
    "0xradikal": {
        "url": "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all_configs.txt",
        "note": "vless/vmess/ss, 15 dk'da bir",
    },
    "kort0881": {
        "url": "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/extra_converted_for_mirror.txt",
        "note": "Rusya/RU odaklı vless/ss",
    },
}


def source_names() -> List[str]:
    """Küratörlü kaynak adları."""
    return sorted(SUB_SOURCES)


# --------------------------------------------------------------------------
# IP'den ülke belirleme (ülkesi yazılmamış proxy'ler için)
# --------------------------------------------------------------------------

def resolve_ip(host: str, timeout: float = 5.0) -> str:
    """Host adını bir IPv4 adresine çöz (CDN arkasındaysa ilk adres)."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET,
                                   proto=socket.IPPROTO_TCP)
        return infos[0][4][0]
    except Exception:
        return ""


def locate_entry(entry: SubProxy, timeout: float = 5.0) -> str:
    """Proxy'nin IP'sinin ülkesini öğren (ip-api.com, anahtarsız/ücretsiz)."""
    ip = resolve_ip(entry.host, timeout=timeout)
    if not ip:
        return ""
    return geo_ip(ip, timeout=timeout)


def locate_missing(entries: Sequence[SubProxy], limit: int = 40,
                   timeout: float = 5.0,
                   concurrency: int = 8) -> List[SubProxy]:
    """Ülkesi boş olan proxy'lere IP coğrafyasından ülke ata.

    Ücretsiz aboneliklerin çoğunda proxy adında ülke bilgisi yoktur
    ('filembad-431', '@Alirewa-S1-1'). Bu proxy'lerde ülke seçimi ancak
    sunucu IP'sinden yapılabilir. Güncellenmiş listeyi döndürür; kaç ülkenin
    IP'den bulunduğunu `sum(1 for e in entries if e.geo_guessed)` ile ölç.
    """
    from concurrent.futures import ThreadPoolExecutor
    targets = [e for e in entries if not e.country][:max(0, limit)]
    if not targets:
        return list(entries)
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        codes = list(pool.map(lambda e: locate_entry(e, timeout), targets))
    for entry, code in zip(targets, codes):
        if code and code in COUNTRIES:
            entry.country = code
            entry.geo_guessed = True
    return list(entries)


# --------------------------------------------------------------------------
# Abonelik deposu
# --------------------------------------------------------------------------

class SubStore:
    """Abonelik linklerini `~/.cloudx-warpneo/subscriptions.json` içinde tutar."""

    def __init__(self, path: Optional[Path] = None):
        self.path = path
        if self.path is None:
            from .store import home_dir
            self.path = home_dir() / "subscriptions.json"
        self.data = self._load()

    def _load(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "subscriptions": [], "active": ""}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {"version": 1, "subscriptions": [], "active": ""}
        data.setdefault("subscriptions", [])
        data.setdefault("active", "")
        return data

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, ensure_ascii=False),
                       encoding="utf-8")
        try:
            import os
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        import os
        os.replace(tmp, self.path)

    def all(self) -> List[dict]:
        return list(self.data.get("subscriptions", []))

    def add(self, url: str, name: str = "") -> dict:
        url = url.strip()
        original = url
        if url.lower().startswith("sn://"):
            # Telegram kisayolu: asil URL'ye coz, ikisini de sakla
            url = decode_sn_link(url)
        if not url.startswith(("http://", "https://")):
            raise ValueError("gecerli bir abonelik linki gerekli "
                             "(http://, https:// veya sn://)")
        for existing in self.all():
            if existing.get("url") == url or existing.get("original") == original:
                return existing
        label = name or _name_from_url(url)
        existing = {e.get("name") for e in self.all()}
        if label in existing:
            base, n = label, 2
            while "%s-%d" % (base, n) in existing:
                n += 1
            label = "%s-%d" % (base, n)
        entry = {"name": label, "url": url,
                 "added": time.time(), "last_fetch": 0.0, "count": 0}
        if original != url:
            entry["original"] = original
        self.data["subscriptions"].append(entry)
        if not self.data.get("active"):
            self.data["active"] = entry["name"]
        self.save()
        return entry

    def remove(self, name: str) -> bool:
        before = len(self.all())
        self.data["subscriptions"] = [
            s for s in self.all() if s.get("name") != name]
        if self.data.get("active") == name:
            self.data["active"] = (self.all()[0]["name"] if self.all() else "")
        if len(self.all()) != before:
            self.save()
            return True
        return False

    def get(self, name: str) -> Optional[dict]:
        for entry in self.all():
            if entry.get("name") == name:
                return entry
        for entry in self.all():
            if entry.get("url") == name:
                return entry
        return None

    def set_active(self, name: str) -> None:
        if not self.get(name):
            raise KeyError("abonelik bulunamadi: %s" % name)
        self.data["active"] = name
        self.save()

    @property
    def active(self) -> Optional[dict]:
        name = self.data.get("active") or ""
        return self.get(name) if name else None

    def mark_fetched(self, name: str, count: int) -> None:
        for entry in self.all():
            if entry.get("name") == name:
                entry["last_fetch"] = time.time()
                entry["count"] = count
        self.save()


def _name_from_url(url: str) -> str:
    """Abonelik URL'sinden okunur bir ad turet.

    raw.githubusercontent.com/<sahip>/<depo>/<dal>/<dosya> biciminde en
    anlamli kisim 'sahip/depo' ikilisidir; onceki surum host adini
    ('raw') kullandigi icin her kaynak 'raw' adini aliyordu.
    """
    parsed = urllib.parse.urlsplit(url)
    parts = [p for p in (parsed.path or "").split("/") if p]
    if parsed.netloc.endswith("raw.githubusercontent.com") and len(parts) >= 2:
        label = "-".join(parts[:2])
    elif parts:
        label = parts[-1]      # normal aboneliklerde dosya adı en anlamlı
    else:
        label = parsed.netloc or "sub"
    label = re.sub(r"\.(txt|yaml|yml|json|b64|base64|sub)$", "", label)
    return re.sub(r"[^A-Za-z0-9_-]", "-", label).strip("-") or "sub"


# --------------------------------------------------------------------------
# Seçim yardımcıları
# --------------------------------------------------------------------------

def resolve_subscription(ref: str, timeout: float = 20.0) -> Tuple[str, List[SubProxy]]:
    """İsim veya URL verilen aboneliği çöz ve proxy'leri döndür."""
    store = SubStore()
    entry = store.get(ref)
    if entry is None and ref.startswith(("http://", "https://", "sn://")):
        entry = store.add(ref)
    if entry is None:
        raise KeyError("abonelik bulunamadi: %s (once 'cloudx sub add <url>')"
                       % ref)
    text = fetch_subscription(entry["url"], timeout=timeout)
    proxies = parse_subscription(text, source=entry["url"])
    store.mark_fetched(entry["name"], len(proxies))
    return entry["name"], proxies


def select(entries: Sequence[SubProxy], country: str = "",
           require_udp: bool = True, limit: int = 20,
           check: bool = False, timeout: float = 5.0) -> List[SubProxy]:
    """Ülkeye/UDP yeteneğine göre filtrele, isteğe bağlı canlılık kontrolü yap."""
    wanted, _, known = normalize_country(country)
    out: List[SubProxy] = []
    for entry in entries:
        if wanted:
            if entry.country != wanted:
                continue
        elif known is False:
            pass
        if require_udp and not entry.udp_capable():
            continue
        out.append(entry)
    if check and out:
        out = filter_alive(out[:limit * 3], timeout=timeout)
    return out[:limit]


def country_summary(entries: Iterable[SubProxy]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for entry in entries:
        if entry.country:
            counts[entry.country] = counts.get(entry.country, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
