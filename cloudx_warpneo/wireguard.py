"""WireGuard anahtar/profil modeli ve Noise_IKpsk2 el sikisma uretimi.

Bu modul iki is yapar:

1. ``wg-quick`` uyumlu profil dosyasi uretir/okur.
2. Uç nokta taramasi icin *gecerli* bir WireGuard handshake initiation
   uretir. Cloudflare'in WARP uç noktalari yalnizca kayitli (public key'i
   tanimli) istemcilerin el sikismasini yanitlar; bu yuzden mesaji
   gercekten dogru kurmamiz gerekir (MAC1 + Noise_IKpsk2 yuku).

Protokol referansi: WireGuard whitepaper + wireguard-go
(device/noise-protocol.go, device/cookie.go) - MIT.
"""

from __future__ import annotations

import base64
import ipaddress
import os
import struct
import time
from dataclasses import asdict, dataclass
from typing import List, Optional, Tuple

from . import crypto

# --- WireGuard sabitleri (wireguard-go/device/noise-protocol.go) -------------
WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
WG_LABEL_MAC1 = b"mac1----"
WG_LABEL_COOKIE = b"cookie--"

MSG_INITIATION_TYPE = 1
MSG_RESPONSE_TYPE = 2
MSG_COOKIE_REPLY_TYPE = 3
MSG_TRANSPORT_TYPE = 4

MSG_INITIATION_SIZE = 148
MSG_RESPONSE_SIZE = 92
MSG_COOKIE_REPLY_SIZE = 64

# Cloudflare'in WARP uc noktasinin statik acik anahtari (tum tuketici
# WARP cihazlari icin ayni; 1.1.1.1 uygulamasinda ve wgcf'de sabit).
WARP_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9Dy8TKQF7HnwXH1Q0bKt3WJ3IqHhWY="

# WARP uç noktalarinda siklikla acik olan TCP/UDP portlari (envanter icin).
DEFAULT_WARP_PORTS = (2408, 500, 4500, 1701)


# --------------------------------------------------------------------------
# Anahtar yardimcilari
# --------------------------------------------------------------------------

def b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64decode(text: str) -> bytes:
    return base64.b64decode(text.strip() + "=" * (-len(text.strip()) % 4))


def new_private_key() -> str:
    """Yeni rastgele WireGuard ozel anahtari (base64)."""
    return b64encode(crypto.new_private_key())


def public_key(private_key_b64: str) -> str:
    """WireGuard ozel anahtardan acik anahtar turet."""
    return b64encode(crypto.x25519_public_key(b64decode(private_key_b64)))


def valid_private_key(text: str) -> bool:
    try:
        raw = b64decode(text)
        return len(raw) == 32 and raw != bytes(32)
    except Exception:
        return False


def valid_public_key(text: str) -> bool:
    try:
        raw = b64decode(text)
        return len(raw) == 32 and raw != bytes(32)
    except Exception:
        return False


def normalize_address(value: str, default: str = "") -> str:
    """WireGuard/sing-box netip.Prefix için çıplak IP'yi CIDR'ye çevirir."""
    text = str(value or "").strip()
    if not text:
        return default
    try:
        return str(ipaddress.ip_interface(text))
    except ValueError:
        return text


def parse_endpoint(host: str, port: int = 2408) -> Tuple[str, int]:
    """Cloudflare'in ``IPv4:0:2408`` gibi endpoint metinlerini temizler."""
    value = str(host or "").strip().strip("\"'")
    fallback = int(port or 2408)
    if not value:
        return "", fallback
    if value.startswith("["):
        close = value.find("]")
        if close > 0:
            suffix = value[close + 1:].lstrip(":")
            try:
                candidate = int(suffix)
                if 1 <= candidate <= 65535:
                    fallback = candidate
            except ValueError:
                pass
            return value[1:close], fallback
    parts = value.split(":")
    if len(parts) >= 2 and "." in parts[0]:
        try:
            candidate = int(parts[-1])
            if 1 <= candidate <= 65535:
                fallback = candidate
        except ValueError:
            pass
        return parts[0], fallback
    if len(parts) == 2:
        try:
            candidate = int(parts[1])
            if 1 <= candidate <= 65535:
                fallback = candidate
        except ValueError:
            pass
        return parts[0], fallback
    if value.endswith(":0"):
        value = value[:-2]
    return value, fallback


def clamp_private_key(text: str) -> str:
    """Anahtari WireGuard clamp kurallarina uydur (bazukali/elle yazilmis)."""
    raw = bytearray(b64decode(text))
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    return b64encode(bytes(raw))


# --------------------------------------------------------------------------
# Profil
# --------------------------------------------------------------------------

def parse_wgquick(text: str) -> "WireGuardProfile":
    """``.conf`` metnini profile cevir (modul seviyesi kisayol)."""
    return WireGuardProfile.parse_wgquick(text)


@dataclass
class WireGuardProfile:
    """Tek bir WARP WireGuard profili."""

    private_key: str
    address_v4: str
    address_v6: str = ""
    peer_public_key: str = WARP_PEER_PUBLIC_KEY
    endpoint_host: str = "162.159.192.1"
    endpoint_port: int = 2408
    keepalive: int = 25
    dns: str = "1.1.1.1, 1.0.0.1"
    mtu: int = 1280
    allowed_ips: str = "0.0.0.0/0, ::/0"
    # Orta-vekil / cikis ulkesi secimi icin istege bagli alanlar
    via_proxy: str = ""          # orn. socks5://host:1080
    exit_country: str = ""       # orn. DE (yalnizca bilgi amacli)
    endpoint_source: str = ""    # bu uç noktanin nereden geldigi

    def public_key(self) -> str:
        return public_key(self.private_key)

    def addresses(self) -> List[str]:
        out = []
        if self.address_v4:
            out.append(normalize_address(self.address_v4, "172.16.0.2/32"))
        if self.address_v6:
            out.append(normalize_address(self.address_v6, "2606:4700:110::1/128"))
        return out or [normalize_address(self.address_v4, "172.16.0.2/32")]

    def endpoint_parts(self) -> Tuple[str, int]:
        return parse_endpoint(self.endpoint_host, self.endpoint_port)

    def endpoint(self) -> str:
        host, port = self.endpoint_parts()
        if ":" in host and not host.startswith("["):
            return "[%s]:%d" % (host, port)
        return "%s:%d" % (host, port)

    def to_wgquick(self, table: str = "off", fwmark: Optional[str] = None) -> str:
        """wg-quick uyumlu ``.conf`` metni."""
        lines = [
            "[Interface]",
            "PrivateKey = %s" % self.private_key,
            "Address = %s" % ", ".join(self.addresses()),
            "DNS = %s" % self.dns,
            "MTU = %d" % self.mtu,
        ]
        if fwmark:
            lines.append("FwMark = %s" % fwmark)
        lines += [
            "",
            "[Peer]",
            "PublicKey = %s" % self.peer_public_key,
            "AllowedIPs = %s" % self.allowed_ips,
            "Endpoint = %s" % self.endpoint(),
            "PersistentKeepalive = %d" % self.keepalive,
        ]
        if self.via_proxy:
            lines.append("# CloudX: middle proxy = %s" % self.via_proxy)
            lines.append("# CloudX: beklenen cikis ulkesi = %s" % (self.exit_country or "?"))
        return "\n".join(lines) + "\n"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "WireGuardProfile":
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def parse_wgquick(cls, text: str) -> "WireGuardProfile":
        """``.conf`` metnini profile cevir (wgcf ciktisi dahil)."""
        section = None
        raw = {"interface": {}, "peer": {}}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].lower()
                continue
            if "=" not in line or section is None:
                continue
            key, _, value = line.partition("=")
            raw[section][key.strip().lower()] = value.strip()

        iface, peer = raw["interface"], raw["peer"]
        if "privatekey" not in iface:
            raise ValueError("profilde PrivateKey yok")
        endpoint = peer.get("endpoint", "162.159.192.1:2408")
        host, _, port = endpoint.rpartition(":")
        addresses = [a.strip() for a in iface.get("address", "").split(",") if a.strip()]
        v4 = next((a for a in addresses if "." in a), "")
        v6 = next((a for a in addresses if ":" in a), "")
        return cls(
            private_key=iface["privatekey"],
            address_v4=v4,
            address_v6=v6,
            peer_public_key=peer.get("publickey", WARP_PEER_PUBLIC_KEY),
            endpoint_host=host or "162.159.192.1",
            endpoint_port=int(port or 2408),
            keepalive=int(peer.get("persistentkeepalive", "25") or 25),
            dns=iface.get("dns", "1.1.1.1, 1.0.0.1"),
            mtu=int(iface.get("mtu", "1280") or 1280),
            allowed_ips=peer.get("allowedips", "0.0.0.0/0, ::/0"),
        )


# --------------------------------------------------------------------------
# Noise_IKpsk2 handshake initiation
# --------------------------------------------------------------------------

def _tai64n_now() -> bytes:
    """WireGuard zaman damgasi: (2^62 + unix_saniye) BE64 + nanosaniye BE32."""
    now = time.time()
    secs = int(now) + (1 << 62)
    nanos = int((now - int(now)) * 1_000_000_000)
    return struct.pack(">Q", secs) + struct.pack(">I", nanos)


def _mac1_key(peer_public_key: bytes) -> bytes:
    return crypto.blake2s_256(WG_LABEL_MAC1 + peer_public_key)


def build_handshake_initiation(local_private_key: str, peer_public_key: str,
                               sender_index: Optional[int] = None) -> bytes:
    """Gecerli bir WireGuard handshake initiation mesaji (148 bayt).

    Kullanilan yapı (wireguard-go CreateMessageInitiation ile birebir ayni):

        ck = BLAKE2s(Noise_IKpsk2_...)
        h  = BLAKE2s(ck || "WireGuard v1 zx2c4 Jason@zx2c4.com")
        h  = BLAKE2s(h  || peer_static_public)
        e  = rastgele gecici anahtar cifti
        ck = KDF1(ck, e_public)          # mixKey
        h  = BLAKE2s(h  || e_public)     # mixHash
        ck, k = KDF2(ck, DH(e_priv, peer_static_pub))
        encrypted_static = AEAD(k, 0^96, local_static_pub, aad=h)
        h  = BLAKE2s(h || encrypted_static)
        ck, k = KDF2(ck, DH(local_priv, peer_static_pub))
        encrypted_timestamp = AEAD(k, 0^96, tai64n, aad=h)
        h  = BLAKE2s(h || encrypted_timestamp)
        mac1 = BLAKE2s-128(msg[:116], key = BLAKE2s("mac1----" || peer_static_pub))
        mac2 = 0..0  (yalnizca sunucu yuklu ise dogrulanir)

    ``sender_index`` verilmezse rastgele uretilir.
    """
    local_priv = b64decode(local_private_key)
    peer_pub = b64decode(peer_public_key)

    chain = crypto.blake2s_256(WG_CONSTRUCTION)
    h = crypto.blake2s_256(chain, WG_IDENTIFIER)
    h = crypto.blake2s_256(h, peer_pub)

    e_priv = crypto.new_private_key()
    e_pub = crypto.x25519_public_key(e_priv)

    chain = crypto.kdf1(32, chain, e_pub)
    h = crypto.blake2s_256(h, e_pub)

    # es: DH(e_priv, peer_static)
    ss = crypto.x25519(e_priv, peer_pub)
    chain, key = crypto.kdf2(chain, ss)
    enc_static = crypto.aead_chacha20poly1305_encrypt(
        key, bytes(12), crypto.x25519_public_key(local_priv), aad=h)
    h = crypto.blake2s_256(h, enc_static)

    # ss: DH(local_static, peer_static)  (IKpsk2 "psk" adimi)
    ss = crypto.x25519(local_priv, peer_pub)
    chain, key = crypto.kdf2(chain, ss)
    ts = _tai64n_now()
    enc_ts = crypto.aead_chacha20poly1305_encrypt(key, bytes(12), ts, aad=h)
    h = crypto.blake2s_256(h, enc_ts)

    if sender_index is None:
        sender_index = struct.unpack("<I", os.urandom(4))[0]

    msg = struct.pack("<I", MSG_INITIATION_TYPE)
    msg += struct.pack("<I", sender_index & 0xFFFFFFFF)
    msg += e_pub
    msg += enc_static
    msg += enc_ts
    if len(msg) != MSG_INITIATION_SIZE - 32:
        raise AssertionError("beklenmeyen initiation uzunlugu: %d" % len(msg))

    mac1 = crypto.blake2s_mac(_mac1_key(peer_pub), msg, size=16)
    return msg + mac1 + bytes(16)


def parse_wg_message(data: bytes) -> dict:
    """Gelen UDP paketini siniflandir (handshake response / cookie reply)."""
    if len(data) < 4:
        return {"type": "unknown", "size": len(data), "kind": "unknown"}
    msg_type = struct.unpack("<I", data[:4])[0]
    info = {"type": msg_type, "size": len(data)}
    if msg_type == MSG_RESPONSE_TYPE and len(data) >= MSG_RESPONSE_SIZE:
        info["kind"] = "handshake_response"
        info["sender"] = struct.unpack("<I", data[4:8])[0]
        info["receiver"] = struct.unpack("<I", data[8:12])[0]
        info["ephemeral"] = crypto.blake2s_256(data[12:44])[:8].hex()
    elif msg_type == MSG_COOKIE_REPLY_TYPE and len(data) >= MSG_COOKIE_REPLY_SIZE:
        info["kind"] = "cookie_reply"
        info["receiver"] = struct.unpack("<I", data[4:8])[0]
    elif msg_type == MSG_TRANSPORT_TYPE:
        info["kind"] = "transport"
    else:
        info["kind"] = "unknown"
    return info
