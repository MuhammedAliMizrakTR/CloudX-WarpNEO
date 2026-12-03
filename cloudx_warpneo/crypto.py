"""Saf Python kriptografi primitifleri (bagimlilik yok).

Icindekiler
-----------
* X25519 (RFC 7748) - sabit nokta carpimi ve ECDH
* ChaCha20 + Poly1305 (RFC 8439) - AEAD
* BLAKE2s / MAC / HMAC yardimcilari - WireGuard KDF ve mesaj MAC'lari

Neden saf Python? Bu aracin amaci "herkesin kolayca calistirabildigi" bir
kutuphane. Kurulum gerektirmeyen tek yol stdlib. Yavas olabilir (X25519 ~ms
mertebesinde); tarama islemlerinde paralellik ile telafi edilir.
"""

from __future__ import annotations

import hashlib
import hmac
import os

# --------------------------------------------------------------------------
# BLAKE2s / KDF / MAC yardimcilari (WireGuard "Noise" yapisini kurabilmek icin)
# --------------------------------------------------------------------------

_BLAKE2S_OUT = 32


def blake2s_256(*parts: bytes) -> bytes:
    """BLAKE2s-256(birlestirilmis parcalar)."""
    h = hashlib.blake2s(digest_size=_BLAKE2S_OUT)
    for p in parts:
        h.update(p)
    return h.digest()


def blake2s_mac(key: bytes, data: bytes, size: int = 16) -> bytes:
    """Anahtarlanmis BLAKE2s (WireGuard MAC1/MAC2 yapisi)."""
    return hashlib.blake2s(data, digest_size=size, key=key).digest()


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    """HMAC-BLAKE2s256 (WireGuard HKDF)."""
    return hmac.new(key, data, hashlib.blake2s).digest()


def kdf1(out_len: int, key: bytes, input_bytes: bytes) -> bytes:
    """WireGuard KDF1 - tek cikti (chain key)."""
    prk = hmac_blake2s(key, input_bytes)
    return hmac_blake2s(prk, b"\x01")[:out_len]


def kdf2(key: bytes, input_bytes: bytes):
    """WireGuard KDF2 - (chain_key, anahtar) cifti."""
    prk = hmac_blake2s(key, input_bytes)
    t0 = hmac_blake2s(prk, b"\x01")
    t1 = hmac_blake2s(prk, t0 + b"\x02")
    return t0, t1


# --------------------------------------------------------------------------
# X25519 (RFC 7748)
# --------------------------------------------------------------------------

_P = 2 ** 255 - 19
_A24 = 121665
_BASE_POINT = 9


def _clamp_scalar(scalar: bytes) -> bytearray:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return k


def _unclamp_u(u: bytes) -> int:
    b = bytearray(u)
    b[31] &= 127  # en anlamli biti maskele
    return int.from_bytes(bytes(b), "little")


def x25519(scalar: bytes, u_coordinate: bytes) -> bytes:
    """X25519(sk, u) -> 32 bayt paylasilmis sir / acik anahtar.

    WireGuard'in curve25519.ScalarBaseMult / ScalarMult ile birebir ayni
    sonucu uretir (RFC 7748 Montgomery merdiveni).
    """
    if len(scalar) != 32 or len(u_coordinate) != 32:
        raise ValueError("x25519: 32 bayt anahtar ve 32 bayt u bekleniyor")
    k = _clamp_scalar(scalar)
    x1 = _unclamp_u(u_coordinate)

    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k[t >> 3] >> (t & 7)) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) % _P
        x3 = x3 * x3 % _P
        z3 = (da - cb) % _P
        z3 = z3 * z3 % _P
        z3 = x1 * z3 % _P
        x2 = aa * bb % _P
        z2 = e * ((aa + _A24 * e) % _P) % _P

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    result = x2 * pow(z2, _P - 2, _P) % _P
    return result.to_bytes(32, "little")


def x25519_public_key(private_key: bytes) -> bytes:
    """WireGuard ozel anahtari -> acik anahtar."""
    return x25519(private_key, bytes([_BASE_POINT] * 32))


def new_private_key() -> bytes:
    """Yeni, clamp'ed rastgele bir WireGuard ozel anahtari."""
    return _clamp_scalar(os.urandom(32))


# --------------------------------------------------------------------------
# ChaCha20 + Poly1305 (RFC 8439), IETF 96-bit nonce varyanti
# --------------------------------------------------------------------------

_MASK32 = 0xFFFFFFFF
_SIGMA = b"expand 32-byte k"


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & _MASK32) | (v >> (32 - c))


def _quarter_round(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _MASK32
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Tek 64 baytlik ChaCha20 blogu (IETF varyanti, 12 bayt nonce)."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("chacha20_block: 32 bayt anahtar / 12 bayt nonce")
    consts = struct_unpack_4(_SIGMA)
    k = struct_unpack_8(key)
    n = struct_unpack_3(nonce)
    state = [
        consts[0], consts[1], consts[2], consts[3],
        k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7],
        counter & _MASK32, n[0], n[1], n[2],
    ]
    w = list(state)
    for _ in range(10):
        _quarter_round(w, 0, 4, 8, 12)
        _quarter_round(w, 1, 5, 9, 13)
        _quarter_round(w, 2, 6, 10, 14)
        _quarter_round(w, 3, 7, 11, 15)
        _quarter_round(w, 0, 5, 10, 15)
        _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7, 8, 13)
        _quarter_round(w, 3, 4, 9, 14)
    out = [(w[i] + state[i]) & _MASK32 for i in range(16)]
    return struct_pack_16(out)


def chacha20_stream(key: bytes, nonce: bytes, data: bytes,
                    counter: int = 1) -> bytes:
    """ChaCha20 akis sifrelemesi (veri XOR anahtar akisi)."""
    if len(nonce) != 12:
        raise ValueError("chacha20_stream: 12 bayt nonce")
    out = bytearray()
    pos = 0
    blk = counter
    while pos < len(data):
        ks = chacha20_block(key, blk, nonce)
        chunk = data[pos:pos + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
        pos += len(chunk)
        blk = (blk + 1) & _MASK32
    return bytes(out)


def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    """Poly1305 (RFC 8439) - anahtarin ilk 16 bayti r, kalani s."""
    if len(key) != 32:
        raise ValueError("poly1305: 32 bayt anahtar")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    if len(data) % 16:
        return data + b"\x00" * (16 - len(data) % 16)
    return data


def aead_chacha20poly1305_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                                  aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 AEAD sifreleme -> ciphertext||tag (RFC 8439)."""
    if len(nonce) != 12:
        raise ValueError("aead: 12 bayt nonce")
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_stream(key, nonce, plaintext, counter=1)
    mac_input = (
        _pad16(aad) + _pad16(ct)
        + len(aad).to_bytes(8, "little")
        + len(ct).to_bytes(8, "little")
    )
    return ct + poly1305_mac(otk, mac_input)


def aead_chacha20poly1305_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                                  aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 AEAD cozme. Dogrulama basarisizsa None."""
    if len(nonce) != 12 or len(ciphertext) < 16:
        return None
    body, tag = ciphertext[:-16], ciphertext[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_input = (
        _pad16(aad) + _pad16(body)
        + len(aad).to_bytes(8, "little")
        + len(body).to_bytes(8, "little")
    )
    if not hmac.compare_digest(poly1305_mac(otk, mac_input), tag):
        return None
    return chacha20_stream(key, nonce, body, counter=1)


def constant_time_eq(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


# --------------------------------------------------------------------------
# struct yardimcilari (import dongusunu ve gereksiz bagimliliklari onlemek icin)
# --------------------------------------------------------------------------

def struct_unpack_4(data: bytes):
    import struct
    return struct.unpack("<4I", data)


def struct_unpack_8(data: bytes):
    import struct
    return struct.unpack("<8I", data)


def struct_unpack_3(data: bytes):
    import struct
    return struct.unpack("<3I", data)


def struct_pack_16(words):
    import struct
    return struct.pack("<16I", *words)
