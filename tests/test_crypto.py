"""Kripto primitifleri icin birim testleri.

X25519 ve ChaCha20-Poly1305 vektorleri, bu depodaki implementasyon
dogrulanirken `cryptography` / `pynacl` kutuphaneleriyle uretilmistir
(bkz. tests/README.md). Bu sayede saf Python implementasyonun referans
kutuphanelerle ayni ciktiyi urettigi kanitlanir.
"""

from __future__ import annotations

import unittest

from cloudx_warpneo import crypto


# --- X25519 vektorleri (pynacl crypto_scalarmult ile uretildi) -------------
X25519_VECTORS = [
    {
        "a_priv": "60ceed9da685cdf67e361e029cbf086f4e28bcf8ff4fbe2035f6a1b19964217f",
        "a_pub": "cab85160a85bca34c200bec8c03a69888c1bd8b2c8933fdd197f4729bd788b19",
        "b_priv": "e0e26d72a43ac9c0f08464af845f9356be150a0ce4970084baf00e7522ad797b",
        "b_pub": "6c27563c586507229a8358d6a5bdf4accf7ea8cfd0ec04eba3c2097a6235ad6f",
        "shared": "ebe47e9b96c95e0fed81639d3aa7314a7298c443aed90697cdef9ee6ceaa2217",
    },
    {
        "a_priv": "80c6a2463ef6886c75e698586712dd545a7d2708ab0887cbc406d8e33e215573",
        "a_pub": "42c7146d2547c0ca749e709cc113d0853d39d6e110796417e53f8a8de6c7e640",
        "b_priv": "60e0b122a938fc28e3f5a23dc3bc30c0198355e64f6b9681d27dd76d652f3447",
        "b_pub": "763c09ba6f6c7905447eaee092f0b77dcfb70275c0fd70a3c9fb9037c962e971",
        "shared": "d0de374a13a2da8a5bdcc18d1289af097fe4c55fa05ea4d19e98f362fdb92917",
    },
    {
        "a_priv": "c0f1f80b825fb132299b4f04dd63246c26e40ca60a60fc87ac3b2fb51f63c454",
        "a_pub": "2a8bb24c5ccf12d55ee6e5810fa556151b72948ee43c33e9e771665b714cf21d",
        "b_priv": "70de25521f53202efa92b39efbe08534c9351d13b7bd76c30839622984377b79",
        "b_pub": "3bad016816b1e53b0e401fa0bd682d7b7259567d868e6be2161971966d463066",
        "shared": "a932245e01ff1d11595abdc17e2f8a8bf7e1ed7f8eadb7b379264907d450b84d",
    },
]

# --- ChaCha20 / AEAD vektorleri (cryptography ile uretildi) ----------------
CHACHA_KEY = bytes(range(32))
CHACHA_NONCE = bytes.fromhex("000000000000004a00000000")
CHACHA_KS64 = ("224f51f3401bd9e12fde276fb8631ded8c131f823d2c06e27e4fcaec9ef3cf78"
               "8a3b0aa372600a92b57974cded2b9334794cba40c63e34cdea212c4cf07d41b7")

AEAD_KEY2 = bytes(range(32, 64))
AEAD_NONCE2 = bytes(range(12))
AEAD_PT2 = bytes(range(48))
AEAD_AAD2 = b"header-aad"
AEAD_CT2 = ("d03bcb3ca52d48d1d203b1e7b1a5995af1a0466a61bb386a2e12d189a2c4ea15"
            "e9e4272b0868e6b95b9dfa135a77dba6")
AEAD_TAG2 = "7fb2a6d47676a52a918b6f1bc88f95af"

AEAD_KEY3 = bytes.fromhex(
    "fe0e112bf777789a700662a2163877ebe62278fbb5cf8b269fa204017dae847f")
AEAD_NONCE3 = bytes(12)
AEAD_AAD3 = bytes.fromhex(
    "6c7bc281a8c7b2be9cf32ad93392a5fa124b744efb03dc400fa90361e68f747c")
AEAD_PT3 = bytes.fromhex(
    "9ca6d7004aedd5964763bba57ef1714070ebc409ae88773f8ff36e0c34ea8339")
AEAD_CT3 = ("494f2159766d4be99932b913a7f318a854e6b9f57736dac113f411d9e653bdbe")
AEAD_TAG3 = "607a69e6f7bff36301f4460b648d414a"


class TestX25519(unittest.TestCase):
    def test_vectors(self):
        for index, vector in enumerate(X25519_VECTORS):
            with self.subTest(vector=index):
                a_priv = bytes.fromhex(vector["a_priv"])
                b_pub = bytes.fromhex(vector["b_pub"])
                self.assertEqual(
                    crypto.x25519(a_priv, b_pub).hex(), vector["shared"])

    def test_public_key_derivation(self):
        for index, vector in enumerate(X25519_VECTORS):
            with self.subTest(vector=index):
                priv = bytes.fromhex(vector["a_priv"])
                self.assertEqual(crypto.x25519_public_key(priv).hex(),
                                 vector["a_pub"])

    def test_clamping_is_applied(self):
        """Clamp edilmemis anahtar, clamp edilmis anahtar gibi davranir."""
        base = bytes(range(1, 33))
        noisy = bytearray(base)
        noisy[0] |= 0b111        # clamp sonrasi sifirlanir
        noisy[31] |= 0b10000000  # clamp sonrasi sifirlanir
        noisy[31] &= 0b10111111  # clamp sonrasi set edilir
        point = bytes([9] * 32)
        self.assertEqual(crypto.x25519(bytes(noisy), point),
                         crypto.x25519(base, point))

    def test_symmetry_random(self):
        for _ in range(5):
            a = crypto.new_private_key()
            b = crypto.new_private_key()
            pa = crypto.x25519_public_key(a)
            pb = crypto.x25519_public_key(b)
            self.assertEqual(crypto.x25519(a, pb), crypto.x25519(b, pa))

    def test_invalid_length(self):
        with self.assertRaises(ValueError):
            crypto.x25519(b"short", b"short")


class TestChaCha(unittest.TestCase):
    def test_keystream(self):
        """RFC 8439 §2.4.2 keystream (block counter = 1)."""
        keystream = crypto.chacha20_block(CHACHA_KEY, 1, CHACHA_NONCE)
        self.assertEqual(keystream.hex(), CHACHA_KS64)

    def test_keystream_block_zero_is_poly1305_key(self):
        """Counter=0 blogu Poly1305 anahtari uretmek icin kullanilir."""
        block = crypto.chacha20_block(CHACHA_KEY, 0, CHACHA_NONCE)
        self.assertEqual(len(block), 64)
        self.assertNotEqual(block, crypto.chacha20_block(CHACHA_KEY, 1,
                                                        CHACHA_NONCE))

    def test_stream_matches_block(self):
        data = bytes(200)
        stream = crypto.chacha20_stream(CHACHA_KEY, CHACHA_NONCE, data,
                                        counter=1)
        self.assertEqual(stream[:64].hex(), CHACHA_KS64)
        self.assertEqual(len(stream), 200)

    def test_aead_with_aad(self):
        blob = crypto.aead_chacha20poly1305_encrypt(
            AEAD_KEY2, AEAD_NONCE2, AEAD_PT2, AEAD_AAD2)
        self.assertEqual(blob[:-16].hex(), AEAD_CT2)
        self.assertEqual(blob[-16:].hex(), AEAD_TAG2)

    def test_aead_zero_aad(self):
        blob = crypto.aead_chacha20poly1305_encrypt(
            AEAD_KEY3, AEAD_NONCE3, AEAD_PT3, AEAD_AAD3)
        self.assertEqual(blob[:-16].hex(), AEAD_CT3)
        self.assertEqual(blob[-16:].hex(), AEAD_TAG3)

    def test_roundtrip(self):
        for length in (0, 1, 15, 16, 17, 64, 100):
            data = bytes((i * 7) % 256 for i in range(length))
            key = bytes((i * 3) % 256 for i in range(32))
            nonce = bytes((i * 5) % 256 for i in range(12))
            aad = b"aad-%d" % length
            blob = crypto.aead_chacha20poly1305_encrypt(key, nonce, data, aad)
            self.assertEqual(
                crypto.aead_chacha20poly1305_decrypt(key, nonce, blob, aad), data)

    def test_tamper_detection(self):
        blob = bytearray(crypto.aead_chacha20poly1305_encrypt(
            AEAD_KEY2, AEAD_NONCE2, AEAD_PT2, AEAD_AAD2))
        blob[0] ^= 0xFF
        self.assertIsNone(crypto.aead_chacha20poly1305_decrypt(
            AEAD_KEY2, AEAD_NONCE2, bytes(blob), AEAD_AAD2))

    def test_wrong_aad_detection(self):
        blob = crypto.aead_chacha20poly1305_encrypt(
            AEAD_KEY2, AEAD_NONCE2, AEAD_PT2, AEAD_AAD2)
        self.assertIsNone(crypto.aead_chacha20poly1305_decrypt(
            AEAD_KEY2, AEAD_NONCE2, blob, b"baska-aad"))

    def test_poly1305_rfc8439(self):
        """RFC 8439 Poli1305 test vektoru."""
        key = bytes.fromhex(
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        msg = b"Cryptographic Forum Research Group"
        self.assertEqual(crypto.poly1305_mac(key, msg).hex(),
                         "a8061dc1305136c6c22b8baf0c0127a9")


class TestBlakeHelpers(unittest.TestCase):
    def test_kdf_deterministic(self):
        a = crypto.kdf1(32, b"chain", b"input")
        b = crypto.kdf1(32, b"chain", b"input")
        self.assertEqual(a, b)
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, crypto.kdf1(32, b"chain", b"input2"))

    def test_kdf2(self):
        t0, t1 = crypto.kdf2(b"chain", b"input")
        self.assertEqual(len(t0), 32)
        self.assertEqual(len(t1), 32)
        self.assertNotEqual(t0, t1)

    def test_blake2s_mac(self):
        mac = crypto.blake2s_mac(b"0" * 32, b"data")
        self.assertEqual(len(mac), 16)
        self.assertEqual(mac, crypto.blake2s_mac(b"0" * 32, b"data"))


if __name__ == "__main__":
    unittest.main()
