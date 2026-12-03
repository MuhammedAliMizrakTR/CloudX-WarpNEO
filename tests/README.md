# Test vektörlerinin kökeni

Bu depodaki kripto testleri, saf Python implementasyonun **referans
kütüphanelerle** aynı çıktıyı ürettiğini kanıtlar. Vektörler şöyle
üretildi:

```python
# X25519 — PyNaCl (libsodium)
from nacl.bindings import crypto_scalarmult
pair = lambda: (clamp(os.urandom(32)), crypto_scalarmult(clamp(...), bytes([9]*32)))
shared = crypto_scalarmult(a_priv, b_pub)

# ChaCha20 / Poly1305 / AEAD — cryptography
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
```

Üretilen değerler `tests/test_crypto.py` içine sabit (hard-coded)
olarak yazıldı; testler çalışırken hiçbir dış kütüphaneye ihtiyaç
duyulmaz.

Ayrıca RFC 8439 §2.4.2 (ChaCha20 keystream) ve RFC 8439 (Poly1305) resmî
test vektörleri de kullanılır.

WireGuard MAC1 / Noise_IKpsk2 yapısı `wireguard-go` kaynak kodu
(MIT lisans, `device/noise-protocol.go`, `device/cookie.go`,
`device/noise-helpers.go`) ile karşılaştırılarak doğrulandı.
