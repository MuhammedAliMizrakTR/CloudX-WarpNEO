# Mimari

## Katmanlar

```
┌──────────────────────────────────────────────────────────────┐
│  cli.py  /  webui.py            (kullanıcı arayüzü)           │
├──────────────────────────────────────────────────────────────┤
│  exporters.py   wg-quick · sing-box · Xray · Clash.Meta      │
│  relay.py       hedef ülkedeki VPS için socat/iptables        │
│  proxies.py     ücretsiz SOCKS5 keşfi + UDP aktarım testi     │
├──────────────────────────────────────────────────────────────┤
│  endpoints.py   uç nokta envanteri + gerçek UDP tarayıcı      │
│  api.py         Cloudflare tüketici API istemcisi              │
│  store.py       profil deposu (JSON, 0600)                    │
├──────────────────────────────────────────────────────────────┤
│  wireguard.py   anahtarlar · profil · Noise_IKpsk2 el sıkışma │
│  crypto.py      X25519 · ChaCha20-Poly1305 · BLAKE2s · KDF    │
└──────────────────────────────────────────────────────────────┘
```

## Neden "saf Python" kripto?

Aracın hedefi "herkesin kolayca çalıştırabildiği" bir araç. `pip install`
gerektiren tek yol stdlib'dir. Ayrıca WireGuard'in el sıkışma mesajını
*kendimiz* üretebilmemiz için ChaCha20-Poly1305 + X25519 + BLAKE2s'e
ihtiyacımız var; hepsi bu pakette.

Maliyet: X25519 ~2-5 ms, AEAD ~0.1 ms (CPython 3.11). Tarayıcı 24 iş
parçacığı ile paralel çalıştığı için 30 uç nokta < 1 saniye.

### Doğrulama

| Primitive | Referans | Test dosyası |
|---|---|---|
| X25519 | `pynacl.crypto_scalarmult` vektörleri | `tests/test_crypto.py` |
| ChaCha20 keystream | RFC 8439 §2.4.2 | `tests/test_crypto.py` |
| ChaCha20-Poly1305 AEAD | `cryptography` üretimi | `tests/test_crypto.py` |
| Poly1305 | RFC 8439 test vektörü | `tests/test_crypto.py` |
| WireGuard MAC1 | wireguard-go `cookie.go` yapısı | `tests/test_wireguard.py` |
| Noise_IKpsk2 | wireguard-go `noise-protocol.go` | `tests/test_wireguard.py` |

## Veri akışı: kayıt

```
kullanıcı                cloudx                    Cloudflare
   │  cloudx register      │                            │
   │──────────────────────>│                            │
   │                       │ 1. X25519 anahtar çifti    │
   │                       │    üret (yerel)            │
   │                       │ 2. POST /v0aXXXX/reg       │
   │                       │    {key, model, tos, ...}  │
   │                       │───────────────────────────>│
   │                       │                            │ 3. cihaz kaydı
   │                       │<───────────────────────────│    + token
   │                       │ 4. addresses / peers /     │
   │                       │    endpoint çıkar          │
   │                       │ 5. ~/.cloudx-warpneo/      │
   │                       │    profiles.json (0600)    │
   │<──────────────────────│                            │
   │  OK, cihaz kaydedildi │                            │
```

Not: adım 2'de istek `api.cloudflareclient.com`'a gider. TLS'te **SNI
doğru hostname**'dir; sadece TCP bağlantısı IP'ye sabitlenebilir
(`--api-ip`). Bu, DNS zehirlenmesini atlatmak için gereklidir.

## Veri akışı: tarama

```
profil (private_key + peer_public_key)
        │
        ▼
build_handshake_initiation()  ──►  148 baytlık UDP paketi
        │
        ▼
   socket.sendto(hedef)  ──►  WARP uç noktası (anycast)
        │                              │
        │<──── tip 2 / tip 3 / yok ────┘
        ▼
   RTT + yanıt tipi kaydedilir
        │
        ▼
   pick_endpoint() → en iyi uc nokta → profile yazılabilir
```

## Depo biçimi

```json
{
  "version": 1,
  "active": "ef760e199dd2",
  "profiles": {
    "ef760e199dd2": {
      "id": "ef760e199dd2",
      "name": "cloudx",
      "device_id": "t.1234...",
      "token": "...",
      "license_key": "",
      "warp_plus": false,
      "profile": {
        "private_key": "...",
        "address_v4": "172.16.0.2/32",
        "address_v6": "2606:4700:110::1/128",
        "peer_public_key": "bmXOC+F1FxEMF9Dy8TKQF7HnwXH1Q0bKt3WJ3IqHhWY=",
        "endpoint_host": "162.159.192.1",
        "endpoint_port": 2408,
        "keepalive": 25,
        "dns": "1.1.1.1, 1.0.0.1",
        "mtu": 1280,
        "via_proxy": "",
        "exit_country": ""
      }
    }
  },
  "settings": { "api_version": "v0a5641", "client_version": "a-6.38.9-5641" }
}
```

Dosya izni `0600`. Konum `$CLOUDX_HOME` (varsayılan `~/.cloudx-warpneo`).

## Güvenlik notları

* Özel anahtarlar yalnızca yerelde üretilir ve depolanır; hiçbir yere
  gönderilmez (yalnızca *açık* anahtar API'ye gönderilir).
* `cloudx show` anahtarları maskeler; tam değer için
  `cloudx config -f json` (yerel dosyaya yazmak için `-o`).
* `--api-ip` kullanırken TLS sertifika doğrulaması açık kalır (SNI doğru).
- `verify_tls=False` yalnızca hata ayıklama içindir, üretimde kullanmayın.
