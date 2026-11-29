# CloudX-WarpNEO

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: GPL-2.0](https://img.shields.io/badge/license-GPL--2.0-green.svg)](../LICENSE)
[![Bağımlılık](https://img.shields.io/badge/bagimlilik-sifir-brightgreen.svg)]()

Cloudflare WARP'i **hesap açmadan**, normal bir VPN gibi kullanan araç.
Sıfır bağımlılık (yalnızca Python standart kütüphanesi), komut satırı ve
web arayüzü.

## Kurulum

```bash
pip install cloudx-warpneo        # veya:
python -m cloudx_warpneo --help   # depodan doğrudan
```

## Hızlı kullanım

```python
from cloudx_warpneo.api import WarpClient
from cloudx_warpneo.wireguard import new_private_key, public_key

client = WarpClient()
registration = client.register(public_key(new_private_key()), model="PC")

print(registration.device_id)
print(registration.config.addresses_v4)
print(registration.config.endpoints()[0].primary)
```

Uç nokta tarama:

```python
from cloudx_warpneo.endpoints import default_scan_targets, scan, pick_endpoint

results = scan(default_scan_targets(), private_key,
               registration.config.peer_public_key())
best = pick_endpoint(results)
print(best.target, best.rtt_ms)
```

Yapılandırma üretimi:

```python
from cloudx_warpneo.exporters import ExportOptions, export
from cloudx_warpneo.store import ProfileStore

record = ProfileStore().active()
text = export(record, "singbox", ExportOptions(exit_country="DE"))
```

## Modüller

| Modül | Sorumluluk |
|---|---|
| `crypto` | X25519, ChaCha20-Poly1305, BLAKE2s, KDF (saf Python) |
| `wireguard` | anahtarlar, profil, `Noise_IKpsk2` el sıkışması |
| `api` | Cloudflare tüketici API istemcisi |
| `store` | profil deposu |
| `endpoints` | uç nokta envanteri + UDP tarayıcı |
| `geo` | ülke/colo yardımcıları |
| `proxies` | SOCKS5 keşfi + UDP aktarım testi |
| `relay` | VPS relay scriptleri |
| `exporters` | istemci yapılandırmaları |
| `cli` / `webui` | arayüzler |
