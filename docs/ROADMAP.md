# Yol haritası

## v0.1.0 (bu sürüm)

- [x] Hesapsız cihaz kaydı (`api.py`)
- [x] Saf Python kripto: X25519, ChaCha20-Poly1305, BLAKE2s, KDF (`crypto.py`)
- [x] WireGuard profil + wg-quick çıktısı (`wireguard.py`)
- [x] Noise_IKpsk2 el sıkışma üretimi (`wireguard.py`)
- [x] Gerçek UDP uç nokta tarayıcı (`endpoints.py`)
- [x] API IP sabitleme + SOCKS5/HTTP-CONNECT vekil (`api.py`)
- [x] Ülke/colo doğrulama (`geo.py`)
- [x] Ücretsiz SOCKS5 keşfi + UDP aktarım testi (`proxies.py`)
- [x] VPS relay scriptleri (`relay.py`)
- [x] Dışa aktarıcılar: wg / sing-box / Xray / Clash.Meta / JSON
- [x] CLI (18 komut) + tek dosyalık web arayüzü
- [x] 100 birim testi

## v0.2.0

- [ ] `cloudx remove-device <id>` — bulut kaydını silme (API DELETE)
- [ ] `cloudx backup` / `restore` — profilleri şifreli dışa/içe aktarma
- [ ] Daha zengin Cloudflare colo haritası (tüm DC'ler, otomatik güncelleme)
- [ ] `--protocol` seçimi: WireGuard / MASQUE (HTTP/3) / IKEv2
- [ ] Android (Termux) tek dokunuşla kurulum profili
- [ ] Windows kurulum scripti (PowerShell)

## v0.3.0

- [ ] UDP-over-TCP taşıma (UDP engelli ağlar için)
- [ ] Otomatik "en iyi uç nokta" seçimi + yeniden bağlanma
- [ ] Bağlantı kalitesi günlüğü (RTT geçmişi)
- [ ] Birden fazla profil ile hızlı geçiş (`cloudx use` + hot reload)
- [ ] Katkı rehberi + CI (GitHub Actions: unittest + ruff)

## Bilinen sınırlar

| Sınır | Nedeni | Çözüm |
|---|---|---|
| Çıkış ülkesi seçilemez (doğrudan) | Anycast tasarımı | Orta-vekil / relay |
| WARP+ ücretsiz değil | Ticari ürün | Lisans anahtarı |
| Ücretsiz SOCKS5 vekiller kararsız | Kamu kaynağı | VPS relay |
| Saf Python X25519 yavaş | Stdlib | Paralellik; gerekirse `cryptography` opsiyonel hızlandırma |
| API sürümü değişebilir | Cloudflare | `--api-version` / `cloudx doctor` |

## Katkı

1. Fork + feature branch
2. `python3 -m unittest discover -s tests` geçmeli
3. Yeni kripto/API davranışı için mutlaka test vektörü ekle
4. Türkçe veya İngilizce dokümantasyon güncelle
