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
- [x] VPS relay scriptleri (`relay.py`) — **isteğe bağlı**, birincil yöntem değil
- [x] Dışa aktarıcılar: wg / sing-box / Xray / Clash.Meta / JSON
- [x] CLI: `sub add/list/fetch/use/remove` + `config/connect --sub` (19 komut)
- [x] Web arayüzünde abonelik bölümü (ekle / çek / kaldır)
- [x] `docs/USAGE.md` kullanım kılavuzu
- [x] Küratörlü abonelik kaynak listesi (`SUB_SOURCES`, `cloudx sub sources`)
- [x] Telegram `sn://subscription?<zlib>` kısayolu çözme
- [x] Çince ülke adları + kısaltmalar (`美国`, `爱沙尼亚`, `阿拉伯`)
- [x] IP coğrafyası ile ülke atama (`--locate`, ip-api.com, anahtarsız)
- [x] Ücretsiz abonelik (sub) proxy çözümleme + zincir (`subs.py`):
      vmess / vless / trojan / ss / ssr / socks5 / http / hysteria2 / tuic;
      base64 liste, düz URI listesi ve Clash YAML girişi; bayrak/kod/ad ile
      ülke tahmini; UDP sınıflandırma; sing-box `detour` + Xray `dialerProxy`
- [x] 148 birim testi

## v0.2.0

- [ ] Abonelik proxy'lerinin sürekli izlenmesi + otomatik sağlıklı proxy'ye geçiş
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
| Ücretsiz SOCKS5 / abonelik proxy'leri kararsız | Kamu kaynağı; ölür ve değişir | `sub fetch` listeyi her seferinde yeniler; sağlıklı proxy'ye geçiş (v0.2.0) |
| Saf Python X25519 yavaş | Stdlib | Paralellik; gerekirse `cryptography` opsiyonel hızlandırma |
| API sürümü değişebilir | Cloudflare | `--api-version` / `cloudx doctor` |

## Katkı

1. Fork + feature branch
2. `python3 -m unittest discover -s tests` geçmeli
3. Yeni kripto/API davranışı için mutlaka test vektörü ekle
4. Türkçe veya İngilizce dokümantasyon güncelle
