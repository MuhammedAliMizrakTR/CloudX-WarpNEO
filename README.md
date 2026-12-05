# CloudX-WarpNEO

**Cloudflare WARP'i hesap açmadan, normal bir VPN gibi kullanan araç.**

Cloudflare'in WARP ağını (WireGuard tabanlı, anycast) tersine mühendislik
yöntemleriyle kullanmak için yazılmış, **sıfır bağımlılıklı** (yalnızca
Python 3.9+ standart kütüphanesi) bir araç takımı. Komut satırı arayüzü ve
tek dosyalık yerel web arayüzü içerir.

> **Durum:** fonksiyonel / erken sürüm (0.1.18). 198 Python ve 60 Android birim testi geçiyor.
> Lisans: GPL-2.0 (depodaki `LICENSE` ile aynı).

**Android:** No-root, Material 3 Expressive arayüzlü WARP + ücretsiz proxy zinciri uygulaması için [`android/README.md`](android/README.md) dosyasına bakın. Android 7+ (API 24), Android 17/API 37 hedefi.

---

## 1. Bu proje ne yapar, ne yapmaz?

### Yapar

| Özellik | Açıklama |
|---|---|
| **Hesapsız cihaz kaydı** | Cloudflare'in *tüketici* (consumer) WARP API'sine doğrudan cihaz kaydı. E-posta, şifre, Zero Trust aboneliği, WARP+ lisansı **gerekmez**. |
| **WireGuard profili üretimi** | Kayıttan dönen adres/anahtar/uc-nokta bilgisiyle `wg-quick` uyumlu profil. |
| **Çoklu istemci desteği** | `wg-quick`, sing-box, Xray-core, Clash.Meta yapılandırmaları üretir. |
| **Gerçek uç nokta taraması** | WARP uç noktalarına **geçerli bir WireGuard el sıkışması** gönderip yanıtı ölçer (bkz. §5). Sansürlü ağda hangi IP/port açık, protokol düzeyinde tespit edilir. |
| **Çıkış ülkesi seçimi** | Ücretsiz abonelik (sub) proxy zinciri, ücretsiz SOCKS5 orta-vekil veya isteğe bağlı VPS relay. **Sunucu kirmanız gerekmez.** Bkz. §4. |
| **Sansür dayanıklılığı** | API IP sabitleme (DNS zehirlenmesi), vekil üzerinden kayıt, ToS/hatayı insan okunur ipuçlarına çeviren hata ayıklama. |
| **Yerel web arayüzü** | Tarayıcıdan tek tıkla kayıt, yapılandırma indirme, tarama, doğrulama. |

### Yapmaz / yapamaz

* **Anycast'i "devre dışı bırakamaz."** Cloudflare'in WARP uç noktaları
  (`162.159.192.0/24`, `engage.cloudflareclient.com`) anycast'tir; trafiği
  hangi veri merkezine gönderirseniz çıkış oradan yapılır. Bunu
  değiştiremezsiniz — ancak *giriş noktasını* değiştirebilirsiniz (§4).
* **WARP çıkış IP'sini seçemez.** WARP bir "konum gizleme" aracı değil,
  "ağ kısıtlıysa geç" aracıdır. Çıkış IP'si size ait değildir.
* **WARP+ hızlandırmasını ücretsiz veremez.** WARP+ (Argo) bir lisans
  anahtarı ister; ücretsiz katman "free"tır.
* **Cloudflare'un kendi sunucularına saldırmaz.** Araç, kamuya açık
  istemci API'sini kullanır; hiçbir kimlik doğrulama atlama, brute-force
  veya taramadan kaçınma yöntemi içermez.

---

## 2. Neden "Trojan + Worker" yöntemi boşa çıktı?

Aldığın **"Network Access Not Allowed"** hatasının nedeni şu: Cloudflare
**Workers**, başka Cloudflare altyapısındaki hedeflere (`api.cloudflareclient.com`,
WARP uç noktaları gibi) `fetch()` yapamaz. Worker, Cloudflare'ın *iç*
ağındaki hedeflere istek gönderdiğinde kenar (edge) katmanı isteği reddeder.
Yani Worker'ı "WARP'e giden köprü" olarak kullanamazsınız.

Ayrıca Worker'lar yalnızca HTTP isteği yapabilir; WireGuard'in **UDP**
paketlerini taşıyamaz.

Doğru yaklaşım: kaydı **doğrudan** (ya da normal bir SOCKS5 vekil
üzerinden) yapın, UDP'yi Worker'a değil hedef ülkedeki bir VPS'e ya da
UDP aktarımı yapabilen bir SOCKS5 vekile yönlendirin.

Ayrıntılar: [`docs/WHY-TROJAN-WORKER-FAILED.md`](docs/WHY-TROJAN-WORKER-FAILED.md)

---

## 3. Hızlı başlangıç

```bash
# 1) Kur (yalnızca Python 3.9+ gerekir, pip paketi kurmaz)
curl -fsSL https://raw.githubusercontent.com/MuhammedAliMizrakTR/CloudX-WarpNEO/main/install.sh | bash

# 2) Hesapsız cihaz kaydı
cloudx register

# 3) Tuneli aç (Linux; wireguard-tools gerekir)
sudo cloudx connect

# 4) Çıkış noktasını doğrula
cloudx trace
```

Hiç kurulum istemezseniz:

```bash
git clone https://github.com/MuhammedAliMizrakTR/CloudX-WarpNEO
cd CloudX-WarpNEO
python3 -m cloudx_warpneo register
```

### Ücretsiz abonelik ile ülke seçimi (VPS gerekmez)

```bash
cloudx sub sources               # test edilmiş ücretsiz kaynakları gör
cloudx sub sources miladtahanian # en büyük listeyi ekle (315+ proxy)
cloudx sub fetch --locate --country DE
# ya da kendi linkiniz:
cloudx sub add https://example.com/free-sub       # ücretsiz abonelik ekle
cloudx sub fetch --country DE                     # Almanya çıkışlı proxy'ler
cloudx config -f singbox --sub https://example.com/free-sub \
    --country DE -o cloudx-de.json                # zincir: WARP ← orta hop
```

### Web arayüzü ile

```bash
cloudx serve --host 0.0.0.0 --port 8787
# Tarayıcıdan http://127.0.0.1:8787
```

---

## 4. Çıkış ülkesi seçimi (gerçekçi yöntemler)

WARP'in çıkış ülkesi, trafiğin Cloudflare ağına **girdiği** nokta
tarafından belirlenir. Ülke seçmek için giriş noktasını değiştirmeniz
gerekir:

| Yöntem | Kararlı mı? | Maliyet | Sunucu | Komut |
|---|---|---|---|---|
| **Ücretsiz abonelik (sub) proxy zinciri** | ⚠️ Ücretsiz proxy'ler döner, ama **VPS gerekmez** | Ücretsiz | ❌ | `cloudx config -f singbox --sub <link> --country DE` |
| **SOCKS5 orta-vekil zinciri** | ⚠️ Ücretsiz vekiller kararsız | Ücretsiz/ücretli | ❌ | `cloudx connect --runner singbox --via socks5://host:port` |
| Hedef ülkede VPS + relay | ✅ Evet | ~3-5 €/ay | ⚠️ Gerekir | `cloudx relay --country DE` |
| **Doğrudan WARP** | ➖ En yakın veri merkezi | Ücretsiz | ❌ | `cloudx connect` |

> **Kabul kriteri: sunucusuz.** Bu proje VDS/VPS kullanımını zorunlu
> tutmaz. Yöntem A ve B tamamen ücretsiz topluluk kaynaklarıyla çalışır;
> VPS relay yalnızca *isteğe bağlı* bir seçenektir.

### Yöntem A: Ücretsiz abonelik (sub) proxy — VPS gerekmez

```bash
# GitHub'da paylaşılan ücretsiz abonelik linkini ekle
cloudx sub add https://example.com/free-sub

# Almanya çıkışlı proxy'leri listele
cloudx sub fetch --country DE

# Zinciri kur: abonelik proxy'si orta hop, WARP onun arkasında
cloudx config -f singbox --sub https://example.com/free-sub --country DE -o cloudx-de.json
```

`cloudx sub`; base64 liste, düz URI listesi ve Clash YAML formatındaki
abonelikleri çözebilir. Desteklenen şemalar: `vmess`, `vless`, `trojan`,
`ss`, `ssr`, `socks5`, `http(s)`, `hysteria2`, `tuic`. Ülke bilgisi bayrak
emojisinden (`🇩🇪`), kod biçiminden (`DE-01`, `NL_02`) veya
tam adından (`Germany`, `Netherlands`) okunur.

Üretilen sing-box yapılandırmasında `warp` outbound'unun `detour` alanı
`exit-proxy` olur; Xray çıktısında `dialerProxy`. Clash.Meta zinciri
desteklemez ve açıkça **sing-box kullanmanızı ister**.

> ⚠️ **UDP şarttır.** WARP, WireGuard olduğu için UDP taşımayan bir proxy
> üzerinden çalışmaz. `cloudx sub fetch --udp-only` UDP taşıyabilenleri
> (socks5 / ss / trojan / vless / vmess / hysteria2 / tuic) bırakır; VLESS ve
> VMess'te UDP, sing-box tarafından TCP akışı içinde XUDP/packet-addr ile
> taşınır. XHTTP/KCP transport'lu ve SSR düğümleri sing-box'ta yoktur ve
> elenir. Bir ülkede hiç UDP taşıyıcı yoksa bağlantı kurulamaz.

### Yöntem B: SOCKS5 orta-vekil

```bash
# Hedef ülkede, UDP aktarımı yapabilen vekil bul:
cloudx proxies --country DE --limit 10

# Zinciri kur (sing-box gerektirir):
cloudx connect --runner singbox --via socks5://<host:port>
```

`cloudx proxies`, ücretsiz SOCKS5 listelerini çeker, her vekilin
**ülkesini Cloudflare trace üzerinden belirler** ve UDP aktarımını
`1.1.1.1` DNS ile test eder — yani WARP taşıyabilecek vekilleri ayıklar.

### Yöntem C: VPS relay — isteğe bağlı

Sunucusuz yöntemler yeterli olmadığında (sürekli çalışan kararlı çıkış
istediğinde) klasik relay yine kullanılabilir:

```bash
# Hedef ülkede VPS (örn. Almanya):
cloudx relay --country DE -o relay.sh && bash relay.sh

# İstemcide:
cloudx connect --endpoint-host <VPS_IP> --endpoint-port 2408
cloudx trace      # colo=FRA olmalı
```

Ayrıntılar: [`docs/COUNTRY-SELECTION.md`](docs/COUNTRY-SELECTION.md),
kullanım kılavuzu: [`docs/USAGE.md`](docs/USAGE.md)

---

## 5. Uç nokta taraması nasıl çalışır?

WARP uç noktaları yalnızca **kayıtlı** açik anahtarların el sıkışmasını
yanıtlar. Bu yüzden "ping" işe yaramaz. CloudX, protokol düzeyinde geçerli
bir WireGuard el sıkışma başlatma mesajı üretir:

```
Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s
  ck = BLAKE2s(konstrüksiyon)
  h  = BLAKE2s(ck || "WireGuard v1 zx2c4 Jason@zx2c4.com" || peer_static)
  e  = rastgele geçici anahtar çifti
  ... es / ss DH adımları, ChaCha20-Poly1305 ile şifreli static + timestamp
  mac1 = BLAKE2s-128(msg[:116], key = BLAKE2s("mac1----" || peer_static))
```

Yanıtlar:

* **Tip 2 (handshake response)** → uç nokta canlı ve cihazınız kabul
  ediliyor. ✅
* **Tip 3 (cookie reply)** → uç nokta canlı, sunucu yüklü. ⚠️
* **Yanıt yok** → engelli / UDP kapalı / anycast yolu kapalı. ❌

Bu sayede sansürlü ağda hangi WARP IP+port kombinasyonunun açık olduğunu
*gerçekten* ölçersiniz.

```bash
cloudx scan                      # bilinen tüm uç noktalar
cloudx scan --ports 2408,500     # birden fazla port
cloudx scan --apply              # en iyi uç noktayı profile yaz
```

---

## 6. Komut referansı

```
cloudx register [-n AD] [-m MODEL] [--license KEY] [--via socks5://...]
                [--api-ip IP] [--api-version v0aXXXX] [--yes]
cloudx list                      # profiller
cloudx use <id|ad>               # aktif profil
cloudx show [id]                 # detay (anahtarlar maskelenmiş)
cloudx rm <id>
cloudx import <dosya.conf>       # wg-quick profili içe aktar

cloudx config -f wg|singbox|xray|clash|json [-o DOSYA] [--print]
                [--country CC] [--via socks5://...] [--sub URL|AD]
                [--endpoint-host IP] [--endpoint-port P]
                [--interface AD] [--dns ...] [--mtu N]
cloudx connect [--runner wg|singbox|xray|print] [--iface cloudx0]
                [--country CC] [--via ...] [--sub URL|AD]
                [--endpoint-host IP] [--dry-run]
cloudx disconnect [--iface cloudx0]

cloudx check [--country CC]      # bağlantı + çıkış doğrulama
cloudx trace [--json]            # cdn-cgi/trace
cloudx scan [--ports ...] [--hosts ...] [--apply]
cloudx endpoints                 # API'den güncel uç noktalar
cloudx license <KEY>             # WARP+ lisansı uygula

cloudx proxies --country CC      # ülkeye göre orta-vekil bul

cloudx sub add <URL|sn://> [-n AD]   # abonelik/Telegram kısayolu ekle
cloudx sub sources [AD]         # bilinen ücretsiz kaynakları göster/ekle
cloudx sub list                  # ekli abonelikleri göster
cloudx sub fetch [AD] [--country CC] [--udp-only] [--limit N] [--locate]
                                 # abonelikten proxy çek, ülke özeti göster
                                 # --locate: ülkesi yazılmayanların IP'sinden öğren
cloudx sub use <URL|AD>          # aboneliği aktif yap
cloudx sub remove <URL|AD>       # aboneliği kaldır

cloudx relay --country CC [-o relay.sh] [--method socat|iptables]   # isteğe bağlı

cloudx serve [--host 0.0.0.0] [--port 8787]   # web arayüzü
cloudx doctor                    # ortam denetimi
```

---

## 7. Mimari

```
cloudx_warpneo/
├── crypto.py       X25519, ChaCha20-Poly1305, BLAKE2s/MAC/KDF (saf Python)
├── wireguard.py    anahtarlar, profil, wg-quick çıktısı, Noise_IKpsk2 el sıkışması
├── api.py          Cloudflare tüketici API (kayıt, client_config, lisans, trace)
│                   + IP sabitleme/SNI + SOCKS5/HTTP-CONNECT vekil desteği
├── store.py        profil deposu (~/.cloudx-warpneo, 0600 izinli)
├── endpoints.py    uç nokta envanteri + gerçek UDP tarayıcı
├── geo.py          ülke kodları (TR+EN), colo→ülke eşlemesi, çıkış doğrulama
├── subs.py         ücretsiz abonelik çözümleme (vmess/vless/trojan/ss/ssr/
│                   socks5/http/hysteria2/tuic), ülke tahmini, UDP sınıfı,
│                   canlılık testi, sing-box/Xray outbound üretimi, SubStore
├── proxies.py      ücretsiz SOCKS5 listeleri + UDP aktarım testi
├── relay.py        hedef ülkedeki VPS için relay scriptleri
├── exporters.py    wg / sing-box / Xray / Clash / JSON çıktıları
│                   (sing-box: detour, Xray: dialerProxy zinciri)    wg / sing-box / Xray / Clash.Meta / JSON üreticileri
├── cli.py          komut satırı arayüzü
└── webui.py        tek dosyalık yerel web arayüzü (stdlib http.server)
```

**Bağımlılık yok.** Kriptografinin tamamı (X25519, ChaCha20, Poly1305,
BLAKE2s, HMAC, Noise el sıkışması) bu paket içinde, saf Python olarak
yazıldı ve referans kütüphanelere (`pynacl`, `cryptography`) karşı test
vektörleriyle doğrulandı.

Ayrıntılar: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

---

## 8. Testler

```bash
python3 -m unittest discover -s tests -v
```

176 test: kripto vektörleri (RFC 7748 / RFC 8439), WireGuard MAC1 doğrulama,
el sıkışma mesaj yapısı, API ayrıştırma & hata ipuçları, profil deposu,
tüm dışa aktarıcılar, ülke/colo doğrulama, `sn://`, Çince ülke adları,
IP coğrafyası ve ücretsiz abonelik zinciri.

---

## 9. Sansürlü ağda kayıt yapamıyorsanız

```bash
# a) DNS zehirlenmesi: API'yi IP'ye sabitle
cloudx register --api-ip 104.19.236.24

# b) API tamamen engelli: çalışan bir vekil üzerinden kayıt yap
cloudx register --via socks5://calisan-vekil:1080

# c) API sürümü değişti
cloudx register --api-version v0aXXXX --client-version a-X.Y.Z-NNNN

# d) Ne olduğunu anlamak için
cloudx doctor
```

---

## 10. Yasal / etik not

* Bu proje Cloudflare ile **ilişkili değildir**. WARP kullanımı Cloudflare
  [Uygulama Koşulları](https://www.cloudflare.com/application/terms/)'na
  tabidir; kayıt sırasında koşulları kabul etmeniz gerekir.
* Amaç: sansürlenmiş ağlarda erişimi sağlamak ve WARP protokolünü
  öğrenmek. Başkalarının hesaplarına/loglarına erişim, ağ saldırısı veya
  kimlik doğrulama atlama **kapsam dışıdır** ve desteklenmez.
- Cloudflare'in API sürümleri zamanla değişir; `cloudx doctor` ve
  `--api-version` ile güncelleyin.

---

## 11. Yol haritası

- [ ] `cloudx remove-device` (bulut kaydını silme)
- [ ] UDP-over-TCP / MASQUE taşıma seçenekleri
- [ ] Daha zengin Cloudflare colo haritası (tüm DC'ler)
- - [ ] Android/Termux tek dokunuşla kurulum profili
- [ ] Platform bağımsız sistem proxy (TUN) yardımcısı

Ayrıntılar: [`docs/ROADMAP.md`](docs/ROADMAP.md)
