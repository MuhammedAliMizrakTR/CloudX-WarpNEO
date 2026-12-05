# CloudX Flare (Android)

No-root Android uygulaması: **WARP/WireGuard çıkışı + ücretsiz subscription proxy'si `detour` zinciri**.

- Paket: `com.neo.mualiy.larp.flare`
- Minimum: **Android 7.0 / API 24**
- Hedef: **Android 17 / API 37**
- Arayüz: Jetpack Compose + **Material 3 Expressive**
- VPN: `VpnService`, TUN, foreground service
- Motor: **sing-box v1.14.7 libbox** (kaynaktan derlenir)
- Hesap, kart, e-posta veya API token gerektirmez.

## Kullanım

1. **WARP** sekmesinden *Yeni WARP profili oluştur* seçeneğiyle hesapsız Cloudflare consumer kaydı yapın.
2. **Abonelikler** sekmesinden önerilen ücretsiz GitHub kaynaklarından birini ekleyin.
3. **Proxy'ler** sekmesinde ülke/bayrak ve sağlık filtrelerini kullanın. **Yenile** yalnızca abonelikleri indirir ve ülkeleri çözer; otomatik ağ testi yapmaz.
4. İstediğinizde **TCP testi** düğmesine dokunun. Test, NekoBox/Mihomo'daki gibi yalnızca proxy sunucusunun portuna bağlantı kurar; HTTP URL isteği veya sing-box test servisi başlatmaz. Hysteria2/TUIC gibi QUIC düğümleri yalnızca UDP dinlediği için onlarda UDP portu yoklanır (TCP testi bunları haksız yere eliyordu). Başarılı proxy'ler gecikmeye göre sıralanır. Başarısız proxy'ler kırmızı gösterilir ve seçilemez; desteklenmeyen transport'lar (XHTTP/KCP) gerekçesiyle işaretlenir.
5. **Bağlantı** sekmesinden VPN'yi başlatın ve Android VPN iznini verin. Uygulama bağlı demeden önce fiziksel ağ, VPN çıkış IP'si, HTTPS/204 ve UDP/STUN erişimini doğrular.
6. Sorun olursa **Yeniden doğrula** düğmesini kullanın ve **Kaydı paylaş** ile gizlilik filtreli tanılama kaydını dışa aktarın.

Desteklenen çıkışlar: VMess, VLESS (TLS/REALITY, vision dahil), Trojan, Shadowsocks (obfs-local/v2ray-plugin dahil), SOCKS5, Hysteria2, TUIC ve HTTP(S). WireGuard UDP'si VLESS/VMess/Trojan'da TCP akışı içinde (XUDP/packet-addr), SS/SOCKS'ta önce native UDP ile, olmazsa UDP-over-TCP yedeğiyle, Hysteria2/TUIC'de QUIC üzerinden taşınır. XHTTP/splithttp ve KCP transport'ları sing-box'ta yoktur; bu düğümler "desteklenmiyor" olarak işaretlenir.

İsterseniz proxy seçmeden doğrudan WARP de kullanabilirsiniz. `sn://` kısayolları, base64/URI listeleri ve basit Clash YAML desteklenir. Ülke bilgisi önce proxy adından (Türkçe, İngilizce, Çince, bayrak ve ülke kodu), sonra önbellekli toplu IP coğrafyasından çözülür. TCP testi WARP profili gerektirmez; 24 eşzamanlı bağlantı ve en fazla 2,5 saniyelik port bağlantısı süresiyle çalışır, toplam test bütçesi 45 saniyedir.

## Mimari

```text
uygulama paketleri
       │
     TUN (VpnService)
       │
  sing-box / libbox
       │
  WARP WireGuard endpoint (warp-out)
       │ detour: exit-proxy
  seçilen UDP-capable proxy
       │
   hedef ülke çıkışı
```

WARP çıkış socket'leri `VpnService.protect(fd)` ile fiziksel ağa yönlendirilir. Proxy sunucusu ve WARP uç noktası alan adları için ayrı `bootstrap` DNS kullanılır; kullanıcı DNS trafiği WARP üzerinden gider. Böylece `proxy → DNS → WARP → proxy` döngüsü kurulmaz.

TUN MTU'su WARP iç MTU'suyla aynı **1280** bayttır. 1500 bırakıldığında küçük IP/HTTPS/STUN doğrulamaları geçebilirken büyük TCP/UDP aktarımları WireGuard kapsülünde takılabilir. TCP ve UDP yönlendirmesi için `gvisor` stack kullanılır; `mixed` stack'in Android yerel TCP NAT geri yazımı bazı cihazlarda bağlantıların takılmasına yol açabilir. Android 13+ rotaları `routeAddress` + `excludeRoute`, eski sürümler `routeRange` ile kurulur; TUN descriptor'ı blocking moda zorlanmaz.

## Sorun giderme

- `EXIT_PROXY_UDP_TIMEOUT` / `EXIT_PROXY_UDP_REJECTED`: Seçilen proxy WARP'ın UDP trafiğini taşıyamadı. Uygulama SS/SOCKS'ta UDP-over-TCP, VLESS/VMess'te alternatif packet_encoding ile bir kez daha dener; yine olmazsa düğümün UDP relay'i kapalıdır, başka düğüm seçin.
- `EXIT_PROXY_HTTP_530`: Seçilen çıkış proxy'si HTTP 530 yanıtı verdi. Bu genellikle proxy sunucusunun veya Cloudflare origin'ının yanıt vermediği anlamına gelir; başka bir UDP-capable proxy seçin.
- IP/HTTPS/STUN doğrulandı ama hız testi bulunamıyor/yavaşsa: Önce doğrudan WARP ile deneyin, ardından farklı bir proxy seçin. Tanılama kaydındaki `tun-opened` satırı MTU ve rota sayılarını gösterir.

## Kaynaktan derleme

Gereksinimler: JDK 17, Go 1.26+, Android SDK 37.1 (`platforms;android-37.1`), Build Tools 37.0.0, NDK 28.0.13004108. `targetSdk` 37 olarak kalır; 37.1 yalnızca derleme API'sidir.

`.github/workflows/android-apk.yml` tüm adımları çalıştırır:

1. `SagerNet/sing-box` v1.14.7 kaynağını klonlar.
2. Endpoint fixture'ını resmi `sing-box check` ile doğrular.
3. SagerNet gomobile ile `android/app/libs/libbox.aar` üretir.
4. Gradle wrapper ile `testDebugUnitTest assembleRelease` çalıştırır.
5. APK'yı artifact olarak yükler.

Yerel imza için (anahtar Git'e eklenmez):

```bash
cd android
apksigner sign \
  --ks secrets/release.keystore \
  --ks-key-alias mualiy \
  --ks-pass env:STORE_PASSWORD \
  --key-pass env:KEY_PASSWORD \
  --out dist/CloudX-Flare-v0.1.18.apk \
  app/build/outputs/apk/release/app-release-unsigned.apk
apksigner verify --verbose --print-certs dist/CloudX-Flare-v0.1.18.apk
```

## İmza

Bu uygulama için ayrı bir RSA 4096 release anahtarı oluşturulmuştur. Sertifika SHA-256:

```text
1D:18:12:E7:2F:63:76:A1:67:E3:D7:54:11:23:AD:3F:74:E5:7F:6E:29:77:2E:49:00:59:82:62:60:D9:36:C5
```

Anahtar ve parola dosyaları `android/secrets/` altında tutulur ve `.gitignore` ile dışlanır. Bir sonraki sürümde aynı imzayı korumak için bu anahtarı güvenli bir yerde yedekleyin.

> **İmza anahtarı:** v0.1.18, v0.1.17 ile aynı release anahtarını kullanır ve üzerine doğrudan yüklenebilir (GitHub Actions imzası `FLARE_ANDROID_KEYSTORE_*` secret'larından gelir).

## Üçüncü taraf lisanslar

`app/src/main/assets/THIRD_PARTY_NOTICES.txt` dosyasına bakın. sing-box GPL-3.0, AndroidX Apache-2.0, Bouncy Castle MIT-style lisans kullanır.
