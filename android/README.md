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
3. **Proxy'ler** sekmesinde ülke/bayrak ve sağlık filtrelerini kullanın. Yenileme; abonelikleri paralel indirir, ülkeleri toplu IP sorgularıyla çözer, ham TCP gecikmesini ve gerçek HTTP URL erişimini test eder.
4. Sağlıklı proxy'ler URL gecikmesine göre en üstte sıralanır. Bağlanamayanlar kırmızı gösterilir, varsayılan olarak gizlenir ve seçilemez. İstediğinizde *Bağlanamayanları gizle* anahtarını kapatarak bunları listenin altında inceleyebilirsiniz.
5. **Bağlantı** sekmesinden VPN'yi başlatın ve Android VPN iznini verin.

İsterseniz proxy seçmeden doğrudan WARP de kullanabilirsiniz. `sn://` kısayolları, base64/URI listeleri ve basit Clash YAML desteklenir. Ülke bilgisi önce proxy adından (Türkçe, İngilizce, Çince, bayrak ve ülke kodu), sonra önbellekli toplu IP coğrafyasından çözülür. URL testi Mihomo/MikuBox'ta yaygın kullanılan `http://www.gstatic.com/generate_204` hedefine yapılır. Akış 55 saniyelik toplam bütçeyle çalışır; ağ yavaşsa test edilemeyen kayıtlar *test edilmemiş* olarak işaretlenir.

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

## Kaynaktan derleme

Gereksinimler: JDK 17, Go 1.26+, Android SDK 37.1 (`platforms;android-37.1`), Build Tools 37.0.0, NDK 28.0.13004108. `targetSdk` 37 olarak kalır; 37.1 yalnızca derleme API'sidir.

`.github/workflows/android-apk.yml` tüm adımları çalıştırır:

1. `SagerNet/sing-box` v1.14.7 kaynağını klonlar.
2. Endpoint ve URL-test fixture'larını resmi `sing-box check` ile doğrular.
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
  --out dist/CloudX-Flare-v0.1.2.apk \
  app/build/outputs/apk/release/app-release-unsigned.apk
apksigner verify --verbose --print-certs dist/CloudX-Flare-v0.1.2.apk
```

## İmza

Bu uygulama için ayrı bir RSA 4096 release anahtarı oluşturulmuştur. Sertifika SHA-256:

```text
A5:18:50:57:BC:BF:BA:4E:18:C1:34:E6:40:7F:96:F0:FA:9E:99:A8:99:5E:FB:38:39:32:67:AF:98:F4:42:49
```

Anahtar ve parola dosyaları `android/secrets/` altında tutulur ve `.gitignore` ile dışlanır. Bir sonraki sürümde aynı imzayı korumak için bu anahtarı güvenli bir yerde yedekleyin.

## Üçüncü taraf lisanslar

`app/src/main/assets/THIRD_PARTY_NOTICES.txt` dosyasına bakın. sing-box GPL-3.0, AndroidX Apache-2.0, Bouncy Castle MIT-style lisans kullanır.
