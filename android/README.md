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
3. **Proxy'ler** sekmesinde ülke/bayrak filtresini kullanın. WARP UDP taşıdığı için yalnızca UDP-capable proxy'ler seçilebilir.
4. **Bağlantı** sekmesinden VPN'yi başlatın ve Android VPN iznini verin.

İsterseniz proxy seçmeden doğrudan WARP de kullanabilirsiniz. `sn://` kısayolları, base64/URI listeleri ve basit Clash YAML desteklenir. Ülke bilgisi önce proxy adından (Türkçe, İngilizce, Çince, bayrak ve ülke kodu), sonra IP coğrafyasından çözülür.

## Mimari

```text
uygulama paketleri
       │
     TUN (VpnService)
       │
  sing-box / libbox
       │
  WARP WireGuard outbound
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
2. SagerNet gomobile ile `android/app/libs/libbox.aar` üretir.
3. Gradle wrapper ile `assembleRelease` çalıştırır.
4. APK'yı artifact olarak yükler.

Yerel imza için (anahtar Git'e eklenmez):

```bash
cd android
apksigner sign \
  --ks secrets/release.keystore \
  --ks-key-alias mualiy \
  --ks-pass env:STORE_PASSWORD \
  --key-pass env:KEY_PASSWORD \
  --out dist/CloudX-Flare-v0.1.0.apk \
  app/build/outputs/apk/release/app-release-unsigned.apk
apksigner verify --verbose --print-certs dist/CloudX-Flare-v0.1.0.apk
```

## İmza

Bu uygulama için ayrı bir RSA 4096 release anahtarı oluşturulmuştur. Sertifika SHA-256:

```text
6C:05:EA:DE:82:B0:24:23:4C:6B:89:A9:F0:0B:0E:99:A2:EA:7E:B3:AA:1F:22:F3:74:2C:38:7D:2C:A7:43:5A
```

Anahtar ve parola dosyaları `android/secrets/` altında tutulur ve `.gitignore` ile dışlanır. Bir sonraki sürümde aynı imzayı korumak için bu anahtarı güvenli bir yerde yedekleyin.

## Üçüncü taraf lisanslar

`app/src/main/assets/THIRD_PARTY_NOTICES.txt` dosyasına bakın. sing-box GPL-3.0, AndroidX Apache-2.0, Bouncy Castle MIT-style lisans kullanır.
