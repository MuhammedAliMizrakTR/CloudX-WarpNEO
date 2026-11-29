# Neden "Trojan + Cloudflare Worker" yöntemi boşa çıktı?

## Kısa cevap

Cloudflare **Workers**, Cloudflare'ın *kendi* altyapısındaki hedeflere
istek gönderemez. `api.cloudflareclient.com` ve WARP uç noktaları
(`162.159.192.0/24`, `engage.cloudflareclient.com`) Cloudflare'a aittir;
Worker içinden bu hedeflere `fetch()` yaptığınızda kenar (edge) katmanı
isteği reddeder. Gördüğünüz hata tam olarak budur:

```
Network Access Not Allowed
```

Ek olarak Worker'lar sadece HTTP isteği yapabilir; WireGuard'in **UDP**
paketlerini taşıyamaz. Yani Worker'ı "WARP'e giden köprü" olarak
kullanamazsınız.

## Ne işe yarar, ne yaramaz?

### Worker/CDN yöntemi şu durumda çalışır

Kendi **origin sunucunuz** varsa (VPS, ev sunucusu), Worker +
`workers.dev` alan adı + Cloudflare CDN üzerinden TCP tabanlı proxy
(VLESS-WS, Trojan-WS, VMess-WS) çalıştırabilirsiniz. Bu yöntem hâlâ
geçerlidir:

```
istemci ──TLS/WS──► Cloudflare Worker ──► sizin origin sunucunuz
```

### Şu durumda çalışmaz

```
istemci ──► Cloudflare Worker ──► api.cloudflareclient.com   ❌
istemci ──► Cloudflare Worker ──► 162.159.192.1:2408 (UDP)   ❌
```

Çünkü hedef de Cloudflare'nın kendi ağındadır.

## Doğru yaklaşım

### 1. Kaydı doğrudan yapın

```bash
cloudx register
```

Bu istek doğrudan `api.cloudflareclient.com`'a gider; arada Cloudflare
Workers yoktur.

### 2. API engelliyse IP sabitleyin

DNS zehirlenmesi/engeli durumunda TCP bağlantısını bilinen bir API IP'sine
sabitleyin (SNI yine doğru hostname olarak korunur):

```bash
cloudx register --api-ip 104.19.236.24
```

Bilinen tüketici API IP'leri (`FALLBACK_API_IPS`):

```
104.19.236.24
104.19.237.24
162.159.137.105
162.159.138.105
```

### 3. Hâlâ çalışmıyorsa vekil üzerinden kayıt yapın

```bash
cloudx register --via socks5://calisan-vekil:1080
```

Kayıt bir kez yapıldıktan sonra WireGuard tüneli doğrudan çalışır; her
bağlantıda API'ye ihtiyaç duyulmaz.

### 4. UDP taşıma için Worker değil, VPS veya UDP-capable SOCKS5 kullanın

Bkz. [`COUNTRY-SELECTION.md`](COUNTRY-SELECTION.md)

## Hata ayıklama

```bash
cloudx doctor
```

Çıktıda API erişimi, binary'ler, profil durumu ve trace sonucu gösterilir.
Eğer hata mesajı "Network access not allowed" içeriyorsa CloudX size
Worker ipucunu gösterir.

## Özet tablo

| Yöntem | WARP için çalışır mı? | Neden |
|---|---|---|
| Trojan/VLESS over Cloudflare Worker → **kendi origin** | ✅ | Hedef Cloudflare dışı |
| Worker → `api.cloudflareclient.com` | ❌ | Hedef Cloudflare iç ağı |
| Worker → WARP uç noktası (UDP) | ❌ | Worker UDP taşıyamaz |
| Doğrudan WARP (WireGuard UDP) | ✅ | Tasarlanan yol |
| WARP + hedef ülkede VPS relay | ✅ | Giriş noktasını değiştirir |
| WARP + UDP-capable SOCKS5 vekil | ⚠️ | Vekile bağlı |
