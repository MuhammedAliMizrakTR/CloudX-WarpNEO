# Çıkış ülkesi seçimi

## Temel gerçek

Cloudflare WARP bir "konum gizleme" aracı **değildir**. WARP'in işi:

1. Trafiğinizi şifrelemek,
2. Size ait olmayan bir IP'den çıkarmak,
3. Ağ kısıtlamalarını aşmanızı sağlamak.

**Anycast** yapısı gereği, WireGuard tüneliniz Cloudflare ağına *en yakın*
veri merkezinden girer ve çıkış da oradan yapılır. WARP'in kendi
arayüzünde de ülke seçimi yoktur — bu bir eksiklik değil, tasarım
davranışıdır.

> Cloudflare'ın WARP dokümanlarında da "WARP, konumunuzu gizlemek için
> tasarlanmamıştır" ifadesi geçer. Trafiğiniz en yakın veri merkezinden
> çıkar.

Bu yüzden "Anycast'i tersine mühendislikle devre dışı bırakıp istediğimiz
ülkeden çıkış" **mümkün değildir**. Ancak **giriş noktasını** değiştirmek
mümkündür — ve çıkış ülkesi tam olarak buna bağlıdır.

## Mekanizma

```
  sizin ağınız
       │
       │  (A) doğrudan
       ▼
  ┌─────────────┐  anycast  ┌──────────────────┐
  │  WARP uç    │──────────►│  en yakın DC     │──► internet
  │  noktası    │           │  (örn. IST/FRA)  │
  └─────────────┘           └──────────────────┘

  (B) hedef ülkedeki relay üzerinden
       │
       ▼
  ┌─────────────┐  anycast  ┌──────────────────┐
  │  VPS (DE)   │──────────►│  VPS'e en yakın  │──► internet (DE çıkış)
  └─────────────┘           │  DC (örn. FRA)   │
                            └──────────────────┘
```

Yani: **WARP uç noktasına hangi ülkeden bağlanırsanız, o ülkeden
çıkarsınız.**

## Yöntem A: ücretsiz abonelik (sub) proxy zinciri — önerilen, VPS yok

İşte kabul kriterine uyan yöntem: **hiçbir sunucu kirmanız gerekmez.**
GitHub'da paylaşılan ücretsiz abonelik linklerinden hedef ülkedeki
proxy'leri çeker, UDP taşıyabilenleri seçer ve WARP'i onun arkasına koyar.

```bash
# 1) Ücretsiz abonelik linkini ekle
cloudx sub add https://example.com/free-sub -n ucretsiz

# 2) Hedef ülkedeki proxy'leri listele
cloudx sub fetch --country DE --udp-only

# 3) Zincirli yapılandırma üret
cloudx config -f singbox --sub ucretsiz --country DE -o cloudx-de.json

# 4) Doğrula
cloudx trace
```

🧱 2. Çalışma zinciri şöyledir:

```
istemci ──► exit-proxy (abonelik proxy'si, DE) ──► WARP uç noktası ──► internet (DE)
```

sing-box çıktısında `warp` outbound'unun `detour` alanı `exit-proxy`
olur; Xray çıktısında karşılığı `dialerProxy`'dir.
Clash.Meta bu zinciri desteklemez, açıkça sing-box kullanmanızı ister.

### Neden ücretsiz proxy yeterli olur?

WARP'in kendisi şifreli ve ücretsizdir; orta hop'un tek görevi,
WARP uç noktasına **UDP taşıyabilecek** bir üçüncü ülkeden
girmektir. Buna çok düşük bant genişliği yeterir; ücretsiz topluluk
proxy'leri bunu karşılar. Dezavantajı: proxy ölür, adres değişir.
Bu yüzden `cloudx sub fetch` her çağrıldığında listeyi yeniden çeker.

### UDP tablosu

| Şema | UDP | Not |
|---|---|---|
| `socks5` | evet | UDP ASSOCIATE; her sunucu desteklemez |
| `ss` | evet | UDP relay varsayılan açık |
| `trojan` | evet | TLS üzerinden UDP relay |
| `vless` + `xtls-rprx-vision` | evet | vision akışı UDP taşır |
| `vless` (ws/grpc) | belirsiz | çoğunlukla UDP taşımaz |
| `vmess` | belirsiz | yapılandırmaya bağlı |
| `hysteria2` / `tuic` | evet | QUIC tabanlı |
| `http` / `https` | **hayır** | CONNECT yalnızca TCP |

`--udp-only` bayrağı yalnızca kesin UDP taşıyıcıları bırakır.

## Yöntem B: SOCKS5 orta-vekil zinciri

Hedef ülkede, **UDP aktarımı yapabilen** bir SOCKS5 vekil gereklidir.
CloudX bu vekilleri sizin için bulur ve test eder:

```bash
cloudx proxies --country DE --limit 10
```

Ne yapar?

1. Ücretsiz SOCKS5 listelerini çeker (`TheSpeedX`, `monosans`, `hookzof`,
   `ShiftyTR`, `proxifly`).
2. Her vekile TCP ile bağlanıp `cdn-cgi/trace` isteği gönderir → vekilin
   **ülkesini** Cloudflare'un gördüğü konumdan belirler.
3. İstenen ülkedekiler için `UDP ASSOCIATE` açar ve `1.1.1.1:53` üzerinden
   bir DNS sorgusu iletir → **UDP aktarımı** çalışıyor mu test eder.

Sonra zinciri kurmak:

```bash
cloudx connect --runner singbox --via socks5://<host:port>
```

ya da yapılandırma dosyası:

```bash
cloudx config -f singbox --country DE --via socks5://<host:port> -o cb.json
sing-box run -c cb.json
```

Üretilen yapılandırmada:

```json
{
  "type": "wireguard",
  "tag": "warp",
  "server": "162.159.192.1",
  "detour": "exit-proxy"
},
{
  "type": "socks",
  "tag": "exit-proxy",
  "server": "<vekil-host>",
  "version": "5"
}
```

`detour` sayesinde WireGuard'in UDP paketleri SOCKS5 vekilden geçerek
WARP uç noktasına ulaşır.

### Neden kararsız?

Ücretsiz vekiller dakikalar içinde ölür, bant genişliği düşüktür ve
çoğu UDP aktarımını desteklemez. Kısa süreli kullanım için uygundur.

## Yöntem C: Xray / Clash ile de aynı zincir (abonelik destekli)

```bash
cloudx config -f xray   --country DE --via socks5://<host:port> -o xray.json
cloudx config -f clash  --country DE --via socks5://<host:port> -o clash.yaml
```

Xray `streamSettings.sockopt.dialerProxy`, Clash.Meta `dialer-proxy`
kullanır. Her ikisi de WireGuard çıkışını SOCKS5 üzerinden kurar.

## Çıkışı doğrulama

```bash
cloudx trace                 # tek seferlik
cloudx check --country DE    # beklenen ülke ile karşılaştır
```

`cloudx check`, `cdn-cgi/trace` çıktısındaki `colo` kodunu Cloudflare
veri merkezi haritasına bakarak ülkeye çevirir (`FRA` → `DE`,
`IST` → `TR`, `AMS` → `NL`, ...). Beklenen ülke değilse uyarı verir.

### Örnek çıktı

```
== Bağlantı doğrulamasi ==
colo=IST, ulke=TR, loc=TR, ip=203.0.113.9, warp=on
OK  WARP etkin (warp=on)
  UYARI  cikis TR ulkesinden yapiliyor (IST), beklenen DE (Almanya)
```

## Ne yapamazsınız?

| İstenen | Mümkün mü? |
|---|---|
| WARP çıkış IP'sini seçmek | ❌ (IP size ait değil) |
| Anycast'i devre dışı bırakmak | ❌ |
| Trafiğin girdiği DC'yi seçmek | ✅ (vekil/relay ile) |
| Çıkış ülkesini belirlemek | ✅ (giriş ülkesi = çıkış ülkesi) |
| WARP+ hızlandırmasını ücretsiz almak | ❌ (lisans gerekir) |
| Sürekli sabit IP | ❌ (Cloudflare atar) |

## Yöntem D: hedef ülkede VPS relay (isteğe bağlı)

Sunucusuz yöntemler yetmezse (proxy'ler hepsi öldüğünde, sürekli
kararlı çıkış istediğinde) klasik relay:

```bash
# 1) Hedef ülkedeki VPS'te:
cloudx relay --country DE -o relay.sh
bash relay.sh

# 2) İstemcide:
cloudx connect --endpoint-host <VPS_IP> --endpoint-port 2408

# 3) Doğrula:
cloudx trace
```

`socat` ile basit UDP yönlendirme kurulur (`cloudx-relay.service`). Daha
düşük gecikme isterseniz `--method iptables` kullanın.

### Beklenen sonuç

```
colo=FRA, loc=DE, warp=on
```

## Pratik öneri

Kalıcı bir ülke çıkışı istiyorsanız **Yöntem A** (hedef ülkede VPS +
relay) kullanın. Ücretsiz ama kararsız bir çözüm için **Yöntem B**.
Hiç ülke seçimi istemiyorsanız doğrudan `cloudx connect` — en hızlı ve en
kararlı yoldur.
