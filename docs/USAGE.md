# CloudX-WarpNEO kullanım kılavuzu

Bu kılavuz **sunucusuz** (VDS/VPS gerektirmeyen) yoldan başlar: Cloudflare hesabı
açmadan WARP profili oluşturma, ücretsiz abonelik linklerinden proxy çekme ve
ülke seçimi. Sunucu gerektiren yöntemler (VPS relay) yalnızca isteğe bağlı olarak
belgelenecek.

## 1. Kurulum

```bash
python3 -m cloudx_warpneo --help      # modül olarak çalıştırma
# ya da
pip install .                         # cloudx komutu PATH'e eklenir
```

Depo kökünden çalıştırıyorsanız ek bağımlılık yoktur: **yalnızca Python standart
kütüphanesi** kullanılır (pynacl/cryptography isteğe bağlı hızlandırıcıdır,
zorunlu değil). Python 3.9 ve üzeri desteklenir.

Veri dizini: `~/.cloudx-warpneo/` (profiller, abonelikler, ayarlar). Farklı bir
dizin için `CLOUDX_HOME=/yol/...` ortam değişkenini kullanın — test ortamlarında
kullanışlıdır:

```bash
export CLOUDX_HOME=/tmp/cloudx-test
```

## 2. Profil oluşturma (hesap gerekmez)

```bash
# hesapsız kayit: Cloudflare API'ye cihaz kaydi yapilir, kart/hareket gerekmez
python3 -m cloudx_warpneo register

# mevcut WireGuard profiliniz varsa ice aktarma
python3 -m cloudx_warpneo import ~/wgcf-profile.conf -n ev

# profilleri listeleme / gosterme / secme
python3 -m cloudx_warpneo list
python3 -m cloudx_warpneo show ev
python3 -m cloudx_warpneo use ev
```

`register` komutu `api.cloudflareclient.com` uç noktasına `v0a5641/reg` isteği
gönderir ve yanıttan `private_key`, adresler (`172.16.0.2/32`, IPv6), eş
genel anahtar ve `162.159.192.1:2408` uç noktasını alır. Hiçbir kimlik doğrulama
bilgisi istenmez.

Kayıt sırasında bağlantı kurulamazsa (sansür/ASN banı):

```bash
# kaydi bir SOCKS5 veya HTTP-CONNECT vekili uzerinden yapma
python3 -m cloudx_warpneo register --via socks5://127.0.0.1:1080
```

## 3. Yapılandırma üretme

```bash
# wg-quick
python3 -m cloudx_warpneo config -f wg -o wg0.conf

# sing-box (abonelik zinciri icin onerilen)
python3 -m cloudx_warpneo config -f singbox -o cloudx.json

# Xray-core
python3 -m cloudx_warpneo config -f xray -o xray.json

# Clash.Meta (yalnizca WARP outbound'i; zincir desteklenmez)
python3 -m cloudx_warpneo config -f clash -o clash.yaml

# saf JSON (makine tarafindan okunacak)
python3 -m cloudx_warpneo config -f json

# stdout'a yazdirma (stdout'ta bilgi mesaji YOKTUR, saf cikti)
python3 -m cloudx_warpneo config -f json --print > cloudx.json
```

`--print` kullanıldığında yapılandırma **yalnızca stdout'a** yazılır;
bilgilendirme notları stderr'e gider. Bu sayede `> dosya` ile yönlendirirken
JSON bozulmaz:

```bash
python3 -m cloudx_warpneo config -f json --print 2>/dev/null | jq .
```

Uç nokta sabitleme (anycast yerine belirli bir IP):

```bash
python3 -m cloudx_warpneo config -f singbox \
    --endpoint-host 162.159.192.5 --endpoint-port 854
```

## 4. Ücretsiz abonelik (sub) ile ülke seçimi — VPS gerekmez

Bu, projenin **birincil** ülke seçimi yöntemidir. Hiçbir sunucu kirmanız,
kiralık VDS'niz veya kart bilgisi gerekmez; topluluk tarafından paylaşılan
ücretsiz abonelik linklerinden proxy çekersiniz.

```bash
# abonelik ekleme (base64 listesi, saf URI listesi veya Clash YAML olabilir)
python3 -m cloudx_warpneo sub add https://example.com/free-sub

# ekli abonelikleri listeleme
python3 -m cloudx_warpneo sub list

# abonelikten proxy cekme ve ulke ozeti gosterme
python3 -m cloudx_warpneo sub fetch

# sadece Almanya cikisli proxy'ler
python3 -m cloudx_warpneo sub fetch --country DE

# yalnizca UDP tasiyabilen proxy'ler (WireGuard icin sart)
python3 -m cloudx_warpneo sub fetch --country DE --udp-only

# secili aboneligi aktif yapma
python3 -m cloudx_warpneo sub use https://example.com/free-sub

# kaldirma
python3 -m cloudx_warpneo sub remove https://example.com/free-sub
```

Desteklenen abonelik biçimleri: `vmess://`, `vless://`, `trojan://`,
`ss://`, `ssr://`, `socks5://`, `http(s)://`, `hysteria2://`, `tuic://`
(base64 sarmalanmış liste, düz URI listesi ve Clash YAML `proxies:` akışı).

### 4.1 Hazır kaynaklar ve Telegram `sn://` kısayolları

Test edilmiş ücretsiz kaynakların bir listesi hazır:

```bash
cloudx sub sources            # bilinen kaynakları göster
cloudx sub sources alirewa    # doğrudan ekle
```

Telegram'da dolaşan `sn://subscription?eNp...` kısayolları da
eklenebilir — içindeki asıl GitHub/abonelik adresi otomatik çözülür:

```bash
cloudx sub add 'sn://subscription?eNpFwTEOgCAMAMD2QdLo6GZcfIE7EAQ...'
```

| Kısayol adı | İçerik |
|---|---|
| `alirewa` | trojan + vless, 15 dk'da bir güncellenir |
| `dabao` | vless/ss/socks/trojan/hysteria2, Çince ad + ülke |
| `miladtahanian` | vless/vmess/ss/trojan, 315+ proxy (en büyük liste) |
| `pawdroid` | ss/vless/hysteria2, 6 saatte bir |
| `barry-far` | ss ağırlıklı, 202+ proxy, bayrak emojili adlar |
| `matin` | 15 dk'da bir, küçük liste |
| `0xradikal` | vless/vmess/ss, 15 dk'da bir |
| `kort0881` | Rusya/RU odaklı vless/ss |

Bu kaynaklar topluluk paylaşımıdır; kalıcılık garanti
edilmez. Bir kaynak ölürse `cloudx sub remove <ad>` ile kaldırıp
başka birini ekleyin.

### 4.2 Ülke nasıl anlaşılır?

Abonelik adları çoğunlukla İngilizce, bayrak emojisi, Çince veya hiç
içermez. `guess_country()` sırayla şunu dener:

1. Bayrak emojileri (`🇩🇪` → `DE`, `🇨🇭` → `CH`)
2. Kod biçimleri (`DE-01`, `NL_02`, `|FR|`, `[SE] 04`)
3. Tam ülke adları — Türkçe, İngilizce ve **Çince**
   (`Almanya`/`Germany`/`德国` → `DE`, `Hollanda`/`Netherlands`/`荷兰` → `NL`,
   `美国` → `US`, `爱沙尼亚` → `EE`, `阿拉伯` → `SA`)

\ u0130pucu: GitHub'daki ücretsiz v2ray listelerinin büyük bölümü
Çince paylaşımcılardan geliyor (mibei77, V2CROSS); adları `南非`,
`尼日利亚`, `塞舌尔` gibi biçimdedir.

### 4.3 Ülkesi yazılmamış proxy'ler — IP coğrafyası

Pek çok kaynakta adı sadece `filembad-431` veya `@Alirewa-S1-1`
olabilir; bu ülke seçimini imkânsız kılar. `--locate` ile bu
proxy'lerin sunucu IP'sinin ülkesi öğrenilir (ip-api.com — ücretsiz,
API anahtarı gerekmez):

```bash
cloudx sub fetch --locate                # ilk 40 proxy'ye uygula
cloudx sub fetch --locate --locate-limit 100
```

Bulunan ülkeler `geo_guessed` olarak işaretlenir ve sonraki
`--country` filtrelerinde kullanılır.

### 4.4 Zincir oluşturma (abonelik proxy = orta hop)

```bash
# abonelikteki DE cikisli proxy'yi orta hop yap, WARP'i onun arkasina koy
python3 -m cloudx_warpneo config -f singbox \
    --sub https://example.com/free-sub --country DE \
    -o cloudx-de.json
```

Üretilen yapılandırmada:

- `warp` outbound'unun `detour` alanı `exit-proxy` olur,
- `exit-proxy` outbound'u abonelikteki seçilen proxy'dir,
- `route.final = warp` kalır, yani trafik önce orta hop'a sonra WARP'e gider.

Xray çıktısında karşılığı `dialerProxy` alanıdır. Clash.Meta çıktısında zincir
desteklenmez; açık bir hata verilir ve **sing-box kullanmanız istenir**.

### 4.5 UDP gerçekliği

WARP, WireGuard protokolü olduğu için **UDP'yi zorunlu tutar**. Abonelik
proxy'lerinin UDP yeteneği:

| Şema | UDP | Not |
|------|-----|-----|
| `socks5` | evet | UDP ASSOCIATE gerektirir, tüm sunucular desteklemez |
| `ss` (Shadowsocks) | evet | UDP relay varsayılan olarak açık |
| `trojan` | evet | TCP/TLS üzerinden ama UDP relay desteklenir |
| `vless` + `xtls-rprx-vision` | evet | vision akışı UDP'yi taşır |
| `vless` (diğer akışlar) | belirsiz | `type: ws/grpc` genelde UDP taşımaz |
| `vmess` | belirsiz | istemci/sunucu yapılandırmasına bağlı |
| `hysteria2` / `tuic` | evet | QUIC tabanlı, doğal UDP |
| `http` / `https` | **hayır** | CONNECT yalnızca TCP |

`--udp-only` filtresi yalnızca kesin UDP taşıyıcıları bırakır. Bir ülkede hiç
UDP taşıyıcı yoksa filtreyi kaldırıp (`sub fetch --country DE`) proxy'yi yalnızca
TCP testi için kullanabilirsiniz — ama **WARP bağlantısı kuramazsınız**.

## 5. Uç nokta taraması

```bash
# varsayilan anycast bloklarini tara
python3 -m cloudx_warpneo scan

# yalnizca belirli bir alt agda
python3 -m cloudx_warpneo scan --cidr 162.159.192.0/24 --limit 40

# 2408/854/500/4500 portlari
python3 -m cloudx_warpneo scan --ports 2408,854,500,4500

# en iyi uclari yapilandirmaya yazdir
python3 -m cloudx_warpneo scan --apply --save -f singbox
```

## 6. Bağlantı doğrulama

```bash
python3 -m cloudx_warpneo connect           # WireGuard arayuzunu kaldir
python3 -m cloudx_warpneo doctor             # ortam + erisilebilirlik kontrolu
```

`connect`, `wg-quick`/`wg` veya `wireguard-go` bulamazsa yapılandırmayı yazıp
elle uygulamanız için talimat verir.

## 7. Web arayüzü

```bash
python3 -m cloudx_warpneo serve --host 0.0.0.0 --port 8787
```

Tarayıcıda `http://127.0.0.1:8787` adresini açın. Bölümler: cihaz kaydı,
profiller, **abonelik (sub)**, çıkış ülkesi, yapılandırma indirme, uç nokta
taraması. Tüm işlemler aynı Python sürecinde çalışır, ayrı sunucu gerekmez.

## 8. Ayarlar

`~/.cloudx-warpneo/profiles.json` içindeki `settings` bölümü:

| Anahtar | Anlamı |
|---------|--------|
| `api_version` | Cloudflare consumer API sürümü |
| `client_version` | İstemci sürüm etiketi |
| `default_exit_country` | Yeni profiller için varsayılan ülke |
| `default_via_proxy` | Yeni profiller için varsayılan vekil |

## 9. Sorun giderme

| Belirti | Neden / çözüm |
|---------|---------------|
| `API erisilemiyor` | IP/ASN banı veya sansür. `register --via socks5://...` deneyin |
| `1003 direct IP access not allowed` | IP banlı; `scan` ile alternatif uç nokta bulun |
| `1005 ASN banned` | ISS'niz engellenmiş; proxy veya farklı ağ kullanın |
| `1009 banned country` | Bulunduğunuz ülke engelli; orta hop (abonelik) zorunlu |
| Abonelik proxy'si bağlanmıyor | `sub fetch` çıktısındaki `alive`/hata sütununa bakın; proxy ölmüş olabilir |
| `config --print` çıktısı JSON değil | Eski sürüm. Güncel sürümde notlar stderr'e gider |
| WARP bağlanmıyor, orta hop canlı | Orta hop UDP taşımıyor; `--udp-only` filtresi kullanın |

## 10. Yasal ve etik not

Bu araç, Cloudflare'in halka açık, belgelenmiş "consumer API" uç noktasını
kullanarak cihaz kaydı yapar. Kişisel gizlilik ve ağ erişilebilirliği için
kullanılabilir. Yasal sorumluluk kullanıcıya aittir; topluluk abonelik
linklerinin güvenilirliği garanti edilmez — kendi riskinizle kullanın.
