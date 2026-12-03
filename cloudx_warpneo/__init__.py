"""CloudX-WarpNEO

Cloudflare WARP'i normal bir VPN gibi kullanmak için hesapsiz (account-free)
cihaz kaydi, WireGuard profili uretimi, sansur kacisi icin uç nokta (endpoint)
taramasi ve cikis ulkesi secimi araclarini tek bir stdlib-only pakette toplar.

Tasarim ilkeleri
----------------
* Sifir dis bagimlilik: sadece Python 3.9+ standart kutuphanesi.
  (crypto islemleri bu paket icinde saf Python ile yazilmistir.)
* Hesapsiz: kayit Cloudflare'in tuketici (consumer) API'sine dogrudan
  yapilir; hesap/Zero Trust aboneligi gerektirmez.
* Sansur-kacisi odakli: API IP sabitleme, SOCKS5/HTTP-CONNECT üzerinden
  kayit, UDP uç noktasi taramasi, orta-vekil (middle relay) zinciri.
* Dogru beklenti: WARP'in kendi cikis ulkesi secilemez; bkz.
  docs/COUNTRY-SELECTION.md
"""

__version__ = "0.1.11"
__all__ = ["__version__"]
