"""CloudX-WarpNEO komut satiri arayuzu.

Tasarim notu: her komut tek bir is yapar ve insan okunur cikti verir.
Hepsi stdlib ile calisir; ek kurulum gerektirmez.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from typing import List, Optional

from . import __version__
from .api import WarpApiError, WarpClient, is_license_key
from .endpoints import (
    default_scan_targets,
    pick_endpoint,
    scan,
    summarize,
)
from .exporters import SUPPORTED_FORMATS, ExportOptions, export, filename_for
from .geo import COUNTRIES, describe_exit, normalize_country, verify_exit
from .proxies import discover as proxy_discover
from .relay import client_notes, iptables_script, socat_script
from .store import ProfileRecord, ProfileStore, home_dir
from .subs import (
    SubStore,
    country_summary,
    parse_subscription,
    resolve_subscription,
    select as select_sub,
    SUB_SOURCES,
    source_names,
    locate_missing,)
from .wireguard import new_private_key, valid_private_key

# --------------------------------------------------------------------------
# Cikti yardimcilari
# --------------------------------------------------------------------------

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    if not _USE_COLOR:
        return text
    return "\033[%sm%s\033[0m" % (code, text)


@contextmanager
def _messages_to_stderr():
    """Bilgi mesajlarini gecici olarak stderr'e yonlendir.

    Makine okunur cikti ureten komutlarda (``config --print``, JSON cikti)
    kullanilir; boylece yapilandirma metni saf kalir ve dosyaya
    yonlendirilebilir. ``print()`` her cagriide ``sys.stdout``'u tekrar
    okudugu icin bu yontem tum cagri noktalarini degistirmeden calisir.
    """
    previous = sys.stdout
    sys.stdout = sys.stderr
    try:
        yield
    finally:
        sys.stdout = previous


_EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF]")


def _clean_display(text: str) -> str:
    """Abonelik adlarindaki emojileri kaldirir (bazi konsollarda bozuk gorunur)."""
    return _EMOJI_RE.sub("", text).strip() or text


def _perr(text: str = "") -> None:
    """Hata/uyari metinlerini stderr'e yazar; stdout saf kalir."""
    try:
        sys.stderr.write(text + "\n")
    except Exception:
        pass


def info(text: str = "") -> str:
    return _c("36", text)


def ok(text: str) -> str:
    return _c("32", "OK  " + text)


def warn(text: str) -> str:
    return _c("33", "UYARI  " + text)


def err(text: str) -> str:
    return _c("31", "HATA  " + text)


def dim(text: str) -> str:
    return _c("2", text)


def print_header(title: str) -> None:
    print()
    print(_c("1;35", "== %s ==" % title))


def confirm(question: str, assume_yes: bool = False) -> bool:
    if assume_yes:
        print(question + " [evet kabul edildi: --yes]")
        return True
    if not sys.stdin.isatty():
        return False
    try:
        answer = input("%s [e/H] " % question).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in ("e", "evet", "y", "yes")


# --------------------------------------------------------------------------
# Arguman ayristirma
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudx",
        description="CloudX-WarpNEO - hesapsiz Cloudflare WARP VPN araci",
        epilog="Ornek: cloudx register && cloudx connect && cloudx trace")
    parser.add_argument("--version", action="version",
                        version="CloudX-WarpNEO %s" % __version__)
    sub = parser.add_subparsers(dest="command", metavar="komut")

    # register -------------------------------------------------------------
    p = sub.add_parser("register", help="hesapsiz WARP cihazi kaydet")
    p.add_argument("-n", "--name", default="", help="cihaz adi")
    p.add_argument("-m", "--model", default="PC", help="cihaz modeli")
    p.add_argument("-k", "--key", default="",
                   help="var olan WireGuard ozel anahtari (base64)")
    p.add_argument("--license", default="", help="WARP+ lisans anahtari")
    p.add_argument("--via", default="", help="socks5://host:port vekil")
    p.add_argument("--api-ip", default="", help="API IP'sini sabitle")
    p.add_argument("--api-version", default="", help="API surumu (v0aXXXX)")
    p.add_argument("--client-version", default="",
                   help="CF-Client-Version (a-X.Y.Z-NNNN)")
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--yes", "-y", action="store_true",
                   help="Cloudflare kosullarini onayla (etkilesimsiz)")
    p.add_argument("--set-active", action="store_true", default=True,
                   help=argparse.SUPPRESS)

    # list / use / show / rm / import ---------------------------------------
    sub.add_parser("list", help="kayitli profilleri listele")
    p = sub.add_parser("use", help="aktif profil sec")
    p.add_argument("ref")
    p = sub.add_parser("show", help="profil detaylari")
    p.add_argument("ref", nargs="?", default="")
    p = sub.add_parser("rm", help="profili sil")
    p.add_argument("ref")
    p = sub.add_parser("import", help="wg-quick .conf ice aktar")
    p.add_argument("file")
    p.add_argument("-n", "--name", default="")

    # config ----------------------------------------------------------------
    p = sub.add_parser("config", help="istemci yapilandirmasi uret")
    p.add_argument("-f", "--format", default="wg",
                   choices=list(SUPPORTED_FORMATS),
                   help="cikti formati (varsayilan: wg)")
    p.add_argument("-o", "--out", default="", help="cikti dosyasi")
    p.add_argument("--country", default="", help="hedef cikis ulkesi (CC)")
    p.add_argument("--via", default="", help="orta-vekil socks5://host:port")
    p.add_argument("--endpoint-host", default="")
    p.add_argument("--endpoint-port", type=int, default=0)
    p.add_argument("--interface", default="cloudx0", help="arayuz adi")
    p.add_argument("--sub", default="",
                   help="abonelik adi veya URL (orta hop olarak)")
    p.add_argument("--dns", default="", help="DNS sunuculari")
    p.add_argument("--mtu", type=int, default=0)
    p.add_argument("--print", dest="do_print", action="store_true",
                   help="dosyaya yazmadan ekrana bas")

    # connect / disconnect --------------------------------------------------
    p = sub.add_parser("connect", help="tuneli ac")
    p.add_argument("--runner", default="auto",
                   choices=["auto", "wg", "singbox", "xray", "print"],
                   help="nasil yonetilecegi")
    p.add_argument("--iface", default="cloudx0")
    p.add_argument("--country", default="")
    p.add_argument("--via", default="")
    p.add_argument("--sub", default="",
                   help="abonelik adi veya URL (orta hop olarak)")
    p.add_argument("--endpoint-host", default="")
    p.add_argument("--endpoint-port", type=int, default=0)
    p.add_argument("--dry-run", dest="dry_run", action="store_true",
                   help="tunel acmadan yapilandirmayi goster")
    p.add_argument("--dns", default="")
    p.add_argument("--mtu", type=int, default=0)
    p.add_argument("--keep", action="store_true",
                   help="gecici yapilandirma dosyasini silme")
    p = sub.add_parser("disconnect", help="tuneli kapat")
    p.add_argument("--iface", default="cloudx0")
    p.add_argument("--runner", default="auto",
                   choices=["auto", "wg", "singbox", "xray"])

    # check / trace ---------------------------------------------------------
    p = sub.add_parser("check", help="baglantiyi ve cikis ulkesini dogrula")
    p.add_argument("--country", default="")
    p.add_argument("--timeout", type=float, default=10.0)
    p = sub.add_parser("trace", help="cdn-cgi/trace ciktisi")
    p.add_argument("--json", action="store_true")

    # scan / endpoints ------------------------------------------------------
    p = sub.add_parser("scan", help="WARP uc noktalarini tara")
    p.add_argument("--ports", default="2408",
                   help="virgulle ayrilan portlar (varsayilan: 2408)")
    p.add_argument("--hosts", default="",
                   help="virgulle ayrilan ozel hedefler")
    p.add_argument("--timeout", type=float, default=2.0)
    p.add_argument("--concurrency", type=int, default=24)
    p.add_argument("--limit", type=int, default=10, help="gosterilecek sonuc")
    p.add_argument("--apply", action="store_true",
                   help="en iyi uc noktayi profile yaz")

    p = sub.add_parser("endpoints",
                       help="API'den guncel uc noktalari listele")
    p.add_argument("--timeout", type=float, default=15.0)

    # license ---------------------------------------------------------------
    p = sub.add_parser("license", help="WARP+ lisansi uygula")
    p.add_argument("key")

    # proxies ---------------------------------------------------------------
    p = sub.add_parser("proxies", help="ulkeye gore orta-vekil bul")
    p.add_argument("--country", required=True, help="hedef ulke kodu (CC)")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--concurrency", type=int, default=24)
    p.add_argument("--allow-tcp-only", action="store_true",
                   help="UDP aktarimi olmayan vekilleri de goster")

    # relay -----------------------------------------------------------------
    p = sub.add_parser("relay", help="hedef ulke icin VPS relay scripti")
    p.add_argument("--country", required=True)
    p.add_argument("--method", default="socat",
                   choices=["socat", "iptables"])
    p.add_argument("--port", type=int, default=2408)
    p.add_argument("--warp-endpoint", default="162.159.192.1")
    p.add_argument("--warp-port", type=int, default=2408)
    p.add_argument("-o", "--out", default="")

    # sub (abonelik) -------------------------------------------------------
    p = sub.add_parser("sub", help="abonelik (sub) yonetimi ve kullanimi")
    sub_sub = p.add_subparsers(dest="sub_command", metavar="islem")
    q = sub_sub.add_parser("add", help="abonelik linki ekle")
    q.add_argument("url")
    q.add_argument("-n", "--name", default="")
    q = sub_sub.add_parser("list", help="ekli abonelikleri listele")
    q = sub_sub.add_parser("remove", help="abonelik kaldir")
    q.add_argument("name")
    q = sub_sub.add_parser("fetch", help="abonelikten proxy cek ve listele")
    q.add_argument("ref", nargs="?", default="", help="ad veya URL")
    q.add_argument("--country", default="", help="ulke filtresi (CC)")
    q.add_argument("--limit", type=int, default=25)
    q.add_argument("--timeout", type=float, default=20.0)
    q.add_argument("--check", action="store_true",
                   help="proxy'lerin canli olup olmadigini test et")
    q.add_argument("--check-timeout", type=float, default=5.0)
    q.add_argument("--all", action="store_true",
                   help="UDP tasimayanlari da goster")
    q.add_argument("--locate", action="store_true",
                   help="ulkesi yazilmayan proxy'lerin IP'sinden ulke belirle")
    q.add_argument("--locate-limit", type=int, default=40)
    q = sub_sub.add_parser("use", help="varsayilan abonelik sec")
    q.add_argument("name")
    q = sub_sub.add_parser("sources", help="bilinen ucretsiz kaynaklari goster")
    q.add_argument("source", nargs="?", default="",
                   help="verilirse o kaynagi dogrudan ekler")

    # serve -----------------------------------------------------------------
    p = sub.add_parser("serve", help="yerel web arayuzu")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)

    # doctor ----------------------------------------------------------------
    p = sub.add_parser("doctor", help="ortam denetimi")
    p.add_argument("--api-ip", default="")

    return parser


# --------------------------------------------------------------------------
# Komutlar
# --------------------------------------------------------------------------

def cmd_register(args) -> int:
    if not args.yes and not confirm(
            "Cloudflare Kosullari kabul ediliyor mu? "
            "(https://www.cloudflare.com/application/terms/)"):
        _perr(err("kosullar kabul edilmedi; --yes ile onaylayabilirsiniz"))
        return 2

    store = ProfileStore()
    settings = store.settings
    client = WarpClient(
        api_ip=args.api_ip, proxy=args.via, timeout=args.timeout,
        version=args.api_version or settings.get("api_version", "v0a5641"),
        client_version=args.client_version
        or settings.get("client_version", "a-6.38.9-5641"),
    )

    if args.key:
        private_key = args.key
        if not valid_private_key(private_key):
            _perr(err("gecersiz WireGuard ozel anahtari"))
            return 2
    else:
        private_key = new_private_key()

    from .wireguard import public_key
    public = public_key(private_key)

    print(info("Cloudflare WARP tuketici API'sine kayit yapiliyor..."))
    print(dim("  %s" % client.last_url or "api.cloudflareclient.com"))
    if args.via:
        print(dim("  vekil: %s" % args.via))
    if args.api_ip:
        print(dim("  API IP sabit: %s" % args.api_ip))

    try:
        registration = client.register(public, model=args.model, name=args.name)
    except WarpApiError as exc:
        _perr(err("kayit basarisiz: %s" % exc))
        if "network access not allowed" in str(exc).lower():
            print(dim("  Not: kaydi bir Cloudflare Worker uzerinden yapmak "
                      "mumkun degildir; dogrudan veya normal bir vekil "
                      "kullanin."))
        return 1

    if not registration.config or not registration.config.addresses_v4:
        _perr(err("kayit yaniti beklenen WireGuard bilgisini icermiyor"))
        print(dim("  yanit: %s" % json.dumps(registration.account)[:400]))
        return 1

    config = registration.config
    endpoints = config.endpoints()
    host, port = endpoints[0].primary if endpoints else ("162.159.192.1", 2408)

    from .wireguard import WireGuardProfile
    profile = WireGuardProfile(
        private_key=private_key,
        address_v4=config.addresses_v4[0] if config.addresses_v4 else "",
        address_v6=config.addresses_v6[0] if config.addresses_v6 else "",
        peer_public_key=config.peer_public_key(),
        endpoint_host=host,
        endpoint_port=port,
        keepalive=25,
    )

    record = store.add(
        name=args.name or "cloudx-%s" % registration.device_id[:6],
        profile=profile,
        device_id=registration.device_id,
        token=registration.token,
        license_key=registration.license_key,
        warp_plus=registration.warp_plus,
        account=registration.account,
    )

    print()
    print(ok("cihaz kaydedildi (hesap gerekmeden)"))
    print("  profil id    : %s" % record.id)
    print("  cihaz id     : %s" % registration.device_id)
    print("  WireGuard    : %s" % profile.endpoint())
    print("  adresler     : %s" % ", ".join(profile.addresses()))
    print("  WARP+        : %s" % ("evet" if registration.warp_plus else "hayir"))
    print("  depo         : %s" % home_dir())
    print()
    print(info("Siradaki adim:  cloudx connect   (tuneli ac)"))
    print(info("Dogrula       :  cloudx trace"))
    if args.license and not is_license_key(args.license):
        _perr(warn("lisans anahtari XXXXXXXX-XXXXXXXX-XXXXXXXX biciminde olmali"))
    elif args.license:
        try:
            client.set_license(registration.token, registration.device_id,
                               args.license)
            record.license_key = args.license
            record.warp_plus = True
            store.update(record)
            print(ok("WARP+ lisansi uygulandi"))
        except WarpApiError as exc:
            _perr(warn("lisans uygulanamadi: %s" % exc))
    return 0


def cmd_list(args) -> int:
    store = ProfileStore()
    records = store.all()
    if not records:
        print(info("Kayitli profil yok. 'cloudx register' ile baslayin."))
        return 0
    active = store.data.get("active") or ""
    print_header("%d profil" % len(records))
    for record in records:
        marker = "*" if record.id == active else " "
        plus = " [WARP+]" if record.warp_plus else ""
        print(" %s %-14s %-18s %-28s%s" % (
            marker, record.id, record.name,
            record.profile.endpoint(), plus))
        if record.profile.exit_country:
            print("     cikis ulkesi: %s" % record.profile.exit_country)
        if record.profile.via_proxy:
            print("     orta-vekil  : %s" % record.profile.via_proxy)
    print()
    print(dim("  (*) aktif profil. Degistirmek icin: cloudx use <id>"))
    return 0


def cmd_use(args) -> int:
    store = ProfileStore()
    try:
        record = store.set_active(args.ref)
    except KeyError as exc:
        _perr(err(str(exc)))
        return 1
    print(ok("aktif profil: %s (%s)" % (record.name, record.id)))
    return 0


def cmd_show(args) -> int:
    store = ProfileStore()
    record = store.get(args.ref) or store.active()
    if not record:
        _perr(err("profil bulunamadi"))
        return 1
    profile = record.profile
    print_header("Profil: %s" % record.label)
    print("  id            : %s" % record.id)
    print("  cihaz id      : %s" % (record.device_id or "-"))
    print("  olusturma     : %s" % time.strftime(
        "%Y-%m-%d %H:%M", time.localtime(record.created_at)))
    print("  WARP+         : %s" % ("evet" if record.warp_plus else "hayir"))
    print("  ozel anahtar  : %s" % _mask(profile.private_key))
    print("  acik anahtar  : %s" % profile.public_key())
    print("  uc nokta      : %s" % profile.endpoint())
    print("  adresler      : %s" % ", ".join(profile.addresses()))
    print("  peer pubkey   : %s" % profile.peer_public_key)
    print("  DNS / MTU     : %s / %d" % (profile.dns, profile.mtu))
    print("  keepalive     : %d" % profile.keepalive)
    if profile.via_proxy:
        print("  orta-vekil    : %s" % profile.via_proxy)
    if profile.exit_country:
        print("  cikis ulkesi  : %s" % profile.exit_country)
    if record.license_key:
        print("  lisans        : %s" % _mask(record.license_key))
    print()
    print(dim("  Tam anahtari gormek: cloudx config --format json --print"))
    return 0


def _mask(text: str) -> str:
    if not text:
        return "-"
    if len(text) <= 12:
        return text[:4] + "..."
    return text[:8] + "..." + text[-4:]


def cmd_rm(args) -> int:
    store = ProfileStore()
    try:
        record = store.remove(args.ref)
    except KeyError as exc:
        _perr(err(str(exc)))
        return 1
    print(ok("silindi: %s (%s)" % (record.name, record.id)))
    print(dim("  Not: Cloudflare tarafindaki cihaz kaydini silmek icin "
              "'cloudx endpoints' yanitindaki cihaz kimligi ile API'ye "
              "DELETE istegi gerekir (henuz komut satirinda yok)."))
    return 0


def cmd_import(args) -> int:
    try:
        with open(args.file, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError as exc:
        _perr(err("dosya okunamadi: %s" % exc))
        return 1
    store = ProfileStore()
    try:
        record = store.import_wgquick(text, name=args.name)
    except Exception as exc:
        _perr(err("ice aktarim basarisiz: %s" % exc))
        return 1
    print(ok("ice aktarildi: %s (%s)" % (record.name, record.id)))
    print(dim("  Uc nokta: %s" % record.profile.endpoint()))
    return 0


def _resolve_sub_proxy(ref: str, country: str = "",
                       timeout: float = 20.0):
    """--sub degerinden (ad veya URL) kullanilabilir bir proxy sec."""
    if not ref:
        return None
    name, proxies = resolve_subscription(ref, timeout=timeout)
    print(info("Abonelik '%s': %d proxy" % (name, len(proxies))))
    candidates = select_sub(proxies, country=country,
                            require_udp=True, limit=30)
    if not candidates:
        _perr(warn("UDP tasiyan proxy bulunamadi; UDP yetenegi belirsiz "
                   "olanlar da deneniyor"))
        candidates = select_sub(proxies, country=country,
                                require_udp=False, limit=30)
    if not candidates:
        raise ValueError("abonelikte uygun proxy yok (ulke filtresi: %s)"
                         % (country or "yok"))
    if country:
        matching = [c for c in candidates if c.country == country.upper()]
        if matching:
            candidates = matching
    best = candidates[0]
    print(info("Secilen orta hop: %s (%s, %s)"
               % (_clean_display(best.name) or best.raw_uri(), best.scheme,
                  best.country or "ulke bilinmiyor")))
    return best


def _options(args, with_sub: bool = False) -> ExportOptions:
    sub_proxy = None
    if with_sub:
        sub_ref = getattr(args, "sub", "") or ""
        if sub_ref:
            sub_proxy = _resolve_sub_proxy(
                sub_ref, country=getattr(args, "country", "") or "",
                timeout=float(getattr(args, "timeout", 20.0)))
    return ExportOptions(
        endpoint_host=getattr(args, "endpoint_host", ""),
        endpoint_port=getattr(args, "endpoint_port", 0),
        via_proxy=getattr(args, "via", ""),
        exit_country=getattr(args, "country", ""),
        interface_name=getattr(args, "interface", "cloudx0"),
        dns=getattr(args, "dns", ""),
        mtu=getattr(args, "mtu", 0),
        sub_proxy=sub_proxy,
    )


def cmd_config(args) -> int:
    store = ProfileStore()
    record = store.get("") or store.active()
    if not record:
        _perr(err("aktif profil yok; once 'cloudx register'"))
        return 1

    if args.country and not args.via and not getattr(args, "sub", ""):
        code, name, _ = normalize_country(args.country)
        _perr(warn("cikis ulkesi secimi icin orta hop gerekli (%s)."
                   % (name or code)))
        print(dim("  --via socks5://<hedef-ulke-vekil>   veya   --sub <ad>"))
        print(dim("  Abonelik/vik bulmak icin: cloudx proxies --country %s" % code))
        print(dim("  Kararli yontem: cloudx relay --country %s" % code))
        print()

    with _messages_to_stderr():
        try:
            options = _options(args, with_sub=True)
        except (KeyError, ValueError, OSError) as exc:
            # OSError: ag/TLS hatalari (ssl.SSLError bir OSError alt sinifidir)
            _perr(err(str(exc).strip('"\'')))
            return 1
    try:
        text = export(record, args.format, options)
    except ValueError as exc:
        _perr(err(str(exc)))
        return 1

    if args.do_print or not args.out:
        # Yapilandirma metni stdout'ta saf kalir; ipuclari stderr'e gider.
        with _messages_to_stderr():
            if not args.out:
                print()
                print(dim("  Dosyaya yazmak icin: cloudx config -f %s -o %s"
                          % (args.format,
                             filename_for(record, args.format))))
        print(text)
        return 0

    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(text)
    print(ok("yazildi: %s" % args.out))
    print(dim("  format: %s, profil: %s" % (args.format, record.label)))
    return 0


def _find_binary(*names: str) -> Optional[str]:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def cmd_connect(args) -> int:
    store = ProfileStore()
    record = store.active()
    if not record:
        _perr(err("aktif profil yok; once 'cloudx register'"))
        return 1

    if (args.country and not args.via and not args.endpoint_host
            and not getattr(args, "sub", "")):
        code, name, _ = normalize_country(args.country)
        _perr(warn("--country %s icin --via, --endpoint-host veya --sub gerekli"
                   % (name or code)))

    with _messages_to_stderr():
        try:
            options = _options(args, with_sub=True)
        except (KeyError, ValueError, OSError) as exc:
            # OSError: ag/TLS hatalari (ssl.SSLError bir OSError alt sinifidir)
            _perr(err(str(exc).strip('"\'')))
            return 1
    runner = args.runner
    if args.dry_run:
        runner = "print"
    elif runner == "auto":
        runner = "wg" if _find_binary("wg-quick", "wg") else "print"

    if (options.via_proxy or options.sub_proxy) and runner == "wg":
        _perr(err("wg-quick orta-vekil zincirini desteklemez."))
        print(dim("  Kullanin: cloudx connect --runner singbox "
                  "--via <socks5://...> veya --sub <ad>"))
        print(dim("  ya da   : cloudx config -f singbox --sub <ad> -o cb.json"))
        return 2

    if runner == "print" or args.dry_run:
        text = export(record, "wg" if runner == "wg" else "singbox", options)
        print(text)
        _perr(dim("  [kuru calistma] gercek bir tunel acilmadi"))
        return 0

    if runner == "wg":
        return _connect_wg(record, options, args)

    return _connect_client(runner, record, options, args)


def _connect_wg(record: ProfileRecord, options: ExportOptions, args) -> int:
    wg_quick = _find_binary("wg-quick")
    if not wg_quick:
        _perr(err("wg-quick bulunamadi. Kurulum:"))
        print(dim("  Debian/Ubuntu: apt install wireguard-tools"))
        print(dim("  Termux       : pkg install wireguard-tools"))
        print(dim("  Alternatif   : cloudx config -f singbox -o cb.json"))
        return 1

    text = export(record, "wg", options)
    path = os.path.join(tempfile.gettempdir(), "cloudx-%s.conf" % record.id[:8])
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        _perr(warn("wg-quick root yetkisi ister; sudo ile calistirin:"))
        print(dim("  sudo cloudx connect --iface %s" % args.iface))
        print(dim("  veya elle: sudo wg-quick up %s" % path))
        return 2

    print(info("wg-quick ile tunel aciliyor (%s)..." % args.iface))
    result = subprocess.run([wg_quick, "up", path],
                            capture_output=True, text=True)
    if result.returncode != 0:
        _perr(err("wg-quick basarisiz: %s" % _tail(result.stderr or result.stdout)))
        if not args.keep:
            os.unlink(path)
        return 1
    print(ok("tunel acildi: %s -> %s" % (args.iface, record.profile.endpoint())))
    if not args.keep:
        os.unlink(path)
    else:
        print(dim("  yapilandirma: %s" % path))
    print(info("Dogrula: cloudx trace"))
    return 0


def _connect_client(runner: str, record: ProfileRecord,
                    options: ExportOptions, args) -> int:
    binaries = {"singbox": ("sing-box",), "xray": ("xray",)}
    binary = _find_binary(*binaries[runner])
    if not binary:
        _perr(err("%s bulunamadi" % runner))
        print(dim("  sing-box: https://sing-box.sagernet.org/installation/"))
        print(dim("  Alternatif: cloudx config -f %s -o cb.json" % runner))
        return 1

    fmt = "singbox" if runner == "singbox" else "xray"
    text = export(record, fmt, options)
    path = os.path.join(tempfile.gettempdir(), "cloudx-%s.%s"
                        % (record.id[:8], "json"))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)

    cmd = [binary, "run", "-c", path]
    if runner == "xray":
        cmd = [binary, "run", "-c", path]
    print(info("%s baslatiliyor (Ctrl+C ile durdur)..." % runner))
    print(dim("  yapilandirma: %s" % path))
    try:
        proc = subprocess.run(cmd)
        return proc.returncode
    except KeyboardInterrupt:
        print()
        print(ok("durduruldu"))
        return 0


def cmd_disconnect(args) -> int:
    runner = args.runner
    if runner == "auto":
        runner = "wg" if _find_binary("wg-quick") else "wg"
    if runner == "wg":
        wg_quick = _find_binary("wg-quick", "wg")
        if not wg_quick:
            _perr(warn("wg-quick yok; elle kapatmak icin: "
                       "sudo wg-quick down <conf>"))
            return 1
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            _perr(warn("root yetkisi gerekli: sudo cloudx disconnect"))
            return 2
        result = subprocess.run([wg_quick, "down", args.iface],
                                capture_output=True, text=True)
        if result.returncode != 0:
            _perr(err("kapatma basarisiz: %s"
                      % _tail(result.stderr or result.stdout)))
            return 1
        print(ok("tunel kapatildi: %s" % args.iface))
        return 0
    print(dim("  %s arka plan sureci ise Ctrl+C ile durdurulur" % runner))
    return 0


def _tail(text: str, lines: int = 6) -> str:
    parts = [l for l in (text or "").splitlines() if l.strip()]
    return " | ".join(parts[-lines:]) if parts else "-"


def _client(timeout: float) -> WarpClient:
    store = ProfileStore()
    settings = store.settings
    return WarpClient(timeout=timeout,
                      version=settings.get("api_version", "v0a5641"),
                      client_version=settings.get("client_version",
                                                  "a-6.38.9-5641"))


def cmd_trace(args) -> int:
    client = _client(10.0)
    trace = client.trace()
    if not trace:
        _perr(err("trace alinamadi - internet baglantinizi kontrol edin"))
        return 1
    if args.json:
        print(json.dumps(trace, indent=2, ensure_ascii=False))
        return 0
    print_header("cdn-cgi/trace")
    for key in sorted(trace):
        value = trace[key]
        extra = ""
        if key == "colo":
            extra = "  (%s)" % _colo_extra(value)
        elif key == "loc":
            code, name, known = normalize_country(value)
            extra = "  (%s)" % (name if known else "?")
        print("  %-10s = %s%s" % (key, value, extra))
    print()
    print(info("Ozet: %s" % describe_exit(trace)))
    return 0


def _colo_extra(colo: str) -> str:
    from .geo import colo_country, colo_city
    country = colo_country(colo)
    city = colo_city(colo)
    if not country:
        return "bilinmeyen veri merkezi"
    return "%s, %s" % (city, COUNTRIES.get(country, country))


def cmd_check(args) -> int:
    client = _client(args.timeout)
    print_header("Baglanti dogrulamasi")
    trace = client.trace()
    if not trace:
        _perr(err("trace alinamadi"))
        return 1
    print(info(describe_exit(trace)))
    warp = trace.get("warp", "")
    if warp in ("off", "", "unknown"):
        _perr(warn("WARP etkin degil gibi gorunuyor (warp=%s)" % (warp or "?")))
        print(dim("  Tunelin acik oldugundan emin olun: cloudx connect"))
    else:
        print(ok("WARP etkin (warp=%s)" % warp))
    if args.country:
        good, message = verify_exit(trace, args.country)
        print(("  " + ok(message)) if good else ("  " + warn(message)))
        if not good:
            print(dim("  Not: WARP cikis ulkesi dogrudan secilemez; hedef "
                      "ulkedeki bir orta-vekil gerekir. Bkz. docs/"))
        return 0 if good else 3
    return 0


def cmd_scan(args) -> int:
    store = ProfileStore()
    record = store.active()
    if not record:
        _perr(err("aktif profil yok; once 'cloudx register'"))
        return 1

    ports = [int(p) for p in args.ports.split(",") if p.strip().isdigit()]
    if args.hosts:
        targets = [h.strip() for h in args.hosts.split(",") if h.strip()]
    else:
        targets = default_scan_targets(ports or [2408])

    print_header("WARP uc nokta taramasi")
    print("  hedef sayisi : %d" % len(targets))
    print("  zaman asimi  : %.1fs" % args.timeout)
    print("  es zamanlilik: %d" % args.concurrency)
    print()

    def on_result(result):
        if result.reachable:
            print("  %-28s %-18s %6.2f ms" % (
                result.target, result.kind, result.rtt_ms))

    results = scan(targets, record.profile.private_key,
                   record.profile.peer_public_key,
                   timeout=args.timeout, concurrency=args.concurrency,
                   on_result=on_result)
    stats = summarize(results)
    print()
    print(info("Ozet: %(reachable)d/%(total)d uc nokta erisilebilir, "
               "en iyi RTT %(best_rtt_ms)s ms" % stats))

    if not stats["reachable"]:
        _perr(warn("Hicbir uc nokta yanit vermadi."))
        print(dim("  - UDP 2408 aginizda engellenmis olabilir"))
        print(dim("  - Sansurlu agda kaydi/taramayi calisan bir vekil "
                  "uzerinden yapmayi deneyin"))
        print(dim("  - WARP uc noktalari anycast'tir; baska bir agdan "
                  "deneyin"))
        return 3

    best = pick_endpoint(results)
    if best:
        print(info("En iyi uc nokta: %s (%s, %.2f ms)"
                   % (best.target, best.kind, best.rtt_ms)))
        if args.apply:
            record.profile.endpoint_host = best.host
            record.profile.endpoint_port = best.port
            store.update(record)
            print(ok("profil guncellendi: %s" % best.target))
        else:
            print(dim("  Uygulamak icin: cloudx scan --apply"))
    return 0


def cmd_endpoints(args) -> int:
    store = ProfileStore()
    record = store.active()
    if not record:
        _perr(err("aktif profil yok"))
        return 1
    if not record.token or not record.device_id:
        _perr(err("profilde device token yok; yeniden kayit olun"))
        return 1
    client = _client(args.timeout)
    endpoints = client.endpoints(record.token, record.device_id)
    if not endpoints:
        _perr(warn("uc nokta listesi alinamadi (token gecersiz olabilir)"))
        return 1
    print_header("%d WARP uc noktasi" % len(endpoints))
    for endpoint in endpoints:
        print("  %s" % ", ".join(endpoint.candidates()))
    return 0


def cmd_license(args) -> int:
    if not is_license_key(args.key):
        _perr(err("lisana anahtari XXXXXXXX-XXXXXXXX-XXXXXXXX biciminde olmali"))
        return 2
    store = ProfileStore()
    record = store.active()
    if not record:
        _perr(err("aktif profil yok"))
        return 1
    if not record.token or not record.device_id:
        _perr(err("profilde device token yok"))
        return 1
    client = _client(20.0)
    try:
        client.set_license(record.token, record.device_id, args.key)
    except WarpApiError as exc:
        _perr(err("lisans uygulanamadi: %s" % exc))
        return 1
    record.license_key = args.key
    record.warp_plus = True
    store.update(record)
    print(ok("WARP+ lisansi uygulandi: %s" % args.key))
    return 0


def cmd_proxies(args) -> int:
    code, name, known = normalize_country(args.country)
    if not code:
        _perr(err("gecerli bir ulke kodu verin (orn. DE, NL, TR)"))
        return 2
    if not known:
        _perr(warn("%s listede yok ama deneniyor" % code))

    print_header("Orta-vekil kesfi: %s (%s)" % (name or code, code))
    print(dim("  Ucretsiz SOCKS5 listeleri cekiliyor, vekillerin ulkeleri "
              "Cloudflare trace ile belirleniyor..."))

    def progress(message):
        print(dim("  %s" % message))

    try:
        entries = proxy_discover(
            country=code, limit=args.limit, timeout=args.timeout,
            concurrency=args.concurrency, require_udp=not args.allow_tcp_only,
            progress=progress)
    except ValueError as exc:
        _perr(err(str(exc)))
        return 2

    if not entries:
        _perr(warn("%s icin uygun vekil bulunamadi" % (name or code)))
        print(dim("  - Ucretsiz listeler surekli degisir; tekrar deneyin"))
        print(dim("  - Kararli cozum: hedef ulkedeki bir VPS + "
                  "'cloudx relay --country %s'" % code))
        return 3

    print()
    print(info("%d vekil hazir:" % len(entries)))
    for entry in entries:
        print("  %s" % entry.label())
    print()
    print(info("Kullanim:"))
    print("  cloudx connect --runner singbox --via %s"
          % entries[0].url)
    print("  cloudx config -f singbox --via %s -o cloudx-%s.json"
          % (entries[0].url, code.lower()))
    print(info("Dogrula: cloudx trace   (colo=%s olmali)" % code))
    return 0


def cmd_relay(args) -> int:
    code, name, known = normalize_country(args.country)
    if not known:
        _perr(warn("%s listede yok, yine de script uretiliyor" % code))
    script = (socat_script(args.port, args.warp_endpoint, args.warp_port)
              if args.method == "socat"
              else iptables_script(args.port, args.warp_endpoint,
                                   args.warp_port))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(script)
        os.chmod(args.out, 0o755)
        print(ok("relay scripti yazildi: %s" % args.out))
        print(dim("  Hedef VPS'te calistirin: bash %s" % args.out))
    else:
        print(script)
    print()
    for line in client_notes(args.country):
        print("  %s" % line)
    return 0


def cmd_serve(args) -> int:
    from .webui import serve
    print(info("Web arayuzu: http://%s:%d" % (args.host, args.port)))
    print(dim("  Durdurmak icin Ctrl+C"))
    serve(args.host, args.port)
    return 0


def cmd_doctor(args) -> int:
    print_header("Ortam denetimi")
    print("  Python      : %s" % sys.version.split()[0])
    print("  Platform    : %s" % sys.platform)
    print("  Depo        : %s" % home_dir())

    store = ProfileStore()
    records = store.all()
    print("  Profiller   : %d" % len(records))
    if records:
        print("  Aktif       : %s" % (store.active().label if store.active()
                                      else "-"))

    for binary, hint in (("wg-quick", "apt install wireguard-tools"),
                         ("wg", "wireguard-tools"),
                         ("sing-box", "https://sing-box.sagernet.org"),
                         ("xray", "https://xtls.github.io"),
                         ("socat", "apt install socat")):
        path = _find_binary(binary)
        print("  %-12s : %s" % (binary, path or dim("yok (%s)" % hint)))

    print()
    print(info("API erisimi deneniyor..."))
    client = WarpClient(api_ip=args.api_ip, timeout=6.0)
    try:
        ips = client._request("GET", "/%s/client_config" % client.version)
        print(ok("API erisilebilir (HTTP %s)" % ips[0]))
    except WarpApiError as exc:
        status = exc.status
        if status:
            _perr(warn("API yanit verdi ama hata dondu: HTTP %s" % status))
        else:
            _perr(err("API erisilemiyor: %s" % _short_error(exc)))
        if args.api_ip:
            print(dim("  Sabit IP deneniyor: %s" % args.api_ip))
        print(dim("  - DNS zehirlenmesi varsa: cloudx register --api-ip <IP>"))
        print(dim("  - API engelliyse: once calisan bir vekil bulun, sonra "
                  "cloudx register --via socks5://..."))

    print()
    print(info("Trace deneniyor..."))
    trace = client.trace()
    if trace:
        print(ok(describe_exit(trace)))
    else:
        _perr(warn("trace alinamadi"))
    return 0


def _short_error(exc: Exception, limit: int = 200) -> str:
    text = " ".join(str(exc).split())
    return text[:limit] + ("..." if len(text) > limit else "")


def cmd_sub(args) -> int:
    """Abonelik (sub) yonetimi: add / list / remove / fetch / use."""
    action = getattr(args, "sub_command", "") or ""
    store = SubStore()

    if action == "add":
        try:
            entry = store.add(args.url, name=args.name)
        except ValueError as exc:
            _perr(err(str(exc)))
            return 2
        print(ok("abonelik eklendi: %s" % entry["name"]))
        print(dim("  url: %s" % entry["url"]))
        print(info("Siradaki adim: cloudx sub fetch"))
        return 0

    if action == "list":
        entries = store.all()
        if not entries:
            print(info("Ekli abonelik yok."))
            print(dim("  Ornek: cloudx sub add https://example.com/sub"))
            return 0
        print_header("%d abonelik" % len(entries))
        for entry in entries:
            marker = "*" if entry["name"] == store.data.get("active") else " "
            last = entry.get("last_fetch") or 0
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(last)) \
                if last else "henuz cekilmedi"
            print(" %s %-16s %-40s %s (%d proxy)"
                  % (marker, entry["name"], entry["url"][:40], when,
                     entry.get("count", 0)))
        print()
        print(dim("  (*) varsayilan. Degistirmek icin: cloudx sub use <ad>"))
        return 0

    if action == "remove":
        if store.remove(args.name):
            print(ok("kaldirildi: %s" % args.name))
            return 0
        _perr(err("abonelik bulunamadi: %s" % args.name))
        return 1

    if action == "use":
        try:
            store.set_active(args.name)
        except KeyError as exc:
            _perr(err(str(exc)))
            return 1
        print(ok("varsayilan abonelik: %s" % args.name))
        return 0

    if action == "sources":
        # dogrudan ekleme mi?
        if args.source:
            name = args.source.strip().lower()
            meta = SUB_SOURCES.get(name)
            if not meta:
                _perr(err("bilinmeyen kaynak: %s" % name))
                _perr(dim("  'cloudx sub sources' ile listeyi gorun"))
                return 2
            try:
                entry = store.add(meta["url"], name=name)
            except ValueError as exc:
                _perr(err(str(exc)))
                return 2
            print(ok("abonelik eklendi: %s" % entry["name"]))
            print(dim("  url: %s" % entry["url"]))
            print(info("Siradaki adim: cloudx sub fetch --locate"))
            return 0
        print_header("Bilinen ucretsiz abonelik kaynaklari")
        for name in source_names():
            meta = SUB_SOURCES[name]
            print("  %-14s %s" % (name, meta["note"]))
            print("  %-14s %s" % ("", meta["url"]))
        print()
        print(dim("  Eklemek icin : cloudx sub sources <ad>"))
        print(dim("  Veya         : cloudx sub add <url>"))
        print(dim("  Telegram sn:// kisayollari da calisir: cloudx sub add 'sn://...'"))
        return 0

    if action == "fetch":
        ref = args.ref or (store.active or {}).get("name", "")
        if not ref:
            _perr(err("abonelik adi/URL verin veya once 'cloudx sub add'"))
            return 2
        try:
            name, proxies = resolve_subscription(ref, timeout=args.timeout)
        except (KeyError, ValueError) as exc:
            _perr(err(str(exc)))
            return 1
        if not proxies:
            _perr(warn("abonelikte proxy bulunamadi"))
            return 3

        if getattr(args, "locate", False):
            missing = sum(1 for e in proxies if not e.country)
            if missing:
                print(info("IP coografyasindan ulke belirleniyor "
                           "(%d proxy, ip-api.com)..." % missing))
                locate_missing(proxies, limit=args.locate_limit)
                found = sum(1 for e in proxies if e.geo_guessed)
                print(info("%d proxy'nin ulkesi IP'den bulundu" % found))
                print()

        wanted, wanted_name, known = normalize_country(args.country)
        print_header("Abonelik '%s': %d proxy" % (name, len(proxies)))
        summary = country_summary(proxies)
        if summary:
            print(info("Ulkeler: %s" % ", ".join(
                "%s:%d" % (code, count) for code, count in summary.items())))
            print()

        if args.check:
            print(info("Canlilik kontrolu yapiliyor (TCP/TLS)..."))
            from .subs import filter_alive
            proxies = filter_alive(proxies, timeout=args.check_timeout)
            print(info("%d proxy canli" % len(proxies)))
            print()

        selected = select_sub(proxies, country=args.country,
                              require_udp=not args.all, limit=args.limit)
        if not selected:
            _perr(warn("Filtreye uygun proxy yok (ulke=%s, udp gerekli=%s)"
                       % (args.country or "-", not args.all)))
            print(dim("  --all ile UDP yetenegi belirsiz olanlari da gosterin"))
            return 3

        print(info("Kullanilabilir orta hop'lar (ilk %d):" % len(selected)))
        for entry in selected[:args.limit]:
            print("  %s" % entry.label())
        print()
        print(info("Kullanim:"))
        print("  cloudx connect --runner singbox --sub %s --country %s"
              % (name, args.country or "CC"))
        print("  cloudx config -f singbox --sub %s --country %s -o cb.json"
              % (name, args.country or "CC"))
        print(info("Dogrula: cloudx trace   (beklenen colo=%s)"
                   % (args.country.upper() if args.country else "?")))
        return 0

    _perr(err("bilinmeyen islem: %s (add/list/remove/fetch/use)" % action))
    return 2


# --------------------------------------------------------------------------
# Komut semasi
# --------------------------------------------------------------------------

COMMANDS = {
    "register": cmd_register,
    "list": cmd_list,
    "use": cmd_use,
    "show": cmd_show,
    "rm": cmd_rm,
    "import": cmd_import,
    "config": cmd_config,
    "connect": cmd_connect,
    "disconnect": cmd_disconnect,
    "check": cmd_check,
    "trace": cmd_trace,
    "scan": cmd_scan,
    "endpoints": cmd_endpoints,
    "license": cmd_license,
    "proxies": cmd_proxies,
    "relay": cmd_relay,
    "sub": cmd_sub,
    "serve": cmd_serve,
    "doctor": cmd_doctor,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        print()
        print(info("Hizli baslangic:"))
        print("  cloudx register     # hesapsiz cihaz kaydi")
        print("  cloudx connect      # tuneli ac")
        print("  cloudx trace        # cikis noktasini gor")
        print("  cloudx doctor       # ortam denetimi")
        print("  cloudx --help")
        return 0
    handler = COMMANDS.get(args.command)
    if not handler:
        parser.print_help()
        return 2
    try:
        return handler(args)
    except KeyboardInterrupt:
        print()
        _perr(dim("iptal edildi"))
        return 130
    except WarpApiError as exc:
        _perr(err(str(exc)))
        return 1
    except Exception as exc:  # beklenmeyen hatalari da insan okunur yap
        _perr(err("beklenmeyen hata: %s" % _short_error(exc)))
        if os.environ.get("CLOUDX_DEBUG"):
            raise
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
