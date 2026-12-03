"""Hedef ulkedeki bir VPS'i 'orta-vekil' (relay) olarak kuran scriptler.

Neden VPS?
----------
Ucretsiz SOCKS5 vekillerin UDP aktarimi cogunlukla calismaz ve hizli
olarak olur. Hedef ulkedeki kucuk bir VPS ise:

1. WireGuard UDP paketlerinizi alir,
2. WARP uc noktasina iletir,
3. Cloudflare trafigi *o ulkeden* girdiginizi gorur ve cikisi oraya yapar.

Bu yontem ulke secimini kararli (deterministik) hale getirir. Scriptler
`socat` (en basit) ve `iptables` (en dusuk gecikmeli) icin uretilir.
"""

from __future__ import annotations

from typing import List

from .endpoints import DEFAULT_PORTS


def socat_script(relay_port: int = 2408, warp_endpoint: str = "162.159.192.1",
                 warp_port: int = 2408) -> str:
    """socat tabanli tek dosya kurulum scripti (systemd servisi kurar)."""
    return f"""#!/usr/bin/env bash
# CloudX-WarpNEO - orta-vekil (relay) kurulumu [socat]
# Hedef: bu VPS uzerinden WARP uc noktasina UDP {relay_port} yonlendirmek.
# Kullanim: bash relay.sh   (root yetkisi gerekir)
set -euo pipefail

RELAY_PORT={relay_port}
WARP_ENDPOINT="{warp_endpoint}"
WARP_PORT={warp_port}

echo "[*] socat kuruluyor..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq socat
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q socat
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache socat
else
  echo "Lutfen socat'i elle kurun." >&2; exit 1
fi

echo "[*] UDP ${{RELAY_PORT}} -> ${{WARP_ENDPOINT}}:${{WARP_PORT}} yonlendirmesi kuruluyor..."
cat >/etc/systemd/system/cloudx-relay.service <<UNIT
[Unit]
Description=CloudX-WarpNEO middle relay
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/socat UDP4-LISTEN:{relay_port},fork,reuseaddr UDP4:{warp_endpoint}:{warp_port}
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now cloudx-relay.service

echo
echo "[+] Relay hazir. CloudX tarafinda su komutu kullanin:"
echo "    cloudx connect --endpoint-host <BU-VPS-IP> --endpoint-port {relay_port}"
echo "    cloudx config  --endpoint-host <BU-VPS-IP> --endpoint-port {relay_port} -o cloudx.conf"
echo
echo "[+] Cikis ulkesini dogrulamak icin:"
echo "    cloudx trace      # colo=... hedef ulkenin veri merkezi olmali"
echo
echo "[+] Servis durumu: systemctl status cloudx-relay"
"""


def iptables_script(relay_port: int = 2408, warp_endpoint: str = "162.159.192.1",
                    warp_port: int = 2408) -> str:
    """iptables DNAT tabanli (daha dusuk gecikmeli) alternatif."""
    return f"""#!/usr/bin/env bash
# CloudX-WarpNEO - orta-vekil (relay) kurulumu [iptables]
# NOT: socat scriptina gore daha hizlidir ama kaynak IP'yi degistirir.
# Kullanim: bash relay-iptables.sh   (root yetkisi gerekir)
set -euo pipefail

RELAY_PORT={relay_port}
WARP_ENDPOINT="{warp_endpoint}"
WARP_PORT={warp_port}
IFACE=$(ip route get 1.1.1.1 | awk '{{print $5; exit}}')

echo "[*] UDP ${{RELAY_PORT}} -> ${{WARP_ENDPOINT}}:${{WARP_PORT}} DNAT kurali ekleniyor..."
iptables -t nat -A PREROUTING -i "$IFACE" -p udp --dport "$RELAY_PORT" \\
  -j DNAT --to-destination "$WARP_ENDPOINT:$WARP_PORT"
iptables -t nat -A POSTROUTING -o "$IFACE" -p udp -d "$WARP_ENDPOINT" \\
  --dport "$WARP_PORT" -j MASQUERADE
sysctl -w net.ipv4.ip_forward=1

# Kalicilik
mkdir -p /etc/iptables
iptables-save > /etc/iptables/rules.v4
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save
fi

echo "[+] DNAT kurali aktif: UDP $RELAY_PORT -> $WARP_ENDPOINT:$WARP_PORT"
echo "[+] CloudX tarafinda: cloudx connect --endpoint-host <BU-VPS-IP> --endpoint-port $RELAY_PORT"
echo "[+] Dogrulama: cloudx trace"
"""


def client_notes(country: str) -> List[str]:
    """Ulke secimi icin istemci tarafi notlari."""
    from .geo import normalize_country
    code, name, known = normalize_country(country)
    return [
        "Hedef ulke: %s (%s)" % (name or code, code),
        "",
        "1) Bu scripti %s icindeki bir VPS'te calistirin." % (name or code),
        "2) CloudX tarafinda uc noktayi VPS'e yonlendirin:",
        "     cloudx connect --endpoint-host <VPS_IP> --endpoint-port 2408",
        "   ya da yapilandirma dosyasi uretin:",
        "     cloudx config --endpoint-host <VPS_IP> --endpoint-port 2408 -o cloudx.conf",
        "3) Cikis ulkesini dogrulayin:",
        "     cloudx trace     # colo=%s olmali" % code,
        "",
        "Not: Cloudflare, WARP uc noktasina en yakin veri merkezinden cikis",
        "yapar. VPS %s icinde oldugu surece cikis da oradan olur." % (name or code),
    ]


def available_relay_ports() -> List[int]:
    """Varsayilan WARP portlari."""
    return list(DEFAULT_PORTS)
