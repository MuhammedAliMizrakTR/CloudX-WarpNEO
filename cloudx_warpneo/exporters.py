"""Istemci yapilandirmasi ureticileri.

Uretilen formatlar
------------------
* ``wg``      : wg-quick / WireGuard uygulamalari icin ``.conf``
* ``singbox`` : sing-box (1.8+) JSON - orta-vekil zinciri destekler
* ``xray``    : Xray-core (1.8+) JSON - wireguard outbound + dialerProxy
* ``clash``   : Clash.Meta YAML - wireguard proxy + dialer-proxy
* ``json``    : ham profil verisi (makine okunur)

Orta-vekil zinciri
------------------
WARP'in cikis ulkesini degistirmek icin WireGuard UDP trafigini hedef
ulkedeki bir vekilden gecirmek gerekir. ``wg`` formatinin kendisi bunu
yapamaz; ``singbox`` / ``xray`` / ``clash`` zinciri kurabilir.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from .store import ProfileRecord
from .wireguard import WireGuardProfile

SUPPORTED_FORMATS = ("wg", "singbox", "xray", "clash", "json")


class ExportOptions:
    def __init__(self, endpoint_host: str = "", endpoint_port: int = 0,
                 via_proxy: str = "", exit_country: str = "",
                 interface_name: str = "cloudx0", dns: str = "",
                 mtu: int = 0, route_all: bool = True,
                 log_level: str = "info"):
        self.endpoint_host = endpoint_host
        self.endpoint_port = endpoint_port
        self.via_proxy = via_proxy
        self.exit_country = exit_country
        self.interface_name = interface_name
        self.dns = dns
        self.mtu = mtu
        self.route_all = route_all
        self.log_level = log_level


def _effective_profile(record: ProfileRecord,
                       options: ExportOptions) -> WireGuardProfile:
    profile = WireGuardProfile.from_dict(record.profile.to_dict())
    if options.endpoint_host:
        profile.endpoint_host = options.endpoint_host
    if options.endpoint_port:
        profile.endpoint_port = options.endpoint_port
    if options.dns:
        profile.dns = options.dns
    if options.mtu:
        profile.mtu = options.mtu
    if options.via_proxy:
        profile.via_proxy = options.via_proxy
    if options.exit_country:
        profile.exit_country = options.exit_country
    return profile


# --------------------------------------------------------------------------
# wg-quick
# --------------------------------------------------------------------------

def export_wg(record: ProfileRecord, options: ExportOptions) -> str:
    profile = _effective_profile(record, options)
    header = [
        "# CloudX-WarpNEO tarafindan uretildi",
        "# cihaz : %s (%s)" % (record.name, record.device_id or "?"),
        "# warp+ : %s" % ("evet" if record.warp_plus else "hayir"),
    ]
    if options.exit_country:
        header.append("# hedef cikis ulkesi: %s" % options.exit_country.upper())
    if options.via_proxy:
        header.append("# UYARI: 'wg' formati orta-vekil zincirini desteklemez.")
        header.append("#         Ulkeye ozgu cikis icin singbox/xray/clash kullanin")
        header.append("#         veya hedef ulkedeki bir VPS'i relay yapin.")
    return "\n".join(header) + "\n" + profile.to_wgquick()


# --------------------------------------------------------------------------
# sing-box
# --------------------------------------------------------------------------

def export_singbox(record: ProfileRecord, options: ExportOptions) -> str:
    profile = _effective_profile(record, options)
    dns_servers = [s.strip() for s in profile.dns.split(",") if s.strip()] \
        or ["1.1.1.1", "1.0.0.1"]

    outbounds: List[Dict[str, Any]] = [{
        "type": "wireguard",
        "tag": "warp",
        "server": profile.endpoint_host,
        "server_port": int(profile.endpoint_port),
        "local_address": profile.addresses(),
        "private_key": profile.private_key,
        "peer_public_key": profile.peer_public_key,
        "mtu": int(profile.mtu),
    }]

    if options.via_proxy:
        from .api import parse_proxy
        proxy = parse_proxy(options.via_proxy)
        if proxy["kind"] != "socks5":
            raise ValueError("sing-box zinciri icin socks5:// vekil gerekli")
        outbounds.append({
            "type": "socks",
            "tag": "exit-proxy",
            "server": proxy["host"],
            "server_port": proxy["port"],
            "version": "5",
            "username": proxy["username"] or None,
            "password": proxy["password"] or None,
            "udp_over_tcp": False,
        })
        outbounds[0]["detour"] = "exit-proxy"

    config: Dict[str, Any] = {
        "log": {"level": options.log_level, "timestamp": True},
        "dns": {
            "servers": [{"type": "udp", "server": s, "detour": "warp"}
                        for s in dns_servers],
        },
        "inbounds": [{
            "type": "tun",
            "tag": "in",
            "interface_name": options.interface_name,
            "inet4_address": "172.19.0.1/30",
            "inet6_address": "fdfe:dcba:9876::1/126",
            "mtu": 1500,
            "auto_route": True,
            "strict_route": False,
            "stack": "mixed",
            "sniff": True,
        }],
        "outbounds": outbounds,
        "route": {
            "rules": [{"action": "sniff"}],
            "final": "warp",
        },
    }
    if options.exit_country:
        config["_comment"] = ("hedef cikis ulkesi: %s (yalnizca hedef ulkedeki "
                              "bir orta-vekil ile mumkundur)"
                              % options.exit_country.upper())
    return json.dumps(config, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# Xray-core
# --------------------------------------------------------------------------

def export_xray(record: ProfileRecord, options: ExportOptions) -> str:
    profile = _effective_profile(record, options)
    dns_servers = [s.strip() for s in profile.dns.split(",") if s.strip()] \
        or ["1.1.1.1"]

    warp_outbound: Dict[str, Any] = {
        "tag": "warp",
        "protocol": "wireguard",
        "settings": {
            "secretKey": profile.private_key,
            "address": profile.addresses(),
            "peers": [{
                "publicKey": profile.peer_public_key,
                "endpoint": profile.endpoint(),
                "keepAlive": int(profile.keepalive),
            }],
            "mtu": int(profile.mtu),
        },
    }

    if options.via_proxy:
        from .api import parse_proxy
        proxy = parse_proxy(options.via_proxy)
        if proxy["kind"] != "socks5":
            raise ValueError("Xray zinciri icin socks5:// vekil gerekli")
        warp_outbound["streamSettings"] = {
            "sockopt": {"dialerProxy": "exit-proxy"}
        }

    outbounds: List[Dict[str, Any]] = [warp_outbound, {
        "tag": "direct",
        "protocol": "freedom",
    }]
    if options.via_proxy:
        outbounds.append({
            "tag": "exit-proxy",
            "protocol": "socks",
            "settings": {"servers": [{
                "address": proxy["host"],
                "port": proxy["port"],
                "users": ([{"user": proxy["username"], "pass": proxy["password"]}]
                          if proxy["username"] else []),
            }]},
        })

    config = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": dns_servers},
        "inbounds": [{
            "tag": "socks-in",
            "port": 10808,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": True},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        }],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "outboundTag": "warp",
                       "network": "tcp,udp"}],
        },
    }
    return json.dumps(config, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# Clash.Meta
# --------------------------------------------------------------------------

def export_clash(record: ProfileRecord, options: ExportOptions) -> str:
    profile = _effective_profile(record, options)
    lines = [
        "# CloudX-WarpNEO - Clash.Meta yapilandirmasi",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: true",
        "external-controller: 127.0.0.1:9090",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  nameserver:",
    ]
    for server in [s.strip() for s in profile.dns.split(",") if s.strip()]:
        lines.append("    - %s" % server)

    proxies: List[str] = []
    warp_lines = [
        "  - name: warp",
        "    type: wireguard",
        "    server: %s" % profile.endpoint_host,
        "    port: %d" % int(profile.endpoint_port),
        "    private-key: %s" % profile.private_key,
        "    peer-public-key: %s" % profile.peer_public_key,
        "    ip: %s" % ", ".join(profile.addresses()),
        "    mtu: %d" % int(profile.mtu),
        "    udp: true",
        "    keepalive: %d" % int(profile.keepalive),
    ]
    if options.via_proxy:
        from .api import parse_proxy
        proxy = parse_proxy(options.via_proxy)
        warp_lines.append("    dialer-proxy: exit-proxy")
        proxies += [
            "  - name: exit-proxy",
            "    type: socks5",
            "    server: %s" % proxy["host"],
            "    port: %d" % proxy["port"],
            "    udp: true",
        ]
        if proxy["username"]:
            proxies.append("    username: %s" % proxy["username"])
            proxies.append("    password: %s" % proxy["password"])
    proxies = warp_lines + proxies

    lines.append("proxies:")
    lines.extend(proxies)
    lines += [
        "proxy-groups:",
        "  - name: CloudX",
        "    type: select",
        "    proxies:",
        "      - warp",
    ]
    if options.via_proxy:
        lines.append("      - exit-proxy")
    lines += [
        "rules:",
        "  - MATCH,CloudX",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Makine okunur
# --------------------------------------------------------------------------

def export_json(record: ProfileRecord, options: ExportOptions) -> str:
    profile = _effective_profile(record, options)
    payload = {
        "name": record.name,
        "device_id": record.device_id,
        "warp_plus": record.warp_plus,
        "exit_country": options.exit_country or profile.exit_country,
        "via_proxy": options.via_proxy or profile.via_proxy,
        "wireguard": profile.to_dict(),
        "public_key": profile.public_key(),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------

_EXPORTERS = {
    "wg": export_wg,
    "singbox": export_singbox,
    "xray": export_xray,
    "clash": export_clash,
    "json": export_json,
}

_FILE_EXTENSIONS = {
    "wg": "conf", "singbox": "json", "xray": "json",
    "clash": "yaml", "json": "json",
}


def export(record: ProfileRecord, fmt: str,
           options: Optional[ExportOptions] = None) -> str:
    fmt = (fmt or "").strip().lower()
    if fmt not in _EXPORTERS:
        raise ValueError("desteklenmeyen format: %s (secenekler: %s)"
                         % (fmt, ", ".join(SUPPORTED_FORMATS)))
    return _EXPORTERS[fmt](record, options or ExportOptions())


def file_extension(fmt: str) -> str:
    return _FILE_EXTENSIONS.get(fmt.lower(), "txt")


def filename_for(record: ProfileRecord, fmt: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "-"
                   for c in (record.name or "cloudx"))
    return "cloudx-%s.%s" % (safe, file_extension(fmt))
