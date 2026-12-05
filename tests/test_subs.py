"""Abonelik (sub) ayrıştırma ve zincir testleri."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
import urllib.parse

from cloudx_warpneo.subs import (
    SUB_SOURCES,
    SubStore,
    _clean_display,
    _name_from_url,
    decode_sn_link,
    guess_country,
    locate_missing,
    source_names,
    check_alive,
    classify_udp,
    country_summary,
    guess_country,
    parse_subscription,
    parse_uri,
    select,
    singbox_outbound,
    xray_outbound,
)

VMESS_URI = "vmess://" + base64.b64encode(json.dumps({
    "v": "2", "ps": "🇩🇪 DE-01 | Germany", "add": "de1.example.net",
    "port": "443", "id": "b831e7e0-1111-2222-3333-444455556666", "aid": "0",
    "net": "ws", "host": "de1.example.net", "path": "/ray", "tls": "tls",
    "sni": "de1.example.net",
}).encode()).decode()

VLESS_URI = ("vless://uuid-1234@nl2.example.net:443?encryption=none"
             "&security=tls&type=ws&host=nl2.example.net&path=/ws"
             "&flow=xtls-rprx-vision&sni=nl2.example.net"
             "#%F0%9F%87%B3%F0%9F%87%B1%20NL_02")
TROJAN_URI = ("trojan://pw123@tr1.example.net:443?security=tls"
              "&sni=tr1.example.net&type=ws&host=tr1.example.net"
              "&path=/tr#TR-01")
SS_URI = ("ss://" + base64.b64encode(b"aes-256-gcm:mypassword").decode()
          + "@us1.example.net:8388#US-03")
SOCKS_URI = "socks5://user:pw@fr1.example.net:1080#FR-01"
HY2_URI = "hysteria2://authpass@se1.example.net:443?sni=se1.example.net#SE-01"
TUIC_URI = ("tuic://uuid-9:pw@fi1.example.net:443"
            "?congestion_control=bbr&sni=fi1.example.net#FI-01")
GB_VMESS_URI = "vmess://" + base64.b64encode(json.dumps({
    "v": "2", "ps": "🇬🇧 GB-02 London", "add": "gb2.example.net",
    "port": "80", "id": "aaaa-bbbb", "aid": "0", "net": "tcp",
    "type": "none", "tls": "",
}).encode()).decode()

CLASH_YAML = """port: 7890
mode: rule
proxies:
  - {name: "🇳🇱 NL-01 Clash", type: vless, server: nl3.example.net, port: 443, uuid: abc-123, network: ws, tls: true, servername: nl3.example.net, udp: true, flow: xtls-rprx-vision}
  - {name: "🇩🇪 DE-02 Clash", type: trojan, server: de2.example.net, port: 443, password: secret, network: grpc, sni: de2.example.net, udp: true}
  - {name: "🇺🇸 US-03 Clash", type: ss, server: us2.example.net, port: 8388, cipher: aes-128-gcm, password: pw2, udp: true}
rules:
  - MATCH,DIRECT
"""


class TestGuessCountry(unittest.TestCase):
    def test_flag_emoji(self):
        self.assertEqual(guess_country("🇩🇪 DE-01 | Germany"), "DE")
        self.assertEqual(guess_country("🇬🇧 GB-02 London"), "GB")
        self.assertEqual(guess_country("🇺🇸 US 1"), "US")

    def test_code_patterns(self):
        self.assertEqual(guess_country("TR-01"), "TR")
        self.assertEqual(guess_country("NL_02"), "NL")
        self.assertEqual(guess_country("|FR| 03"), "FR")
        self.assertEqual(guess_country("[SE] 04"), "SE")
        self.assertEqual(guess_country("FI 05"), "FI")

    def test_full_names_turkish_and_english(self):
        self.assertEqual(guess_country("Almanya 01"), "DE")
        self.assertEqual(guess_country("Germany-03"), "DE")
        self.assertEqual(guess_country("Netherlands 04"), "NL")
        self.assertEqual(guess_country("Hollanda-05"), "NL")
        self.assertEqual(guess_country("United States 01"), "US")

    def test_unknown(self):
        self.assertEqual(guess_country(""), "")
        self.assertEqual(guess_country("random-name"), "")
        self.assertEqual(guess_country("ZZ-99"), "")


class TestClassifyUdp(unittest.TestCase):
    def test_udp_yes(self):
        for scheme in ("socks5", "ss", "trojan", "hysteria2", "tuic"):
            capable, _ = classify_udp(scheme)
            self.assertTrue(capable, scheme)

    def test_udp_no(self):
        for scheme in ("http", "https"):
            capable, _ = classify_udp(scheme)
            self.assertFalse(capable, scheme)

    def test_vless_flow_dependent(self):
        # sing-box VLESS'ta UDP'yi varsayılan xudp ile taşır; vision akışı
        # da XUDP'yi Mux komutu üzerinden gönderir. Akışsız düz VLESS de
        # UDP taşır (eski testin tersi: düz VLESS eleniyordu).
        capable, _ = classify_udp("vless", {"flow": "xtls-rprx-vision"})
        self.assertTrue(capable)
        capable, _ = classify_udp("vless", {"flow": ""})
        self.assertTrue(capable)
        capable, _ = classify_udp("vless", {})
        self.assertTrue(capable)

    def test_vmess_udp_over_tcp(self):
        # VMess UDP'si TCP akışında packet-addr/XUDP ile taşınır.
        for net in ("ws", "tcp", "grpc"):
            capable, _ = classify_udp("vmess", {"type": net})
            self.assertTrue(capable, net)

    def test_unsupported_transports(self):
        for net in ("xhttp", "splithttp", "kcp"):
            capable, note = classify_udp("vless", {"type": net})
            self.assertFalse(capable, net)
            self.assertIn(net, note)
        capable, _ = classify_udp("ssr", {})
        self.assertFalse(capable)


class TestParseUri(unittest.TestCase):
    def test_vmess(self):
        entry = parse_uri(VMESS_URI)
        self.assertEqual(entry.scheme, "vmess")
        self.assertEqual(entry.host, "de1.example.net")
        self.assertEqual(entry.port, 443)
        self.assertEqual(entry.country, "DE")
        self.assertEqual(entry.params["type"], "ws")
        self.assertEqual(entry.params["path"], "/ray")

    def test_vless(self):
        entry = parse_uri(VLESS_URI)
        self.assertEqual(entry.scheme, "vless")
        self.assertEqual(entry.uuid, "uuid-1234")
        self.assertEqual(entry.country, "NL")
        self.assertEqual(entry.params["flow"], "xtls-rprx-vision")
        self.assertTrue(entry.udp_capable())

    def test_trojan(self):
        entry = parse_uri(TROJAN_URI)
        self.assertEqual(entry.scheme, "trojan")
        self.assertEqual(entry.password, "pw123")
        self.assertEqual(entry.country, "TR")
        self.assertEqual(entry.params["type"], "ws")

    def test_shadowsocks(self):
        entry = parse_uri(SS_URI)
        self.assertEqual(entry.scheme, "ss")
        self.assertEqual(entry.method, "aes-256-gcm")
        self.assertEqual(entry.password, "mypassword")
        self.assertEqual(entry.country, "US")

    def test_socks5(self):
        entry = parse_uri(SOCKS_URI)
        self.assertEqual(entry.scheme, "socks5")
        self.assertEqual(entry.uuid, "user")
        self.assertEqual(entry.password, "pw")
        self.assertEqual(entry.port, 1080)

    def test_hysteria2(self):
        entry = parse_uri(HY2_URI)
        self.assertEqual(entry.scheme, "hysteria2")
        self.assertEqual(entry.password, "authpass")
        self.assertEqual(entry.country, "SE")

    def test_tuic(self):
        entry = parse_uri(TUIC_URI)
        self.assertEqual(entry.scheme, "tuic")
        self.assertEqual(entry.uuid, "uuid-9")
        self.assertEqual(entry.password, "pw")
        self.assertEqual(entry.country, "FI")

    def test_invalid_lines(self):
        for line in ("", "# yorum", "rastgele-metin", "ftp://host:21"):
            self.assertIsNone(parse_uri(line), line)

    def test_unknown_scheme(self):
        self.assertIsNone(parse_uri("wireguard://key@host:51820"))


class TestParseSubscription(unittest.TestCase):
    def setUp(self):
        self.body = "\n".join([VMESS_URI, VLESS_URI, TROJAN_URI, SS_URI,
                               SOCKS_URI, HY2_URI, TUIC_URI, GB_VMESS_URI])

    def test_plain_list(self):
        entries = parse_subscription(self.body)
        self.assertEqual(len(entries), 8)
        self.assertEqual([e.scheme for e in entries[:7]],
                         ["vmess", "vless", "trojan", "ss", "socks5",
                          "hysteria2", "tuic"])

    def test_base64_body(self):
        encoded = base64.b64encode(self.body.encode()).decode()
        entries = parse_subscription(encoded)
        self.assertEqual(len(entries), 8)

    def test_base64_with_padding_and_newlines(self):
        encoded = base64.b64encode(self.body.encode()).decode()
        wrapped = "\n".join(encoded[i:i + 76] for i in
                            range(0, len(encoded), 76))
        entries = parse_subscription(wrapped)
        self.assertEqual(len(entries), 8)

    def test_clash_yaml(self):
        entries = parse_subscription(CLASH_YAML, source="clash")
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0].scheme, "vless")
        self.assertEqual(entries[0].country, "NL")
        self.assertEqual(entries[1].scheme, "trojan")
        self.assertEqual(entries[1].country, "DE")
        self.assertEqual(entries[2].scheme, "ss")
        self.assertEqual(entries[2].country, "US")
        self.assertEqual(entries[2].method, "aes-128-gcm")
        self.assertEqual(entries[2].password, "pw2")

    def test_dedupe(self):
        doubled = self.body + "\n" + VLESS_URI
        self.assertEqual(len(parse_subscription(doubled)), 8)

    def test_empty(self):
        self.assertEqual(parse_subscription(""), [])
        self.assertEqual(parse_subscription("# sadece yorum"), [])

    def test_country_summary(self):
        entries = parse_subscription(self.body)
        summary = country_summary(entries)
        self.assertEqual(summary.get("DE"), 1)
        self.assertEqual(summary.get("US"), 1)
        self.assertEqual(summary.get("TR"), 1)

    def test_countries_detected(self):
        entries = parse_subscription(self.body)
        self.assertEqual({e.country for e in entries},
                         {"DE", "NL", "TR", "US", "FR", "SE", "FI", "GB"})


class TestSelect(unittest.TestCase):
    def setUp(self):
        self.entries = parse_subscription("\n".join(
            [VMESS_URI, VLESS_URI, TROJAN_URI, SS_URI, SOCKS_URI, HY2_URI,
             TUIC_URI, GB_VMESS_URI]))

    def test_country_filter(self):
        selected = select(self.entries, country="DE", require_udp=False)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].scheme, "vmess")
        self.assertEqual(selected[0].country, "DE")

    def test_country_filter_with_udp(self):
        # VMess artik UDP-capable sayilir (sing-box packet-addr/XUDP).
        selected = select(self.entries, country="DE", require_udp=True)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].scheme, "vmess")

    def test_require_udp(self):
        selected = select(self.entries, require_udp=True)
        self.assertTrue(all(e.udp_capable() for e in selected))
        # Fixture'daki 8 girdinin tamami (vmess/vless dahil) UDP tasir.
        self.assertEqual(len(selected), len(self.entries))

    def test_limit(self):
        self.assertLessEqual(len(select(self.entries, limit=2)), 2)

    def test_unknown_country_returns_nothing(self):
        self.assertEqual(select(self.entries, country="ZZ"), [])


class TestOutbounds(unittest.TestCase):
    def test_singbox_vless(self):
        entry = parse_uri(VLESS_URI)
        outbound = singbox_outbound(entry)
        self.assertEqual(outbound["type"], "vless")
        self.assertEqual(outbound["server"], "nl2.example.net")
        self.assertEqual(outbound["uuid"], "uuid-1234")
        self.assertEqual(outbound["flow"], "xtls-rprx-vision")
        self.assertEqual(outbound["tls"]["server_name"], "nl2.example.net")
        self.assertEqual(outbound["transport"]["type"], "ws")
        self.assertEqual(outbound["transport"]["path"], "/ws")

    def test_singbox_socks(self):
        outbound = singbox_outbound(parse_uri(SOCKS_URI))
        self.assertEqual(outbound["type"], "socks")
        self.assertEqual(outbound["version"], "5")
        self.assertEqual(outbound["username"], "user")

    def test_singbox_ss(self):
        outbound = singbox_outbound(parse_uri(SS_URI))
        self.assertEqual(outbound["type"], "shadowsocks")
        self.assertEqual(outbound["method"], "aes-256-gcm")
        self.assertEqual(outbound["password"], "mypassword")

    def test_singbox_trojan(self):
        outbound = singbox_outbound(parse_uri(TROJAN_URI))
        self.assertEqual(outbound["type"], "trojan")
        self.assertEqual(outbound["password"], "pw123")
        self.assertTrue(outbound["tls"]["enabled"])

    def test_singbox_hysteria2(self):
        outbound = singbox_outbound(parse_uri(HY2_URI))
        self.assertEqual(outbound["type"], "hysteria2")
        self.assertEqual(outbound["password"], "authpass")

    def test_singbox_tuic(self):
        outbound = singbox_outbound(parse_uri(TUIC_URI))
        self.assertEqual(outbound["type"], "tuic")
        self.assertEqual(outbound["congestion_control"], "bbr")

    def test_reality_pbk_plus_preserved(self):
        # parse_qsl '+'yi bosluga ceviriyordu; standart base64 pbk bozuluyordu.
        uri = ("vless://uuid-plus@plus.example.net:443?security=reality"
               "&pbk=bmXOC+F1FxEMF9Dy8TKQF7HnwXH1Q0bKt3WJ3IqHhWY="
               "&sid=ab12&type=tcp&sni=www.example.com#PLUS-01")
        entry = parse_uri(uri)
        self.assertEqual(entry.params["pbk"],
                         "bmXOC+F1FxEMF9Dy8TKQF7HnwXH1Q0bKt3WJ3IqHhWY=")
        outbound = singbox_outbound(entry)
        self.assertEqual(outbound["tls"]["reality"]["public_key"],
                         "bmXOC+F1FxEMF9Dy8TKQF7HnwXH1Q0bKt3WJ3IqHhWY=")

    def test_singbox_vless_reality(self):
        # REALITY alanlari (pbk/sid/fp) eskiden outbound'a hic yazilmiyor,
        # duz TLS ile REALITY sunucusuna baglaniliyordu.
        uri = ("vless://uuid-r@rl1.example.net:443?encryption=none"
               "&security=reality&pbk=PUBLICKEY&sid=abcd1234&fp=chrome"
               "&flow=xtls-rprx-vision&type=tcp&sni=www.example.com"
               "#RL-01")
        outbound = singbox_outbound(parse_uri(uri))
        tls = outbound["tls"]
        self.assertTrue(tls["enabled"])
        self.assertEqual(tls["reality"]["public_key"], "PUBLICKEY")
        self.assertEqual(tls["reality"]["short_id"], "abcd1234")
        self.assertEqual(tls["utls"]["fingerprint"], "chrome")
        self.assertEqual(outbound["packet_encoding"], "xudp")

    def test_singbox_vless_grpc_service_name(self):
        # gRPC servis adi 'serviceName' parametresiyle gelir, path ile degil.
        uri = ("vless://uuid-g@gr1.example.net:443?security=tls"
               "&type=grpc&serviceName=TunService&sni=gr1.example.net#GR-01")
        outbound = singbox_outbound(parse_uri(uri))
        self.assertEqual(outbound["transport"]["type"], "grpc")
        self.assertEqual(outbound["transport"]["service_name"], "TunService")

    def test_singbox_vless_xhttp_unsupported(self):
        uri = ("vless://uuid-x@xh1.example.net:443?security=tls"
               "&type=xhttp&path=/xh&sni=xh1.example.net#XH-01")
        self.assertIsNone(singbox_outbound(parse_uri(uri)))

    def test_singbox_vless_packet_encoding_normalized(self):
        uri = ("vless://uuid-p@pk1.example.net:443?security=tls&type=tcp"
               "&packet_encoding=packet-addr&sni=pk1.example.net#PK-01")
        outbound = singbox_outbound(parse_uri(uri))
        self.assertEqual(outbound["packet_encoding"], "packetaddr")

    def test_singbox_trojan_reality_and_insecure(self):
        uri = ("trojan://pw@tr9.example.net:443?security=reality"
               "&pbk=PBK9&sid=99&insecure=1&sni=www.example.com#TR-09")
        outbound = singbox_outbound(parse_uri(uri))
        self.assertTrue(outbound["tls"]["insecure"])
        self.assertEqual(outbound["tls"]["reality"]["public_key"], "PBK9")
        self.assertEqual(outbound["tls"]["reality"]["short_id"], "99")

    def test_singbox_ss_plugin(self):
        uri = ("ss://" + base64.b64encode(b"aes-256-gcm:pw").decode()
               + "@pl1.example.net:8388"
               "?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.net"
               "%3Bpath%3D%2Fray#PL-01")
        outbound = singbox_outbound(parse_uri(uri))
        self.assertEqual(outbound["plugin"], "v2ray-plugin")
        self.assertEqual(outbound["plugin_opts"],
                         "tls;host=cdn.example.net;path=/ray")

    def test_singbox_ss_unknown_plugin_unsupported(self):
        uri = ("ss://" + base64.b64encode(b"aes-256-gcm:pw").decode()
               + "@pl2.example.net:8388?plugin=gost-plugin#PL-02")
        self.assertIsNone(singbox_outbound(parse_uri(uri)))

    def test_singbox_hysteria2_insecure_obfs_bandwidth(self):
        uri = ("hysteria2://pw@hy9.example.net:443?insecure=1"
               "&obfs=salamander&obfs-password=key&upmbps=100"
               "&downmbps=250&sni=hy9.example.net#HY-09")
        outbound = singbox_outbound(parse_uri(uri))
        self.assertTrue(outbound["tls"]["insecure"])
        self.assertEqual(outbound["obfs"],
                         {"type": "salamander", "password": "key"})
        self.assertEqual(outbound["up_mbps"], 100)
        self.assertEqual(outbound["down_mbps"], 250)

    def test_singbox_tuic_relay_mode_and_insecure(self):
        uri = ("tuic://uuid-t:pw@tu9.example.net:443?congestion_control=bbr"
               "&udp_relay_mode=quic&allow_insecure=1&sni=tu9.example.net#TU-09")
        outbound = singbox_outbound(parse_uri(uri))
        self.assertEqual(outbound["udp_relay_mode"], "quic")
        self.assertTrue(outbound["tls"]["insecure"])

    def test_singbox_https_proxy_has_tls(self):
        outbound = singbox_outbound(
            parse_uri("https://user:pw@hp1.example.net:8443#HP-01"))
        self.assertEqual(outbound["type"], "http")
        self.assertTrue(outbound["tls"]["enabled"])

    def test_singbox_vmess_alter_id(self):
        entry = parse_uri(VMESS_URI)
        self.assertEqual(singbox_outbound(entry)["alter_id"], 0)
        entry.params["packet_encoding"] = "packet-addr"
        self.assertEqual(singbox_outbound(entry)["packet_encoding"],
                         "packetaddr")

    def test_xray_stream_settings_ws_tls(self):
        outbound = xray_outbound(parse_uri(VLESS_URI))
        stream = outbound["streamSettings"]
        self.assertEqual(stream["network"], "ws")
        self.assertEqual(stream["security"], "tls")
        self.assertEqual(stream["wsSettings"]["path"], "/ws")
        self.assertEqual(stream["wsSettings"]["headers"]["Host"],
                         "nl2.example.net")
        self.assertEqual(stream["tlsSettings"]["serverName"],
                         "nl2.example.net")

    def test_xray_stream_settings_reality(self):
        uri = ("trojan://pw@xr1.example.net:443?security=reality"
               "&pbk=PBKX&sid=77&sni=www.example.com#XR-01")
        stream = xray_outbound(parse_uri(uri))["streamSettings"]
        self.assertEqual(stream["security"], "reality")
        self.assertEqual(stream["realitySettings"]["publicKey"], "PBKX")
        self.assertEqual(stream["realitySettings"]["shortId"], "77")

    def test_xray_vmess(self):
        outbound = xray_outbound(parse_uri(VMESS_URI))
        self.assertEqual(outbound["protocol"], "vmess")
        user = outbound["settings"]["vnext"][0]["users"][0]
        self.assertEqual(user["alterId"], 0)
        self.assertEqual(outbound["streamSettings"]["network"], "ws")

    def test_clash_nested_opts(self):
        body = ("proxies:\n"
                "  - {name: \"NL-77 Nest\", type: vless, "
                "server: nest.example.net, port: 443, uuid: u-77, "
                "network: ws, tls: true, ws-opts: {path: /nest, "
                "host: cdn.example.net}, reality-opts: "
                "{public-key: PBKN, short-id: ab}, "
                "client-fingerprint: chrome}\n")
        entries = parse_subscription(body)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry.params.get("path"), "/nest")
        self.assertEqual(entry.params.get("host"), "cdn.example.net")
        self.assertEqual(entry.params.get("pbk"), "PBKN")
        self.assertEqual(entry.params.get("sid"), "ab")
        outbound = singbox_outbound(entry)
        self.assertEqual(outbound["transport"]["path"], "/nest")

    def test_singbox_ssr_unsupported(self):
        entry = parse_uri("ssr://" + base64.b64encode(
            b"host:8388:origin:aes-256-cfb:plain:cGFzcw==/?remarks=test"
        ).decode())
        if entry:
            self.assertIsNone(singbox_outbound(entry))

    def test_xray_supported_types(self):
        self.assertEqual(xray_outbound(parse_uri(SOCKS_URI))["protocol"],
                         "socks")
        self.assertEqual(xray_outbound(parse_uri(SS_URI))["protocol"],
                         "shadowsocks")
        self.assertEqual(xray_outbound(parse_uri(TROJAN_URI))["protocol"],
                         "trojan")
        self.assertEqual(xray_outbound(parse_uri(VLESS_URI))["protocol"],
                         "vless")

    def test_xray_unsupported_returns_none(self):
        self.assertIsNone(xray_outbound(parse_uri(HY2_URI)))


class TestCheckAlive(unittest.TestCase):
    def test_dead_host(self):
        entry = parse_uri("socks5://127.0.0.1:1#XX-01")
        check_alive(entry, timeout=1.0)
        self.assertFalse(entry.alive)
        self.assertTrue(entry.error)

    def test_quic_alive_silent_udp_port(self):
        # QUIC sunucusu ham datagrama yanit vermez; ICMP de gelmez.
        # UDP portu acik ama sessiz -> canli sayilmali (TCP testi bunu
        # "kapali" isaretliyordu).
        import socket as _socket
        srv = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        try:
            port = srv.getsockname()[1]
            entry = parse_uri("hysteria2://pw@127.0.0.1:%d#HY-01" % port)
            check_alive(entry, timeout=2.0)
            self.assertTrue(entry.alive)
        finally:
            srv.close()

    def test_quic_dead_udp_port(self):
        import socket as _socket
        probe = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        entry = parse_uri("tuic://uuid-x:pw@127.0.0.1:%d#TU-01" % port)
        check_alive(entry, timeout=2.0)
        self.assertFalse(entry.alive)


class TestSubStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["CLOUDX_HOME"] = self.tmp.name
        from pathlib import Path
        self.store = SubStore(path=Path(self.tmp.name) / "subscriptions.json")

    def tearDown(self):
        os.environ.pop("CLOUDX_HOME", None)

    def test_add_and_list(self):
        entry = self.store.add("https://example.com/sub")
        self.assertEqual(entry["name"], "sub")
        self.assertEqual(len(self.store.all()), 1)
        self.assertEqual(self.store.active["name"], "sub")

    def test_add_duplicate_url(self):
        first = self.store.add("https://example.com/sub")
        second = self.store.add("https://example.com/sub")
        self.assertEqual(first["name"], second["name"])
        self.assertEqual(len(self.store.all()), 1)

    def test_add_rejects_bad_url(self):
        with self.assertRaises(ValueError):
            self.store.add("example.com/sub")

    def test_remove(self):
        self.store.add("https://example.com/a", name="a")
        self.store.add("https://example.com/b", name="b")
        self.assertTrue(self.store.remove("a"))
        self.assertFalse(self.store.remove("yok"))
        self.assertEqual(len(self.store.all()), 1)

    def test_use(self):
        self.store.add("https://example.com/a", name="a")
        self.store.add("https://example.com/b", name="b")
        self.store.set_active("a")
        self.assertEqual(self.store.active["name"], "a")
        with self.assertRaises(KeyError):
            self.store.set_active("yok")

    def test_persistence(self):
        self.store.add("https://example.com/a", name="a")
        reloaded = SubStore(path=self.store.path)
        self.assertEqual(len(reloaded.all()), 1)

    def test_mark_fetched(self):
        self.store.add("https://example.com/a", name="a")
        self.store.mark_fetched("a", 42)
        entry = self.store.all()[0]
        self.assertEqual(entry["count"], 42)
        self.assertGreater(entry["last_fetch"], 0)

    def test_get_by_name_or_url(self):
        self.store.add("https://example.com/a", name="a")
        self.assertIsNotNone(self.store.get("a"))
        self.assertIsNotNone(self.store.get("https://example.com/a"))
        self.assertIsNone(self.store.get("yok"))


class TestCleanDisplay(unittest.TestCase):
    """Abonelik adlarindaki emojiler gosterimde temizlenmeli."""

    def test_flag_emoji_removed(self):
        self.assertEqual(_clean_display("\U0001f1e9\U0001f1ea DE-01"), "DE-01")

    def test_broken_bytes_dropped(self):
        # %F0%87%B1 gibi eksik UTF-8 bayt urllib tarafindan atilir
        name = urllib.parse.unquote("%F0%9F%87%B3%F0%87%B1%20NL_02",
                                    errors="ignore")
        self.assertNotIn("\ufffd", name)
        self.assertEqual(_clean_display(name), "NL_02")

    def test_plain_name_untouched(self):
        self.assertEqual(_clean_display("Germany-03"), "Germany-03")

    def test_label_alignment(self):
        entry = parse_uri(VLESS_URI)
        label = entry.label()
        self.assertTrue(label.startswith("NL_02"))
        self.assertNotIn("\ufffd", label)


class TestUdpNotes(unittest.TestCase):
    def test_udp_note_present(self):
        for uri in (SOCKS_URI, SS_URI, TROJAN_URI, HY2_URI, TUIC_URI, VLESS_URI):
            entry = parse_uri(uri)
            self.assertTrue(entry.udp_note(), uri)

    def test_http_note(self):
        entry = parse_uri("http://user:pw@proxy.example.net:8080#XX-01")
        self.assertFalse(entry.udp_capable())
        self.assertIn("UDP", entry.udp_note())


SN_LINKS = [
    ("sn://subscription?eNpFwTEOgCAMAMD2QdLo6GZcfIE7EAQSAYUSdPRzvsvROwCA5XwR"
     "fi865qOMRFk2YT27qmoxWafIJrLQKdC0-2yapHXI8u7mFDdvCwXpI5WqesEXI-LzAbyu"
     "HLI",
     "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt"),
    ("sn://subscription?eNpjYGBgSElMSnzPyIAAJxkzSkoKiq309YsSy_XSM0sySpNKi1O"
     "LkvPzSlLzSvSS83P1XRKdEvN1fVJT9cOMghIr_XT98lNSgzMSi1L1cxMz8_STEotTzUw"
     "YGRkbAVitHbw",
     "https://raw.githubusercontent.com/DaBao-Lee/V2RayN-NodeShare/main/base64"),
    ("sn://subscription?eNpFjUEOwjAMBO0HEd-59iHIpKGxlNgo3YpeeSTf4A20J-Y8oyEi"
     "sqFu-mX68-EKPNeryNBXWgx1u29rGTkcxZFydOnWdIbWM3aZwh-2XKZorWTEkK7mh7OX"
     "-XYOEnYw8_sHlAMlLw",
     "https://raw.githubusercontent.com/miladtahanian/Config-Collector/"
     "main/mixed_iran.txt"),
]


class TestSnLinks(unittest.TestCase):
    """Telegram 'sn://subscription?<zlib>' kisayollari."""

    def test_decode(self):
        for link, expected in SN_LINKS:
            self.assertEqual(decode_sn_link(link), expected)

    def test_rejects_non_sn(self):
        with self.assertRaises(ValueError):
            decode_sn_link("https://example.com/sub")

    def test_rejects_empty_payload(self):
        with self.assertRaises(ValueError):
            decode_sn_link("sn://subscription?")

    def test_store_add_resolves_sn(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from pathlib import Path
        store = SubStore(path=Path(tmp.name) / "subscriptions.json")
        entry = store.add(SN_LINKS[0][0], name="telegram")
        self.assertEqual(entry["url"], SN_LINKS[0][1])
        self.assertEqual(entry["original"], SN_LINKS[0][0])
        # ayni sn:// tekrar eklenince mükerrer olusmaz
        again = store.add(SN_LINKS[0][0])
        self.assertEqual(len(store.all()), 1)
        self.assertEqual(again["url"], entry["url"])


class TestChineseCountryNames(unittest.TestCase):
    """Cince paylasimcilarin ulke adlari (mibei77, V2CROSS vb.)."""

    def test_full_names(self):
        cases = {
            "\u7231\u6c99\u5c3c\u4e9a+V2CROSS.COM": "EE",
            "\u7f8e\u56fd+Xerox": "US",
            "\u5357\u975e(mibei77.com)": "ZA",
            "\u5c3c\u65e5\u5229\u4e9a(mibei77.com)": "NG",
            "\u585e\u820c\u5c14(mibei77.com)": "SC",
            "\u4e2d\u56fd 01": "CN",
            "\u9999\u6e2f": "HK",
            "\u53f0\u6e7e": "TW",
            "\u5fb7\u56fd 03": "DE",
            "\u82ac\u5170": "FI",
            "\u6c99\u7279\u963f\u62c9\u4f2f 01": "SA",
        }
        for name, expected in cases.items():
            self.assertEqual(guess_country(name), expected, name)

    def test_short_aliases(self):
        self.assertEqual(guess_country("\u963f\u62c9\u4f2f(mibei77.com)"), "SA")
        self.assertEqual(guess_country("\u5357\u97e9 02"), "KR")
        self.assertEqual(guess_country("\u8d8a\u5357 01"), "VN")
        self.assertEqual(guess_country("\u82f1\u683c\u5170"), "GB")

    def test_no_false_positive_on_latin(self):
        # 'CROSS' icinde 'RO' gecmez; Latin adlar Cince sozluge takilmaz
        self.assertEqual(guess_country("CROSS.COM-only"), "")
        self.assertEqual(guess_country("rastgele"), "")

    def test_longest_name_wins(self):
        # '\u6c99\u7279\u963f\u62c9\u4f2f' (Suudi) icindeki '\u963f\u62c9\u4f2f' (Arap)
        # once denenmeli ki SA degil, yine SA ama uzun ad kazanir
        self.assertEqual(guess_country("\u6c99\u7279\u963f\u62c9\u4f2f"), "SA")


class TestSubSources(unittest.TestCase):
    """Elle kuraturlu kaynak listesi."""

    def test_every_source_has_url_and_note(self):
        for name, meta in SUB_SOURCES.items():
            self.assertTrue(meta["url"].startswith("https://"), name)
            self.assertTrue(meta["note"], name)
            self.assertTrue(meta["url"].endswith((".txt", ".yaml", ".yml",
                                                  "base64", "sub")), name)

    def test_names_sorted(self):
        self.assertEqual(source_names(), sorted(source_names()))

    def test_known_sources_present(self):
        for expected in ("alirewa", "dabao", "miladtahanian", "pawdroid"):
            self.assertIn(expected, SUB_SOURCES)

    def test_raw_github_hosts(self):
        for meta in SUB_SOURCES.values():
            self.assertIn("raw.githubusercontent.com", meta["url"])


class TestLocateMissing(unittest.TestCase):
    """IP coografyasindan ulke atama (geo_ip taklit edilir)."""

    def test_assigns_from_ip(self):
        entries = parse_subscription(
            "socks5://u:p@203.0.113.9:1080#filembad-431\n"
            "vless://uuid-1@198.51.100.7:443#filembad-430")
        self.assertTrue(all(e.country == "" for e in entries))
        import cloudx_warpneo.subs as subs
        original = subs.geo_ip
        try:
            subs.geo_ip = lambda ip, timeout=5.0: (
                "US" if ip.startswith("203.0.113") else "JP")
            out = subs.locate_missing(entries, limit=10, timeout=1.0)
            self.assertEqual([e.country for e in out], ["US", "JP"])
            self.assertTrue(all(e.geo_guessed for e in out))
        finally:
            subs.geo_ip = original

    def test_already_labelled_untouched(self):
        entries = parse_subscription("socks5://u:p@203.0.113.9:1080#TR-01")
        import cloudx_warpneo.subs as subs
        original = subs.geo_ip
        try:
            calls = []
            subs.geo_ip = lambda ip, timeout=5.0: (
                calls.append(ip) or "US")
            out = subs.locate_missing(entries, limit=10, timeout=1.0)
            self.assertEqual(out[0].country, "TR")
            self.assertFalse(out[0].geo_guessed)
            self.assertEqual(calls, [])   # etiketli proxy'ye dokunulmaz
        finally:
            subs.geo_ip = original

    def test_limit_respected(self):
        entries = parse_subscription("\n".join(
            "socks5://u:p@203.0.113.%d:1080#filembad-%d" % (i, i)
            for i in range(1, 11)))
        import cloudx_warpneo.subs as subs
        original = subs.geo_ip
        try:
            calls = []
            subs.geo_ip = lambda ip, timeout=5.0: (
                calls.append(ip) or "US")
            subs.locate_missing(entries, limit=3, timeout=1.0)
            self.assertEqual(len(calls), 3)
        finally:
            subs.geo_ip = original


class TestRealWorldSubscriptionShapes(unittest.TestCase):
    """GitHub'daki gercek kaynaklarin bicimleri."""

    def test_chinese_names_full_parse(self):
        body = "\n".join([
            "vless://uuid-1@a.example.net:443?security=tls&type=ws"
            "&sni=a.example.net#%E7%88%B1%E6%B2%99%E5%B0%BC%E4%BA%9A"
            "+V2CROSS.COM",
            "trojan://pw@b.example.net:443?sni=b.example.net#%E7%BE%8E%E5%9B%BD"
            "+Xerox",
            "ss://" + base64.b64encode(b"aes-256-gcm:pw").decode()
            + "@c.example.net:8388#%E5%8D%97%E9%9D%9E",
        ])
        entries = parse_subscription(body)
        self.assertEqual([e.country for e in entries], ["EE", "US", "ZA"])

    def test_flag_emoji_suffix(self):
        body = ("ss://" + base64.b64encode(b"aes-256-gcm:pw").decode()
                + "@d.example.net:8388#@F1lterbreakerbot-7%20%7C%20%F0%9F%87%A8%F0%9F%87%AD")
        entries = parse_subscription(body)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].country, "CH")

    def test_bare_names_need_ip_geo(self):
        body = "\n".join(
            "vless://uuid-%d@e%d.example.net:443#filembad-%d" % (i, i, i)
            for i in range(5))
        entries = parse_subscription(body)
        self.assertEqual(len(entries), 5)
        self.assertTrue(all(e.country == "" for e in entries))


class TestNameFromUrl(unittest.TestCase):
    """Abonelik adlari okunabilir ve tekrarsiz olmali."""

    def test_raw_github_uses_owner_repo(self):
        self.assertEqual(
            _name_from_url("https://raw.githubusercontent.com/Alirewa/"
                           "V2ray-Configs/main/sub1.txt"),
            "Alirewa-V2ray-Configs")
        self.assertEqual(
            _name_from_url("https://raw.githubusercontent.com/DaBao-Lee/"
                           "V2RayN-NodeShare/main/base64"),
            "DaBao-Lee-V2RayN-NodeShare")

    def test_extension_stripped(self):
        self.assertEqual(_name_from_url("https://ornek.com/free.txt"), "free")
        self.assertEqual(_name_from_url("https://ornek.com/dir/sub.yaml"),
                         "sub")

    def test_fallback(self):
        self.assertTrue(_name_from_url("https://ornek.com/"))
        self.assertTrue(_name_from_url(""))

    def test_duplicate_names_get_suffix(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from pathlib import Path
        store = SubStore(path=Path(tmp.name) / "subscriptions.json")
        url = ("https://raw.githubusercontent.com/Alirewa/V2ray-Configs/"
               "main/sub1.txt")
        first = store.add(url)
        second = store.add(url, name="baska")
        self.assertEqual(first["name"], "Alirewa-V2ray-Configs")
        # ayni URL tekrar eklenince mevcut kayit döner
        self.assertEqual(second["name"], "Alirewa-V2ray-Configs")
        self.assertEqual(len(store.all()), 1)
        # farkli URL ama ayni türetilen ad -> sayı eki
        other = store.add("https://raw.githubusercontent.com/"
                          "Alirewa/V2ray-Configs/main/sub2.txt")
        self.assertEqual(other["name"], "Alirewa-V2ray-Configs-2")
        self.assertEqual(len(store.all()), 2)


if __name__ == "__main__":
    unittest.main()
