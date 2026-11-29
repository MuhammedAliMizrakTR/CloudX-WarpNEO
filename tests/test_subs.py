"""Abonelik (sub) ayrıştırma ve zincir testleri."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
import urllib.parse

from cloudx_warpneo.subs import (
    SubStore,
    _clean_display,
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
        capable, _ = classify_udp("vless", {"flow": "xtls-rprx-vision"})
        self.assertTrue(capable)
        capable, _ = classify_udp("vless", {"flow": ""})
        self.assertFalse(capable)

    def test_vmess_uncertain(self):
        capable, note = classify_udp("vmess", {"type": "ws"})
        self.assertFalse(capable)
        self.assertIn("ws", note)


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
        # DE adayi vmess (UDP yetenegi belirsiz) -> require_udp=False gerekir
        selected = select(self.entries, country="DE", require_udp=False)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0].scheme, "vmess")
        self.assertEqual(selected[0].country, "DE")

    def test_country_filter_with_udp(self):
        selected = select(self.entries, country="DE", require_udp=True)
        self.assertEqual(selected, [])

    def test_require_udp(self):
        selected = select(self.entries, require_udp=True)
        self.assertTrue(all(e.udp_capable() for e in selected))
        self.assertLess(len(selected), len(self.entries))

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
        self.assertEqual(outbound["type"], "socks5")
        self.assertEqual(outbound["version"], "5")
        self.assertEqual(outbound["username"], "user")

    def test_singbox_ss(self):
        outbound = singbox_outbound(parse_uri(SS_URI))
        self.assertEqual(outbound["type"], "ss")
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
        self.assertEqual(entry["name"], "example")
        self.assertEqual(len(self.store.all()), 1)
        self.assertEqual(self.store.active["name"], "example")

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


if __name__ == "__main__":
    unittest.main()
