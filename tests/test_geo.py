"""Coğrafya, uç nokta tarama ve vekil ayristirma testleri."""

from __future__ import annotations

import unittest

from cloudx_warpneo.endpoints import (
    ScanResult,
    _split_target,
    default_scan_targets,
    pick_endpoint,
    summarize,
)
from cloudx_warpneo.geo import (
    COUNTRIES,
    colo_country,
    colo_label,
    describe_exit,
    is_valid_country,
    normalize_country,
    parse_trace,
    popular_exit_countries,
    verify_exit,
)
from cloudx_warpneo.proxies import countries_of, parse_proxy_line


class TestCountries(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_country("de"), ("DE", "Almanya", True))
        self.assertEqual(normalize_country(" TR "), ("TR", "Turkiye", True))
        self.assertEqual(normalize_country("XX")[2], False)
        self.assertEqual(normalize_country("ABC"), ("", "", False))
        self.assertEqual(normalize_country(""), ("", "", False))

    def test_is_valid(self):
        self.assertTrue(is_valid_country("de"))
        self.assertTrue(is_valid_country("TR"))
        self.assertFalse(is_valid_country("T"))
        self.assertFalse(is_valid_country("T1"))

    def test_popular_exit_countries_exist(self):
        codes = popular_exit_countries()
        self.assertIn("DE", codes)
        self.assertIn("TR", codes)
        self.assertTrue(all(c in COUNTRIES for c in codes))


class TestColo(unittest.TestCase):
    def test_known_colos(self):
        self.assertEqual(colo_country("FRA"), "DE")
        self.assertEqual(colo_country("IST"), "TR")
        self.assertEqual(colo_country("ams"), "NL")
        self.assertEqual(colo_country("LAX"), "US")

    def test_unknown_colo(self):
        self.assertEqual(colo_country("ZZZZ"), "")
        self.assertEqual(colo_label("ZZZZ"), "ZZZZ")

    def test_label(self):
        self.assertEqual(colo_label("FRA"), "FRA / Frankfurt (DE)")


class TestTrace(unittest.TestCase):
    def test_parse(self):
        text = ("fl=1\nip=203.0.113.9\nloc=DE\ncolo=FRA\nwarp=on\ngateway=off\n")
        trace = parse_trace(text)
        self.assertEqual(trace["ip"], "203.0.113.9")
        self.assertEqual(trace["loc"], "DE")
        self.assertEqual(trace["warp"], "on")

    def test_describe(self):
        trace = {"ip": "203.0.113.9", "loc": "TR", "colo": "IST", "warp": "on"}
        described = describe_exit(trace)
        self.assertIn("colo=IST", described)
        self.assertIn("ulke=TR", described)
        self.assertIn("warp=on", described)
        self.assertEqual(describe_exit({}), "trace alinamadi")

    def test_verify_exit_match(self):
        good, message = verify_exit({"colo": "FRA", "loc": "DE"}, "DE")
        self.assertTrue(good)
        self.assertIn("FRA", message)

    def test_verify_exit_mismatch(self):
        good, message = verify_exit({"colo": "IST", "loc": "TR"}, "DE")
        self.assertFalse(good)
        self.assertIn("DE", message)

    def test_verify_exit_loc_fallback(self):
        good, _ = verify_exit({"loc": "NL"}, "NL")
        self.assertTrue(good)

    def test_verify_exit_unknown(self):
        good, message = verify_exit({"colo": "????"}, "DE")
        self.assertFalse(good)
        self.assertIn("dogrulanamadi", message)

    def test_verify_exit_no_country_requested(self):
        good, message = verify_exit({"colo": "FRA"}, "")
        self.assertTrue(good)
        self.assertEqual(message, "")


class TestEndpointScanning(unittest.TestCase):
    def test_split_target(self):
        self.assertEqual(_split_target("1.2.3.4:2408"), ("1.2.3.4", 2408))
        self.assertEqual(_split_target("[2606:4700::1]:2408"),
                         ("2606:4700::1", 2408))
        self.assertEqual(_split_target("1.2.3.4"), ("1.2.3.4", 2408))

    def test_default_targets(self):
        targets = default_scan_targets([2408])
        self.assertGreater(len(targets), 5)
        self.assertTrue(all(t.endswith(":2408") for t in targets))
        self.assertIn("162.159.192.1:2408", targets)
        self.assertIn("engage.cloudflareclient.com:2408", targets)
        # tekrarlar olmamali
        self.assertEqual(len(targets), len(set(targets)))

    def test_pick_endpoint_prefers_full_handshake(self):
        results = [
            ScanResult(host="a", port=2408, reachable=True, rtt_ms=50,
                       kind="cookie_reply"),
            ScanResult(host="b", port=2408, reachable=True, rtt_ms=120,
                       kind="handshake_response"),
        ]
        self.assertEqual(pick_endpoint(results).host, "b")

    def test_pick_endpoint_prefers_lowest_rtt(self):
        results = [
            ScanResult(host="slow", port=2408, reachable=True, rtt_ms=200,
                       kind="handshake_response"),
            ScanResult(host="fast", port=2408, reachable=True, rtt_ms=20,
                       kind="handshake_response"),
        ]
        self.assertEqual(pick_endpoint(results).host, "fast")

    def test_pick_endpoint_ignores_unreachable(self):
        results = [
            ScanResult(host="dead", port=2408, reachable=False, rtt_ms=0,
                       error="timeout"),
        ]
        self.assertIsNone(pick_endpoint(results))
        self.assertIsNone(pick_endpoint([]))

    def test_summarize(self):
        results = [
            ScanResult(host="a", port=2408, reachable=True, rtt_ms=10,
                       kind="handshake_response"),
            ScanResult(host="b", port=2408, reachable=False, error="timeout"),
        ]
        stats = summarize(results)
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["reachable"], 1)
        self.assertEqual(stats["best_rtt_ms"], 10.0)

    def test_scan_result_target_formatting(self):
        self.assertEqual(ScanResult(host="1.2.3.4", port=2408).target,
                         "1.2.3.4:2408")
        self.assertEqual(ScanResult(host="2606:4700::1", port=2408).target,
                         "[2606:4700::1]:2408")
        self.assertEqual(ScanResult(host="a", port=2408, reachable=False).quality(),
                         "kapali/engelli")


class TestProxyParsing(unittest.TestCase):
    def test_parse_valid(self):
        entry = parse_proxy_line("1.2.3.4:1080", source="test")
        self.assertEqual(entry.host, "1.2.3.4")
        self.assertEqual(entry.port, 1080)
        self.assertEqual(entry.url, "socks5://1.2.3.4:1080")

    def test_parse_scheme(self):
        entry = parse_proxy_line("socks5://5.6.7.8:1080")
        self.assertEqual(entry.host, "5.6.7.8")

    def test_parse_skips_comments_and_auth(self):
        self.assertIsNone(parse_proxy_line("# yorum"))
        self.assertIsNone(parse_proxy_line(""))
        self.assertIsNone(parse_proxy_line("1.2.3.4:1080@user:pass"))
        self.assertIsNone(parse_proxy_line("1.2.3.4"))
        self.assertIsNone(parse_proxy_line("1.2.3.4:99999"))

    def test_countries_of(self):
        entries = [parse_proxy_line("1.2.3.4:1080"),
                   parse_proxy_line("5.6.7.8:1080")]
        entries[0].country = "DE"
        entries[1].country = "DE"
        self.assertEqual(countries_of(entries), {"DE": 2})


if __name__ == "__main__":
    unittest.main()
