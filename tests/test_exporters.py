"""Yapilandirma ureticileri testleri."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from cloudx_warpneo.exporters import (
    SUPPORTED_FORMATS,
    ExportOptions,
    export,
    filename_for,
)
from cloudx_warpneo.store import ProfileStore
from cloudx_warpneo.wireguard import WARP_PEER_PUBLIC_KEY, WireGuardProfile, new_private_key


def _record(store: ProfileStore):
    return store.add(
        "test", WireGuardProfile(
            private_key=new_private_key(),
            address_v4="172.16.0.2/32",
            address_v6="2606:4700:110:aaaa::1/128",
            endpoint_host="162.159.192.1",
            endpoint_port=2408,
        ),
        device_id="t.abc", token="tok")


class ExportTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["CLOUDX_HOME"] = self.tmp.name
        self.store = ProfileStore()
        self.record = _record(self.store)

    def tearDown(self):
        os.environ.pop("CLOUDX_HOME", None)

    def test_wg(self):
        text = export(self.record, "wg", ExportOptions())
        self.assertIn("[Interface]", text)
        self.assertIn("PrivateKey = %s" % self.record.profile.private_key, text)
        self.assertIn("PublicKey = %s" % WARP_PEER_PUBLIC_KEY, text)
        self.assertIn("Endpoint = 162.159.192.1:2408", text)

    def test_wg_warns_about_proxy_chain(self):
        text = export(self.record, "wg",
                      ExportOptions(via_proxy="socks5://1.2.3.4:1080"))
        self.assertIn("orta-vekil zincirini desteklemez", text)

    def test_singbox(self):
        text = export(self.record, "singbox", ExportOptions())
        config = json.loads(text)
        warp = config["endpoints"][0]
        peer = warp["peers"][0]
        self.assertEqual(warp["type"], "wireguard")
        self.assertEqual(warp["tag"], "warp-out")
        self.assertEqual(peer["address"], "162.159.192.1")
        self.assertEqual(peer["port"], 2408)
        self.assertEqual(peer["public_key"], WARP_PEER_PUBLIC_KEY)
        self.assertEqual(peer["allowed_ips"], ["0.0.0.0/0", "::/0"])
        self.assertEqual(peer["reserved"], [0, 0, 0])
        self.assertEqual(warp["private_key"], self.record.profile.private_key)
        self.assertEqual(warp["address"],
                         ["172.16.0.2/32", "2606:4700:110:aaaa::1/128"])
        self.assertNotIn("server", warp)
        self.assertEqual(config["route"]["final"], "warp-out")
        warp_dns = next(server for server in config["dns"]["servers"]
                        if server.get("tag") == "warp-dns")
        self.assertEqual(warp_dns["detour"], "warp-out")
        self.assertNotIn("detour", config["dns"]["servers"][0])
        self.assertIn({"type": "direct", "tag": "direct"}, config["outbounds"])
        inbound = config["inbounds"][0]
        self.assertEqual(inbound["type"], "tun")
        self.assertEqual(inbound["address"],
                         ["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        self.assertEqual(inbound["stack"], "gvisor")
        self.assertEqual(inbound["mtu"], warp["mtu"])
        self.assertLessEqual(inbound["mtu"], 1280)
        self.assertNotIn("inet4_address", inbound)
        self.assertNotIn("inet6_address", inbound)
        self.assertNotIn("sniff", inbound)
        self.assertEqual(config["route"]["rules"], [{"action": "sniff"}])

    def test_singbox_normalizes_bare_interface_addresses(self):
        self.record.profile.address_v4 = "172.16.0.2"
        self.record.profile.address_v6 = "2606:4700:110::1"
        config = json.loads(export(self.record, "singbox", ExportOptions()))
        self.assertEqual(config["endpoints"][0]["address"],
                         ["172.16.0.2/32", "2606:4700:110::1/128"])

    def test_singbox_with_proxy_chain(self):
        text = export(self.record, "singbox",
                      ExportOptions(via_proxy="socks5://10.9.8.7:1080",
                                    exit_country="DE"))
        config = json.loads(text)
        self.assertEqual(config["endpoints"][0]["detour"], "exit-proxy")
        socks = next(outbound for outbound in config["outbounds"]
                     if outbound.get("tag") == "exit-proxy")
        self.assertEqual(socks["type"], "socks")
        self.assertEqual(socks["server"], "10.9.8.7")
        self.assertEqual(socks["server_port"], 1080)
        self.assertIn("DE", config["_comment"])

    def test_singbox_rejects_http_proxy(self):
        with self.assertRaises(ValueError):
            export(self.record, "singbox",
                   ExportOptions(via_proxy="http://1.2.3.4:8080"))

    def test_xray(self):
        text = export(self.record, "xray", ExportOptions())
        config = json.loads(text)
        warp = config["outbounds"][0]
        self.assertEqual(warp["protocol"], "wireguard")
        self.assertEqual(warp["settings"]["secretKey"],
                         self.record.profile.private_key)
        self.assertEqual(warp["settings"]["peers"][0]["endpoint"],
                         "162.159.192.1:2408")
        self.assertEqual(warp["settings"]["peers"][0]["keepAlive"], 25)

    def test_xray_with_proxy_chain(self):
        text = export(self.record, "xray",
                      ExportOptions(via_proxy="socks5://10.9.8.7:1080"))
        config = json.loads(text)
        self.assertEqual(
            config["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
            "exit-proxy")
        tags = [o["tag"] for o in config["outbounds"]]
        self.assertIn("exit-proxy", tags)

    def test_clash(self):
        text = export(self.record, "clash", ExportOptions())
        self.assertIn("type: wireguard", text)
        self.assertIn("server: 162.159.192.1", text)
        self.assertIn("private-key: %s" % self.record.profile.private_key, text)
        self.assertIn("MATCH,CloudX", text)

    def test_clash_with_proxy_chain(self):
        text = export(self.record, "clash",
                      ExportOptions(via_proxy="socks5://10.9.8.7:1080"))
        self.assertIn("dialer-proxy: exit-proxy", text)
        self.assertIn("type: socks5", text)

    def test_json(self):
        text = export(self.record, "json", ExportOptions(exit_country="FR"))
        payload = json.loads(text)
        self.assertEqual(payload["device_id"], "t.abc")
        self.assertEqual(payload["wireguard"]["endpoint_host"], "162.159.192.1")
        self.assertEqual(payload["exit_country"], "FR")

    def test_endpoint_override(self):
        text = export(self.record, "wg",
                      ExportOptions(endpoint_host="10.0.0.5",
                                    endpoint_port=2408))
        self.assertIn("Endpoint = 10.0.0.5:2408", text)

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            export(self.record, "yok", ExportOptions())

    def test_filenames(self):
        self.assertTrue(filename_for(self.record, "wg").endswith(".conf"))
        self.assertTrue(filename_for(self.record, "singbox").endswith(".json"))
        self.assertTrue(filename_for(self.record, "clash").endswith(".yaml"))
        self.assertTrue(filename_for(self.record, "json").endswith(".json"))

    def test_all_formats_are_non_empty(self):
        for fmt in SUPPORTED_FORMATS:
            with self.subTest(fmt=fmt):
                self.assertTrue(export(self.record, fmt,
                                       ExportOptions()).strip())


if __name__ == "__main__":
    unittest.main()
