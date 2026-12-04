"""API istemcisi, proxy ayristirma ve hata ipuclari testleri."""

from __future__ import annotations

import unittest

from cloudx_warpneo.api import (
    USER_AGENT,
    WarpApiError,
    WarpClient,
    is_license_key,
    parse_proxy,
    resolve_api_ips,
)
from cloudx_warpneo.wireguard import WARP_PEER_PUBLIC_KEY, new_private_key, public_key


REGISTER_RESPONSE = {
    "id": "t.1234567890abcdef",
    "key": "PLACEHOLDER",
    "token": "tok-abc",
    "account": {
        "id": "acc-1",
        "account_type": "free",
        "license": "",
        "warp_plus": False,
    },
    "config": {
        "client_id": "cid",
        "interface": {
            "addresses": {
                "v4": "172.16.0.2/32",
                "v6": "2606:4700:110:abcd::1/128",
            }
        },
        "peers": [{
            "public_key": WARP_PEER_PUBLIC_KEY,
            "endpoint": {
                "host": "",
                "v4": "162.159.192.1",
                "v6": "[2606:4700:d0::a29f:17]",
                "ports": [2408, 500],
            },
        }],
        "services": {"http_proxy": "172.16.0.1:2489"},
    },
}


class FakeClient(WarpClient):
    """Ag katmanini taklit eden istemci."""

    def __init__(self, responses):
        super().__init__()
        self.responses = list(responses)
        self.calls = []

    def _request(self, method, path, body=None, auth_token=""):
        self.calls.append((method, path, body, auth_token))
        if not self.responses:
            raise AssertionError("beklenmeyen ek istek: %s %s" % (method, path))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        status, payload = item
        return status, {"Content-Type": "application/json"}, payload


class TestRegister(unittest.TestCase):
    def test_successful_registration(self):
        response = dict(REGISTER_RESPONSE)
        response["key"] = public_key(new_private_key())
        client = FakeClient([(200, response)])
        registration = client.register(response["key"], model="PC",
                                       name="test-cihaz")

        self.assertEqual(registration.device_id, "t.1234567890abcdef")
        self.assertEqual(registration.token, "tok-abc")
        self.assertEqual(registration.config.addresses_v4, ["172.16.0.2/32"])
        self.assertEqual(registration.config.addresses_v6,
                         ["2606:4700:110:abcd::1/128"])
        self.assertEqual(registration.config.peer_public_key(),
                         WARP_PEER_PUBLIC_KEY)
        self.assertFalse(registration.warp_plus)

        endpoints = registration.config.endpoints()
        self.assertEqual(len(endpoints), 1)
        self.assertEqual(endpoints[0].v4, "162.159.192.1")
        self.assertEqual(endpoints[0].primary, ("162.159.192.1", 2408))
        self.assertIn("162.159.192.1:2408", endpoints[0].candidates())
        self.assertIn("[2606:4700:d0::a29f:17]:500",
                      endpoints[0].candidates())

        method, path, body, _ = client.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(path, "/v0a5641/reg")
        self.assertEqual(body["tunnel_type"], "wireguard")
        self.assertEqual(body["key_type"], "curve25519")
        self.assertIn("tos", body)
        self.assertIn("locale", body)

    def test_warp_plus_detected(self):
        response = dict(REGISTER_RESPONSE)
        response["account"] = {"account_type": "unlimited",
                               "license": "ABCD1234-12345678-abcdefgh",
                               "warp_plus": True}
        client = FakeClient([(200, response)])
        registration = client.register(public_key(new_private_key()))
        self.assertTrue(registration.warp_plus)
        self.assertEqual(registration.license_key,
                         "ABCD1234-12345678-abcdefgh")

    def test_network_access_not_allowed_hint(self):
        body = '{"errors":[{"message":"Network access not allowed"}]}'
        client = FakeClient([(403, body)])
        with self.assertRaises(WarpApiError) as ctx:
            client.register(public_key(new_private_key()))
        error = ctx.exception
        self.assertEqual(error.status, 403)
        self.assertIn("Worker", error.hint)

    def test_client_version_error_hint(self):
        client = FakeClient([(400, '{"errors":[{"code":1000,'
                                    '"message":"Invalid client version"}]}')])
        with self.assertRaises(WarpApiError) as ctx:
            client.register(public_key(new_private_key()))
        self.assertIn("CF-Client-Version", ctx.exception.hint)

    def test_client_config(self):
        payload = {"success": True, "result": {
            "peers": [{"public_key": WARP_PEER_PUBLIC_KEY,
                       "endpoint": {"v4": "162.159.193.5", "ports": [2408]}}],
            "interface": {"addresses": {"v4": "172.16.0.9/32"}},
        }}
        client = FakeClient([(200, payload)])
        config = client.client_config("token")
        self.assertEqual(config.addresses_v4, ["172.16.0.9/32"])
        self.assertEqual(config.endpoints()[0].primary,
                         ("162.159.193.5", 2408))
        self.assertEqual(client.calls[0][0], "GET")
        self.assertEqual(client.calls[0][1], "/v0a5641/client_config")
        self.assertEqual(client.calls[0][3], "token")
        headers = client._headers("token")
        self.assertEqual(headers["Authorization"], "Bearer token")
        self.assertIn("CF-Client-Version", headers)
        self.assertEqual(headers["User-Agent"], USER_AGENT)

    def test_endpoints_from_device(self):
        payload = {"config": {"peers": [
            {"public_key": WARP_PEER_PUBLIC_KEY,
             "endpoint": {"v4": "162.159.192.7", "ports": [2408]}}]}}
        client = FakeClient([(200, payload)])
        endpoints = client.endpoints("token", "t.abc")
        self.assertEqual(endpoints[0].v4, "162.159.192.7")

    def test_endpoint_port_suffix_is_removed(self):
        payload = {"success": True, "result": {
            "peers": [{"public_key": WARP_PEER_PUBLIC_KEY,
                       "endpoint": {"v4": "162.159.193.5:0:2408",
                                    "ports": [2408]}}],
            "interface": {"addresses": {"v4": "172.16.0.9/32"}},
        }}
        client = FakeClient([(200, payload)])
        config = client.client_config("token")
        self.assertEqual(config.endpoints()[0].primary,
                         ("162.159.193.5", 2408))

    def test_delete_device(self):
        client = FakeClient([(204, "")])
        self.assertTrue(client.delete_device("token", "t.abc"))
        self.assertEqual(client.calls[0][0], "DELETE")

    def test_license_apply(self):
        client = FakeClient([(200, '{"success": true}')])
        self.assertTrue(client.set_license("token", "t.abc",
                                           "ABCD1234-12345678-abcdefgh"))

    def test_invalid_public_key_rejected(self):
        client = FakeClient([])
        with self.assertRaises(WarpApiError):
            client.register("kisa")


class TestProxyParsing(unittest.TestCase):
    def test_socks5(self):
        proxy = parse_proxy("socks5://user:pass@1.2.3.4:1080")
        self.assertEqual(proxy["kind"], "socks5")
        self.assertEqual(proxy["host"], "1.2.3.4")
        self.assertEqual(proxy["port"], 1080)
        self.assertEqual(proxy["username"], "user")
        self.assertEqual(proxy["password"], "pass")

    def test_http_connect(self):
        proxy = parse_proxy("http://proxy.local:8080")
        self.assertEqual(proxy["kind"], "http")
        self.assertEqual(proxy["port"], 8080)

    def test_bare_host_gets_socks5(self):
        proxy = parse_proxy("10.0.0.1:1080")
        self.assertEqual(proxy["kind"], "socks5")
        self.assertEqual(proxy["host"], "10.0.0.1")

    def test_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            parse_proxy("ftp://host:21")

    def test_missing_host(self):
        with self.assertRaises(ValueError):
            parse_proxy("socks5://:1080")


class TestMisc(unittest.TestCase):
    def test_license_key_format(self):
        self.assertTrue(is_license_key("ABCD1234-12345678-abcdefgh"))
        self.assertTrue(is_license_key("ABCD1234-12345678-abcdefgh"))
        self.assertFalse(is_license_key("ABCD1234-12345678"))
        self.assertFalse(is_license_key("ABCD1234_12345678_abcdefgh"))
        self.assertFalse(is_license_key(""))

    def test_resolve_api_ips_forces_pin(self):
        ips = resolve_api_ips(forced_ip="104.19.236.24")
        self.assertEqual(ips, ["104.19.236.24"])

    def test_resolve_api_ips_returns_list(self):
        ips = resolve_api_ips()
        self.assertIsInstance(ips, list)
        self.assertTrue(all(isinstance(i, str) for i in ips))


if __name__ == "__main__":
    unittest.main()
