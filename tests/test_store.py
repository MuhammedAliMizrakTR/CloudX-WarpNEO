"""Profil deposu testleri."""

from __future__ import annotations

import os
import tempfile
import unittest

from cloudx_warpneo.store import ProfileStore
from cloudx_warpneo.wireguard import WireGuardProfile, new_private_key


def _profile(**kwargs) -> WireGuardProfile:
    data = dict(
        private_key=new_private_key(),
        address_v4="172.16.0.2/32",
        address_v6="",
        endpoint_host="162.159.192.1",
        endpoint_port=2408,
    )
    data.update(kwargs)
    return WireGuardProfile(**data)


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["CLOUDX_HOME"] = self.tmp.name

    def tearDown(self):
        os.environ.pop("CLOUDX_HOME", None)

    def test_add_and_list(self):
        store = ProfileStore()
        record = store.add("ilk", _profile(), device_id="t.1", token="tok")
        self.assertEqual(len(store.all()), 1)
        self.assertEqual(store.active().id, record.id)
        self.assertEqual(store.data["active"], record.id)

    def test_get_by_id_and_name(self):
        store = ProfileStore()
        record = store.add("benim-profilim", _profile())
        self.assertIsNotNone(store.get(record.id))
        self.assertIsNotNone(store.get("benim-profilim"))
        self.assertIsNotNone(store.get(record.id[:6]))
        self.assertIsNone(store.get("yok"))

    def test_use_switches_active(self):
        store = ProfileStore()
        first = store.add("a", _profile())
        second = store.add("b", _profile())
        self.assertEqual(store.active().id, second.id)
        store.set_active(first.id)
        self.assertEqual(store.active().id, first.id)

    def test_remove_cleans_active(self):
        store = ProfileStore()
        first = store.add("a", _profile())
        second = store.add("b", _profile())
        store.remove(second.id)
        self.assertEqual(store.active().id, first.id)
        store.remove(first.id)
        self.assertEqual(store.data["active"], "")
        self.assertEqual(store.all(), [])

    def test_remove_missing_raises(self):
        store = ProfileStore()
        with self.assertRaises(KeyError):
            store.remove("yok")

    def test_persistence_across_instances(self):
        store = ProfileStore()
        record = store.add("kalici", _profile(), device_id="t.9")
        store.reload()
        self.assertEqual(len(store.all()), 1)
        self.assertEqual(store.all()[0].device_id, "t.9")

        other = ProfileStore()
        self.assertEqual(other.get(record.id).name, "kalici")

    def test_update(self):
        store = ProfileStore()
        record = store.add("guncel", _profile())
        record.profile.endpoint_host = "10.0.0.1"
        record.warp_plus = True
        store.update(record)
        reloaded = ProfileStore().get(record.id)
        self.assertEqual(reloaded.profile.endpoint_host, "10.0.0.1")
        self.assertTrue(reloaded.warp_plus)

    def test_import_wgquick(self):
        profile = _profile()
        text = profile.to_wgquick()
        store = ProfileStore()
        record = store.import_wgquick(text, name="ice")
        self.assertEqual(record.profile.address_v4, "172.16.0.2/32")
        self.assertEqual(record.note, "wg-quick/.conf ice aktarimi")

    def test_store_file_permissions(self):
        store = ProfileStore()
        store.add("izin", _profile())
        path = os.path.join(self.tmp.name, "profiles.json")
        mode = os.stat(path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_corrupt_store_recovers(self):
        path = os.path.join(self.tmp.name, "profiles.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{ bozuk json")
        store = ProfileStore()
        self.assertEqual(store.all(), [])

    def test_profile_dict_roundtrip(self):
        profile = _profile(address_v6="2606:4700:110::1/128",
                           via_proxy="socks5://1.2.3.4:1080",
                           exit_country="DE")
        store = ProfileStore()
        record = store.add("round", profile)
        restored = ProfileStore().get(record.id)
        self.assertEqual(restored.profile.to_dict(), profile.to_dict())


if __name__ == "__main__":
    unittest.main()
