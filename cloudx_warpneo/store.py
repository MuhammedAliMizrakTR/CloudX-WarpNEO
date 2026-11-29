"""Profil ve ayar deposu (JSON, 0600 izinli).

Depo konumu: ``$CLOUDX_HOME`` veya ``~/.cloudx-warpneo``. Testlerde gecici
dizin kullanilabilmesi icin ortam degiskeni ile yonlendirilebilir.
"""

from __future__ import annotations

import json
import os
import stat
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from .wireguard import WireGuardProfile, valid_private_key

STORE_VERSION = 1
DEFAULT_HOME = "~/.cloudx-warpneo"


def home_dir(create: bool = True) -> Path:
    raw = os.environ.get("CLOUDX_HOME") or DEFAULT_HOME
    path = Path(raw).expanduser()
    if create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def store_path() -> Path:
    return home_dir() / "profiles.json"


def _empty_store() -> dict:
    return {
        "version": STORE_VERSION,
        "active": "",
        "profiles": {},
        "settings": {
            "api_version": "v0a5641",
            "client_version": "a-6.38.9-5641",
            "default_exit_country": "",
            "default_via_proxy": "",
        },
    }


def load_store() -> dict:
    path = store_path()
    if not path.exists():
        return _empty_store()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return _empty_store()
    if not isinstance(data, dict) or "profiles" not in data:
        return _empty_store()
    data.setdefault("version", STORE_VERSION)
    data.setdefault("active", "")
    data.setdefault("settings", {})
    return data


def save_store(data: dict) -> None:
    path = store_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                   encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    os.replace(tmp, path)


class ProfileRecord:
    """Tek kayitli WARP cihazi (WireGuard profili + device kimlik bilgileri)."""

    def __init__(self, record_id: str, name: str, profile: WireGuardProfile,
                 device_id: str = "", token: str = "", license_key: str = "",
                 warp_plus: bool = False, created_at: float = 0.0,
                 note: str = "", account: Optional[dict] = None):
        self.id = record_id
        self.name = name
        self.profile = profile
        self.device_id = device_id
        self.token = token
        self.license_key = license_key
        self.warp_plus = warp_plus
        self.created_at = created_at or time.time()
        self.note = note
        self.account = account or {}

    # --- seri hale getirme ------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "profile": self.profile.to_dict(),
            "device_id": self.device_id,
            "token": self.token,
            "license_key": self.license_key,
            "warp_plus": self.warp_plus,
            "created_at": self.created_at,
            "note": self.note,
            "account": self.account,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ProfileRecord":
        return cls(
            record_id=data.get("id", ""),
            name=data.get("name", ""),
            profile=WireGuardProfile.from_dict(data.get("profile") or {}),
            device_id=data.get("device_id", ""),
            token=data.get("token", ""),
            license_key=data.get("license_key", ""),
            warp_plus=bool(data.get("warp_plus")),
            created_at=float(data.get("created_at") or 0.0),
            note=data.get("note", ""),
            account=data.get("account") or {},
        )

    @property
    def label(self) -> str:
        return self.name or self.id[:8]


class ProfileStore:
    """CRUD + aktif profil secimi."""

    def __init__(self):
        self.data = load_store()

    # --- temel ------------------------------------------------------------
    def save(self) -> None:
        save_store(self.data)

    def reload(self) -> None:
        self.data = load_store()

    @property
    def profiles(self) -> Dict[str, dict]:
        return self.data["profiles"]

    @property
    def settings(self) -> dict:
        return self.data["settings"]

    def all(self) -> List[ProfileRecord]:
        records = [ProfileRecord.from_dict(v) for v in self.profiles.values()]
        records.sort(key=lambda r: r.created_at)
        return records

    def get(self, ref: str) -> Optional[ProfileRecord]:
        """id veya isimle profil bul."""
        if not ref:
            return None
        if ref in self.profiles:
            return ProfileRecord.from_dict(self.profiles[ref])
        for value in self.profiles.values():
            if value.get("name") == ref:
                return ProfileRecord.from_dict(value)
        # kisaltma eslesmesi
        for value in self.profiles.values():
            if str(value.get("id", "")).startswith(ref):
                return ProfileRecord.from_dict(value)
        return None

    def active(self) -> Optional[ProfileRecord]:
        ref = self.data.get("active") or ""
        record = self.get(ref)
        if record:
            return record
        records = self.all()
        return records[-1] if records else None

    def set_active(self, ref: str) -> ProfileRecord:
        record = self.get(ref)
        if not record:
            raise KeyError("profil bulunamadi: %s" % ref)
        self.data["active"] = record.id
        self.save()
        return record

    def add(self, name: str, profile: WireGuardProfile, device_id: str = "",
            token: str = "", license_key: str = "", warp_plus: bool = False,
            note: str = "", account: Optional[dict] = None) -> ProfileRecord:
        record_id = uuid.uuid4().hex[:12]
        record = ProfileRecord(
            record_id=record_id, name=name or ("warp-%s" % record_id[:6]),
            profile=profile, device_id=device_id, token=token,
            license_key=license_key, warp_plus=warp_plus, note=note,
            account=account)
        self.profiles[record_id] = record.to_dict()
        self.data["active"] = record_id
        self.save()
        return record

    def update(self, record: ProfileRecord) -> None:
        self.profiles[record.id] = record.to_dict()
        self.save()

    def remove(self, ref: str) -> ProfileRecord:
        record = self.get(ref)
        if not record:
            raise KeyError("profil bulunamadi: %s" % ref)
        self.profiles.pop(record.id, None)
        if self.data.get("active") == record.id:
            remaining = self.all()
            self.data["active"] = remaining[-1].id if remaining else ""
        self.save()
        return record

    # --- ice aktarma ------------------------------------------------------
    def import_wgquick(self, text: str, name: str = "", device_id: str = "",
                       token: str = "") -> ProfileRecord:
        profile = WireGuardProfile.parse_wgquick(text)
        if not valid_private_key(profile.private_key):
            raise ValueError("gecersiz WireGuard ozel anahtari")
        return self.add(name or "ice-aktarilan", profile,
                        device_id=device_id, token=token,
                        note="wg-quick/.conf ice aktarimi")
