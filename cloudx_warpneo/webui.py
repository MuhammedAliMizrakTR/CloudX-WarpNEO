"""Yerel web arayuzu (saf stdlib http.server, tek dosya).

Amac: komut satirini kullanmak istemeyenler icin tek tikla kayit, profil
yapilandirmasi indirme, uc nokta taramasi ve cikis dogrulamasi.

Sunucu 0.0.0.0'a baglanir ve arayuz *goreli* (relative) URL kullanir;
boylece on izleme ortamlarinda da calisir.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from . import __version__
from .api import WarpApiError, WarpClient
from .endpoints import default_scan_targets, pick_endpoint, scan, summarize
from .exporters import ExportOptions, export, filename_for
from .geo import COUNTRIES, normalize_country, popular_exit_countries
from .proxies import discover as proxy_discover
from .store import ProfileStore
from .subs import (
    SubStore,
    country_summary,
    resolve_subscription,
    select as select_sub,
)
from .wireguard import new_private_key, public_key

PAGE = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloudX-WarpNEO</title>
<style>
:root{--bg:#0d1117;--card:#161b22;--line:#30363d;--fg:#e6edf3;--mut:#8b949e;
--acc:#58a6ff;--ok:#3fb950;--warn:#d29922;--err:#f85149}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
background:var(--bg);color:var(--fg)}
header{padding:18px 22px;border-bottom:1px solid var(--line);display:flex;
align-items:center;gap:12px;flex-wrap:wrap}
header h1{font-size:18px;margin:0}
header .v{color:var(--mut);font-size:12px}
main{max-width:960px;margin:0 auto;padding:18px;display:grid;gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:16px 18px}
.card h2{margin:0 0 4px;font-size:15px}
.card p.hint{margin:0 0 12px;color:var(--mut);font-size:13px}
label{display:block;font-size:12px;color:var(--mut);margin:8px 0 4px}
input,select,button{font:inherit;border-radius:6px;border:1px solid var(--line);
background:#0d1117;color:var(--fg);padding:7px 10px}
input,select{width:100%}
button{background:var(--acc);border-color:var(--acc);color:#0d1117;cursor:pointer;
font-weight:600}
button.ghost{background:transparent;color:var(--acc)}
button:disabled{opacity:.5;cursor:not-allowed}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
.row>div{flex:1;min-width:150px}
pre{background:#010409;border:1px solid var(--line);border-radius:6px;padding:10px;
overflow:auto;font-size:12px;max-height:280px;margin:10px 0 0}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:500}
.badge{display:inline-block;padding:1px 7px;border-radius:20px;font-size:11px;
border:1px solid var(--line);color:var(--mut)}
.badge.ok{color:var(--ok);border-color:var(--ok)}
.badge.warn{color:var(--warn);border-color:var(--warn)}
.badge.err{color:var(--err);border-color:var(--err)}
.mut{color:var(--mut)}
</style>
</head>
<body>
<header>
  <h1>CloudX-WarpNEO</h1>
  <span class="v">v__VERSION__ &middot; hesapsiz Cloudflare WARP</span>
  <span class="badge" id="net">kontrol ediliyor...</span>
</header>
<main>

<section class="card">
  <h2>1. Cihaz kaydi (hesap gerekmez)</h2>
  <p class="hint">Cloudflare tuketici API'sine dogrudan kayit yapilir; e-posta
  veya abonelik gerektirmez.</p>
  <div class="row">
    <div><label>Cihaz adi</label><input id="reg-name" placeholder="cloudx"></div>
    <div><label>Model</label><input id="reg-model" value="PC"></div>
    <div><label>Vekil (opsiyonel)</label>
      <input id="reg-via" placeholder="socks5://host:port"></div>
  </div>
  <div class="row" style="margin-top:12px">
    <div><label>API IP sabitleme (opsiyonel)</label>
      <input id="reg-apiip" placeholder="104.19.236.24"></div>
    <div><label>&nbsp;</label><button id="btn-register">Kayit ol</button></div>
  </div>
  <pre id="reg-out" class="mut">Sonuc bekleniyor...</pre>
</section>

<section class="card">
  <h2>2. Profiller</h2>
  <table><thead><tr><th>Ad</th><th>Uc nokta</th><th>WARP+</th><th>Cihaz</th>
  <th></th></tr></thead><tbody id="profiles"><tr><td colspan="5" class="mut">
  yukleniyor...</td></tr></tbody></table>
</section>

<section class="card">
  <h2>3. Abonelik (sub) &mdash; VPS gerekmez</h2>
  <p class="hint">GitHub'da paylasilan ucretsiz abonelik linklerinden proxy
  cekin. WireGuard UDP tasiyabilen proxy'ler WARP zincirinin orta hop'u olarak
  kullanilir &mdash; kendi sunucunuzu kullanmaniz gerekmez.</p>
  <div class="row">
    <div><label>Abonelik linki</label>
      <input id="sub-url" placeholder="https://.../sub"></div>
    <div><label>Ad (istege bagli)</label>
      <input id="sub-name" placeholder="ucretsiz"></div>
    <div><label>&nbsp;</label><button id="btn-sub-add">Ekle</button></div>
  </div>
  <div class="row" style="margin-top:10px">
    <div><label>Abonelik sec</label><select id="sub-select"></select></div>
    <div><label>&nbsp;</label><button class="ghost" id="btn-sub-fetch">Cek &amp; listele</button></div>
    <div><label>&nbsp;</label><button class="ghost" id="btn-sub-remove">Kaldir</button></div>
  </div>
  <pre id="sub-out" class="mut">Abonelik ekleyip "Cek &amp; listele"ye basin.</pre>
</section>

<section class="card">
  <h2>4. Cikis ulkesi</h2>
  <p class="hint">WARP'in cikis ulkesi dogrudan secilemez. Trafik Cloudflare
  agina girdigi yeri degistirmek icin hedef ulkedeki bir orta-vekil
  (SOCKS5) ya da bir VPS relay gerekir.</p>
  <div class="row">
    <div><label>Hedef ulke</label><select id="country"></select></div>
    <div><label>Orta-vekil</label>
      <input id="via" placeholder="socks5://host:port"></div>
    <div><label>&nbsp;</label><button class="ghost" id="btn-find">Vekil bul</button></div>
  </div>
  <pre id="proxy-out" class="mut">Vekil aramak icin ulke secip "Vekil bul"e basin.</pre>
</section>

<section class="card">
  <h2>5. Yapilandirma indir</h2>
  <div class="row">
    <div><label>Format</label><select id="format">
      <option value="wg">wg-quick (.conf)</option>
      <option value="singbox">sing-box (JSON)</option>
      <option value="xray">Xray-core (JSON)</option>
      <option value="clash">Clash.Meta (YAML)</option>
    </select></div>
    <div><label>&nbsp;</label><button id="btn-export">Indir</button></div>
    <div><label>&nbsp;</label><button class="ghost" id="btn-preview">Onizle</button></div>
  </div>
  <pre id="export-out" class="mut">Yapilandirma burada gorunecek.</pre>
</section>

<section class="card">
  <h2>6. Uc nokta taramasi &amp; dogrulama</h2>
  <p class="hint">Tarama gercek WireGuard el sikismasi gonderir; yalnizca
  kayitli cihazi kabul eden uc noktalar yanit verir.</p>
  <div class="row">
    <div><label>Portlar</label><input id="ports" value="2408"></div>
    <div><label>&nbsp;</label><button id="btn-scan">Tara</button></div>
    <div><label>&nbsp;</label><button class="ghost" id="btn-trace">Cikis dogrula</button></div>
  </div>
  <pre id="scan-out" class="mut">Hazir.</pre>
</section>

</main>
<script>
const $ = (id) => document.getElementById(id);
const countries = __COUNTRIES__;
for (const [code, name] of Object.entries(countries)) {
  const opt = document.createElement('option');
  opt.value = code; opt.textContent = name + ' (' + code + ')';
  $('country').appendChild(opt);
}
$('country').value = 'DE';

async function api(path, body) {
  const res = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers: body ? {'Content-Type': 'application/json'} : {},
    body: body ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch (e) { data = {raw: text}; }
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

function show(id, text) { $(id).textContent = text; }

async function refreshNet() {
  try {
    const t = await api('/api/trace');
    const colo = t.colo || '?';
    const warp = (t.warp === 'on' || t.warp === 'plus') ? 'ok' : 'warn';
    $('net').innerHTML = 'colo=' + colo + ' loc=' + (t.loc || '?') +
      ' <span class="badge ' + warp + '">warp=' + (t.warp || '?') + '</span>';
  } catch (e) { $('net').textContent = 'cevrimdisi'; }
}

async function refreshProfiles() {
  try {
    const list = await api('/api/profiles');
    const rows = list.profiles.map(p =>
      '<tr><td>' + esc(p.name) + '</td><td>' + esc(p.endpoint) +
      '</td><td>' + (p.warp_plus ? '<span class="badge ok">WARP+</span>'
      : '<span class="badge">free</span>') + '</td><td class="mut">' +
      esc(p.device_id || '-') + '</td><td class="mut">' + esc(p.id) + '</td></tr>'
    ).join('');
    $('profiles').innerHTML = rows ||
      '<tr><td colspan="5" class="mut">profil yok - once kayit olun</td></tr>';
  } catch (e) {
    $('profiles').innerHTML = '<tr><td colspan="5" class="mut">' +
      esc(e.message) + '</td></tr>';
  }
}
function esc(s) { return String(s == null ? '' : s).replace(/[&<>]/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }

$('btn-register').onclick = async () => {
  $('btn-register').disabled = true;
  show('reg-out', 'Kayit yapiliyor...');
  try {
    const r = await api('/api/register', {
      name: $('reg-name').value.trim(),
      model: $('reg-model').value.trim() || 'PC',
      via: $('reg-via').value.trim(),
      api_ip: $('reg-apiip').value.trim(),
      accept_tos: true
    });
    show('reg-out', 'OK: cihaz kaydedildi\n' + JSON.stringify(r.profile, null, 2));
    refreshProfiles();
  } catch (e) { show('reg-out', 'HATA: ' + e.message); }
  $('btn-register').disabled = false;
};

$('btn-find').onclick = async () => {
  $('btn-find').disabled = true;
  show('proxy-out', 'Ucretsiz SOCKS5 listeleri taraniyor...');
  try {
    const r = await api('/api/proxies', {
      country: $('country').value, limit: 8});
    if (!r.proxies.length) {
      show('proxy-out', 'Bu ulke icin uygun vekil bulunamadi.\n' +
        'Kararli yontem: hedef ulkedeki bir VPS + cloudx relay --country ' +
        $('country').value);
    } else {
      $('via').value = r.proxies[0].url;
      show('proxy-out', r.proxies.map(p =>
        p.url + '  [' + p.country + ']  tcp=' + (p.tcp_ok ? 'ok' : '-') +
        ' udp=' + (p.udp_ok ? 'ok' : '-')).join('\n') +
        '\n\nIlk vekil "Orta-vekil" alanina yazildi.');
    }
  } catch (e) { show('proxy-out', 'HATA: ' + e.message); }
  $('btn-find').disabled = false;
};

async function refreshSubs() {
  const r = await api('/api/subs');
  const sel = $('sub-select');
  sel.textContent = '';
  for (const s of r.subscriptions) {
    const opt = document.createElement('option');
    opt.value = s.name;
    opt.textContent = s.name + ' (' + (s.count || 0) + ' proxy)';
    if (s.name === r.active) opt.selected = true;
    sel.appendChild(opt);
  }
  if (!r.subscriptions.length) {
    const opt = document.createElement('option');
    opt.textContent = 'abonelik yok';
    sel.appendChild(opt);
  }
}

$('btn-sub-add').onclick = async () => {
  const url = $('sub-url').value.trim();
  if (!url) { show('sub-out', 'Abonelik linki gerekli.'); return; }
  $('btn-sub-add').disabled = true;
  try {
    const r = await api('/api/subs', {action: 'add', url: url,
                                      name: $('sub-name').value.trim()});
    show('sub-out', 'Eklendi: ' + r.subscription.name);
    $('sub-url').value = '';
    refreshSubs();
  } catch (e) { show('sub-out', 'HATA: ' + e.message); }
  $('btn-sub-add').disabled = false;
};

$('btn-sub-remove').onclick = async () => {
  const name = $('sub-select').value;
  if (!name) return;
  try {
    await api('/api/subs', {action: 'remove', name: name});
    show('sub-out', 'Kaldirildi: ' + name);
    refreshSubs();
  } catch (e) { show('sub-out', 'HATA: ' + e.message); }
};

$('btn-sub-fetch').onclick = async () => {
  const name = $('sub-select').value;
  if (!name) { show('sub-out', 'Once abonelik ekleyin.'); return; }
  $('btn-sub-fetch').disabled = true;
  show('sub-out', 'Abonelik cekiliyor: ' + name + ' ...');
  try {
    const r = await api('/api/subs-fetch', {
      ref: name, country: $('country').value, limit: 40});
    const rows = r.proxies.map(p =>
      (p.country || '??') + '  ' + (p.name || p.url).substring(0, 26) +
      '  [' + p.scheme + ']  ' + (p.udp ? 'UDP:evet' : 'UDP:belirsiz'))
      .join('\n');
    const lines = Object.entries(r.countries || {})
      .map(([c, n]) => c + ':' + n);
    show('sub-out',
      'Abonelik: ' + r.name + '  (' + r.total + ' proxy)\n' +
      'Ulkeler: ' + lines.join(', ') + '\n\n' +
      (rows || 'Bu filtreye uygun proxy yok. Baska ulke secin.') +
      '\n\nIpucu: "Yapilandirma indir" bolumunde sing-box secin;' +
      ' abonelik otomatik olarak orta hop yapilir.');
  } catch (e) { show('sub-out', 'HATA: ' + e.message); }
  $('btn-sub-fetch').disabled = false;
};

refreshSubs();

$('btn-export').onclick = async () => {
  const fmt = $('format').value;
  const r = await api('/api/export', {
    format: fmt, country: $('country').value, via: $('via').value.trim(),
    sub: $('sub-select').value});
  const blob = new Blob([r.content], {type: 'text/plain'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = r.filename; a.click();
  show('export-out', 'Indirildi: ' + r.filename + '\n\n' + r.content);
};
$('btn-preview').onclick = async () => {
  const r = await api('/api/export', {
    format: $('format').value, country: $('country').value,
    via: $('via').value.trim(), sub: $('sub-select').value});
  show('export-out', r.content);
};

$('btn-scan').onclick = async () => {
  $('btn-scan').disabled = true;
  show('scan-out', 'WARP uc noktalari taranıyor (gercek el sikisma)...');
  try {
    const r = await api('/api/scan', {
      ports: $('ports').value.split(',').map(s => s.trim()).filter(Boolean)
        .map(Number)});
    show('scan-out', r.reachable.length
      ? r.reachable.map(x => x.target + '  ' + x.kind + '  ' + x.rtt_ms + ' ms')
          .join('\n') + '\n\nOzet: ' + JSON.stringify(r.stats)
      : 'Hicbir uc nokta yanit vermedi. UDP 2408 engellenmis olabilir.');
  } catch (e) { show('scan-out', 'HATA: ' + e.message); }
  $('btn-scan').disabled = false;
};

$('btn-trace').onclick = async () => {
  const t = await api('/api/trace');
  show('scan-out', Object.entries(t).map(([k, v]) => k + '=' + v).join('\n') +
    '\n\nOzet: ' + (window.__describe ? '' : '') + JSON.stringify(t));
};

refreshNet(); refreshProfiles();
setInterval(refreshNet, 15000);
</script>
</body>
</html>
"""


def _page() -> bytes:
    countries = {code: COUNTRIES[code] for code in popular_exit_countries()}
    html = PAGE.replace("__VERSION__", __version__)
    html = html.replace("__COUNTRIES__", json.dumps(countries, ensure_ascii=False))
    return html.encode("utf-8")


class _Handler(BaseHTTPRequestHandler):
    server_version = "CloudX-WarpNEO/" + __version__

    # --- yardimcilar ------------------------------------------------------
    def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def log_message(self, fmt, *args):  # sessiz mod
        return

    # --- yollar -----------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send_html(_page())
        elif path == "/api/profiles":
            self._handle_profiles()
        elif path == "/api/trace":
            self._handle_trace()
        elif path == "/api/countries":
            self._send_json({"countries": {
                code: COUNTRIES[code] for code in popular_exit_countries()}})
        elif path == "/api/health":
            self._send_json({"status": "ok", "version": __version__})
        elif path == "/api/subs":
            self._handle_subs_list()
        else:
            self._send_json({"error": "bulunamadi: %s" % path}, status=404)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        body = self._body()
        try:
            if path == "/api/register":
                self._handle_register(body)
            elif path == "/api/export":
                self._handle_export(body)
            elif path == "/api/scan":
                self._handle_scan(body)
            elif path == "/api/proxies":
                self._handle_proxies(body)
            elif path == "/api/subs":
                self._handle_subs_post(body)
            elif path == "/api/subs-fetch":
                self._handle_subs_fetch(body)
            elif path == "/api/apply-endpoint":
                self._handle_apply_endpoint(body)
            else:
                self._send_json({"error": "bulunamadi: %s" % path}, status=404)
        except WarpApiError as exc:
            self._send_json({"error": str(exc)}, status=502)
        except Exception as exc:  # pragma: no cover
            self._send_json({"error": str(exc)}, status=500)

    # --- isleyiciler ------------------------------------------------------
    def _handle_profiles(self):
        store = ProfileStore()
        records = store.all()
        self._send_json({"profiles": [{
            "id": r.id, "name": r.name, "device_id": r.device_id,
            "endpoint": r.profile.endpoint(), "warp_plus": r.warp_plus,
            "exit_country": r.profile.exit_country,
            "via_proxy": r.profile.via_proxy,
        } for r in records]})

    def _handle_trace(self):
        client = WarpClient(timeout=10.0)
        self._send_json(client.trace())

    def _handle_register(self, body: Dict[str, Any]):
        store = ProfileStore()
        settings = store.settings
        if not body.get("accept_tos"):
            self._send_json(
                {"error": "Cloudflare kosullari kabul edilmeli"}, status=400)
            return
        private_key = new_private_key()
        client = WarpClient(
            api_ip=body.get("api_ip", ""), proxy=body.get("via", ""),
            timeout=float(body.get("timeout", 25.0)),
            version=settings.get("api_version", "v0a5641"),
            client_version=settings.get("client_version", "a-6.38.9-5641"))
        registration = client.register(public_key(private_key),
                                       model=body.get("model") or "PC",
                                       name=body.get("name", ""))
        if not registration.config or not registration.config.addresses_v4:
            self._send_json(
                {"error": "kayit yanitinda WireGuard bilgisi yok"}, status=502)
            return
        config = registration.config
        endpoints = config.endpoints()
        host, port = (endpoints[0].primary if endpoints
                      else ("162.159.192.1", 2408))
        from .wireguard import WireGuardProfile
        profile = WireGuardProfile(
            private_key=private_key,
            address_v4=config.addresses_v4[0],
            address_v6=config.addresses_v6[0] if config.addresses_v6 else "",
            peer_public_key=config.peer_public_key(),
            endpoint_host=host, endpoint_port=port, keepalive=25)
        record = store.add(name=body.get("name") or "cloudx-web",
                           profile=profile, device_id=registration.device_id,
                           token=registration.token,
                           license_key=registration.license_key,
                           warp_plus=registration.warp_plus,
                           account=registration.account)
        self._send_json({
            "id": record.id, "name": record.name,
            "device_id": registration.device_id,
            "endpoint": profile.endpoint(),
            "addresses": profile.addresses(),
            "warp_plus": registration.warp_plus,
            "profile": record.to_dict(),
        })

    def _handle_export(self, body: Dict[str, Any]):
        store = ProfileStore()
        record = store.get(body.get("id", "")) or store.active()
        if not record:
            self._send_json({"error": "aktif profil yok"}, status=400)
            return
        sub_proxy = None
        if body.get("sub"):
            try:
                _, proxies = resolve_subscription(
                    body["sub"], timeout=float(body.get("timeout", 20.0)))
                candidates = select_sub(
                    proxies, country=body.get("country", ""),
                    require_udp=True, limit=30)
                if not candidates:
                    candidates = select_sub(proxies,
                                           country=body.get("country", ""),
                                           require_udp=False, limit=30)
                if candidates:
                    sub_proxy = candidates[0]
            except (KeyError, ValueError) as exc:
                self._send_json({"error": str(exc)}, status=502)
                return
        options = ExportOptions(
            via_proxy=body.get("via", ""),
            exit_country=body.get("country", ""),
            endpoint_host=body.get("endpoint_host", ""),
            endpoint_port=int(body.get("endpoint_port") or 0),
            interface_name=body.get("interface", "cloudx0"),
            sub_proxy=sub_proxy)
        fmt = body.get("format", "wg")
        content = export(record, fmt, options)
        self._send_json({
            "format": fmt, "filename": filename_for(record, fmt),
            "content": content, "profile": record.name,
            "exit_country": options.exit_country,
            "via_proxy": options.via_proxy,
        })

    def _handle_scan(self, body: Dict[str, Any]):
        store = ProfileStore()
        record = store.active()
        if not record:
            self._send_json({"error": "aktif profil yok"}, status=400)
            return
        ports = [int(p) for p in (body.get("ports") or [2408]) if int(p) > 0]
        targets = default_scan_targets(ports or [2408])
        results = scan(targets, record.profile.private_key,
                       record.profile.peer_public_key,
                       timeout=float(body.get("timeout", 2.0)),
                       concurrency=int(body.get("concurrency", 24)))
        reachable = [{"target": r.target, "kind": r.kind,
                      "rtt_ms": r.rtt_ms, "host": r.host, "port": r.port}
                     for r in results if r.reachable]
        best = pick_endpoint(results)
        self._send_json({
            "reachable": reachable,
            "stats": summarize(results),
            "best": ({"target": best.target, "host": best.host,
                      "port": best.port} if best else None),
        })

    def _handle_proxies(self, body: Dict[str, Any]):
        code, name, known = normalize_country(body.get("country", ""))
        if not code:
            self._send_json({"error": "gecerli bir ulke kodu gerekli"},
                            status=400)
            return
        entries = proxy_discover(
            country=code, limit=int(body.get("limit", 8)),
            timeout=float(body.get("timeout", 8.0)),
            concurrency=int(body.get("concurrency", 24)),
            require_udp=not body.get("allow_tcp_only", False))
        self._send_json({"country": code, "name": name, "known": known,
                         "proxies": [{
                             "url": e.url, "host": e.host, "port": e.port,
                             "country": e.country, "tcp_ok": e.tcp_ok,
                             "udp_ok": e.udp_ok, "rtt_ms": e.rtt_ms,
                         } for e in entries]})

    def _handle_subs_list(self):
        store = SubStore()
        self._send_json({"subscriptions": store.all(),
                         "active": store.data.get("active", "")})

    def _handle_subs_post(self, body: Dict[str, Any]):
        action = body.get("action", "add")
        store = SubStore()
        if action == "add":
            entry = store.add(body.get("url", ""), name=body.get("name", ""))
            self._send_json({"ok": True, "subscription": entry,
                             "subscriptions": store.all()})
        elif action == "remove":
            removed = store.remove(body.get("name", ""))
            if not removed:
                self._send_json({"error": "abonelik bulunamadi"}, status=404)
                return
            self._send_json({"ok": True, "subscriptions": store.all()})
        elif action == "use":
            try:
                store.set_active(body.get("name", ""))
            except KeyError:
                self._send_json({"error": "abonelik bulunamadi"}, status=404)
                return
            self._send_json({"ok": True, "active": store.data.get("active")})
        else:
            self._send_json({"error": "bilinmeyen islem: %s" % action},
                            status=400)

    def _handle_subs_fetch(self, body: Dict[str, Any]):
        ref = body.get("ref") or ""
        if not ref:
            store = SubStore()
            ref = (store.active or {}).get("name", "")
        if not ref:
            self._send_json({"error": "abonelik yok"}, status=400)
            return
        try:
            name, proxies = resolve_subscription(
                ref, timeout=float(body.get("timeout", 20.0)))
        except (KeyError, ValueError) as exc:
            self._send_json({"error": str(exc)}, status=502)
            return
        entries = select_sub(proxies, country=body.get("country", ""),
                             require_udp=not body.get("allow_tcp_only", False),
                             limit=int(body.get("limit", 40)))
        self._send_json({
            "name": name,
            "total": len(proxies),
            "countries": country_summary(proxies),
            "proxies": [{
                "scheme": e.scheme, "name": e.name, "host": e.host,
                "port": e.port, "country": e.country,
                "udp": e.udp_capable(), "note": e.udp_note(),
                "url": e.raw_uri(),
            } for e in entries],
        })

    def _handle_apply_endpoint(self, body: Dict[str, Any]):
        store = ProfileStore()
        record = store.get(body.get("id", "")) or store.active()
        if not record:
            self._send_json({"error": "aktif profil yok"}, status=400)
            return
        host = body.get("host", "")
        port = int(body.get("port") or 2408)
        if not host:
            self._send_json({"error": "host gerekli"}, status=400)
            return
        record.profile.endpoint_host = host
        record.profile.endpoint_port = port
        store.update(record)
        self._send_json({"ok": True, "endpoint": record.profile.endpoint()})


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    """Web arayuzunu baslat (engelleleyici)."""
    httpd = ThreadingHTTPServer((host, port), _Handler)
    httpd.daemon_threads = True
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def serve_in_thread(host: str = "127.0.0.1", port: int = 8787) -> threading.Thread:
    thread = threading.Thread(target=serve, args=(host, port), daemon=True)
    thread.start()
    return thread
