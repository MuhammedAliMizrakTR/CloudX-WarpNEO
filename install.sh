#!/usr/bin/env bash
# CloudX-WarpNEO - tek satirlik kurulum (Linux / macOS / Termux)
#
#   curl -fsSL https://raw.githubusercontent.com/MuhammedAliMizrakTR/CloudX-WarpNEO/main/install.sh | bash
#
# Script yalnizca Python 3.9+ standart kutuphaneyi kullanir; paket kurulumu
# yapmaz. Istege bagli olarak wireguard-tools ve sing-box kurulumunu
# onerir.

set -euo pipefail

PREFIX="${CLOUDX_PREFIX:-$HOME/.local}"
BIN="$PREFIX/bin"
REPO="${CLOUDX_REPO:-https://github.com/MuhammedAliMizrakTR/CloudX-WarpNEO}"
BRANCH="${CLOUDX_BRANCH:-main}"

say() { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mUYARI\033[0m %s\n' "$*"; }

say "CloudX-WarpNEO kuruluyor ($BIN)"

command -v python3 >/dev/null 2>&1 || {
  echo "python3 bulunamadi. Once Python 3.9+ kurun." >&2; exit 1; }

PY_VER=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
case "$PY_VER" in
  3.9|3.1[0-9]|3.[2-9][0-9]) ;;
  *) warn "Python $PY_VER desteklenmiyor (3.9+ gerekli)"; ;;
esac

mkdir -p "$BIN"

# --- kod ------------------------------------------------------------------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [ -d "$(dirname "$0")/cloudx_warpneo" ] && [ -f "$(dirname "$0")/pyproject.toml" ]; then
  say "yerel depodan kuruluyor"
  SRC="$(cd "$(dirname "$0")" && pwd)"
  cp -r "$SRC/cloudx_warpneo" "$TMP/"
  cp "$SRC/pyproject.toml" "$TMP/" 2>/dev/null || true
else
  say "GitHub'dan indiriliyor: $REPO ($BRANCH)"
  if command -v git >/dev/null 2>&1; then
    git clone --depth 1 --branch "$BRANCH" "$REPO" "$TMP/src" >/dev/null 2>&1
    cp -r "$TMP/src/cloudx_warpneo" "$TMP/"
  else
    # git yoksa tarball ile indir
    TAR="$REPO/archive/refs/heads/$BRANCH.tar.gz"
    curl -fsSL "$TAR" -o "$TMP/src.tar.gz"
    tar -xzf "$TMP/src.tar.gz" -C "$TMP"
    cp -r "$TMP"/CloudX-WarpNEO-*/cloudx_warpneo "$TMP/"
  fi
fi

# --- calistirici ----------------------------------------------------------
mkdir -p "$BIN"
cat >"$BIN/cloudx" <<WRAPPER
#!/usr/bin/env bash
# CloudX-WarpNEO calistirici
DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")/../lib/cloudx-warpneo" && pwd)"
exec python3 "\$DIR/cloudx_warpneo_main.py" "\$@"
WRAPPER
chmod +x "$BIN/cloudx"

mkdir -p "$PREFIX/lib/cloudx-warpneo"
rm -rf "$PREFIX/lib/cloudx-warpneo/cloudx_warpneo"
cp -r "$TMP/cloudx_warpneo" "$PREFIX/lib/cloudx-warpneo/"

cat >"$PREFIX/lib/cloudx-warpneo/cloudx_warpneo_main.py" <<'MAIN'
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cloudx_warpneo.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
MAIN

say "kuruldu: $BIN/cloudx"

# --- PATH -----------------------------------------------------------------
case ":$PATH:" in
  *":$BIN:"*) ;;
  *) warn "$BIN PATH'te degil. Ekleyin:  export PATH=\"$BIN:\$PATH\""
     for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
       [ -f "$rc" ] && grep -qs "cloudx-warpneo" "$rc" || \
         echo "export PATH=\"$BIN:\$PATH\"  # cloudx-warpneo" >> "$rc"
     done ;;
esac

# --- bagimlilik onerileri -------------------------------------------------
say "ortam denetimi:"
CLOUDX_HOME="${CLOUDX_HOME:-$HOME/.cloudx-warpneo}" "$BIN/cloudx" doctor || true

echo
say "Hazir. Baslamak icin:"
echo "    cloudx register     # hesapsiz cihaz kaydi"
echo "    cloudx connect      # tuneli ac"
echo "    cloudx trace        # cikis noktasini gor"
echo "    cloudx --help       # tum komutlar"
echo
say "Dokumantasyon: docs/ (mimari, ulke secimi, neden Trojan-Worker calismadi)"
