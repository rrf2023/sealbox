#!/bin/sh
# Build a Linux Mint 22 / Ubuntu 24.04 amd64 package without relying on
# unavailable python3-pyside6 Debian packages.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

command -v dpkg-deb >/dev/null 2>&1 || { echo "dpkg-deb is required" >&2; exit 1; }
QT_SITE="${QT_SITE:-.venv/lib/python3.12/site-packages}"
for path in \
    "$QT_SITE/PySide6" \
    "$QT_SITE/shiboken6" \
    "$QT_SITE/PySide6-6.6.3.dist-info" \
    "$QT_SITE/PySide6_Essentials-6.6.3.dist-info" \
    "$QT_SITE/shiboken6-6.6.3.dist-info"; do
    [ -e "$path" ] || { echo "Missing bundled PySide6 component: $path" >&2; exit 1; }
done

VERSION=1.3.0
ARCH=amd64
STAGE="$ROOT/.pkgroot"
OUT="$ROOT/../sealbox_${VERSION}_${ARCH}.deb"
rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/lib/sealbox/sealbox/ui" \
    "$STAGE/usr/lib/sealbox/python3/site-packages" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/man/man1" \
    "$STAGE/usr/share/doc/sealbox" \
    "$STAGE/usr/share/icons/hicolor"

cp sealbox/*.py "$STAGE/usr/lib/sealbox/sealbox/"
cp sealbox/ui/*.py "$STAGE/usr/lib/sealbox/sealbox/ui/"
cp data/sealbox "$STAGE/usr/bin/sealbox"
cp data/sealbox.desktop "$STAGE/usr/share/applications/"
cp data/sealbox.1 "$STAGE/usr/share/man/man1/"
cp -a data/icons/hicolor/. "$STAGE/usr/share/icons/hicolor/"

# Bundle only the Qt for Python runtime needed by this application.
cp -a "$QT_SITE/PySide6" "$STAGE/usr/lib/sealbox/python3/site-packages/"
cp -a "$QT_SITE/shiboken6" "$STAGE/usr/lib/sealbox/python3/site-packages/"
cp -a "$QT_SITE/PySide6-6.6.3.dist-info" "$STAGE/usr/lib/sealbox/python3/site-packages/"
cp -a "$QT_SITE/PySide6_Essentials-6.6.3.dist-info" "$STAGE/usr/lib/sealbox/python3/site-packages/"
cp -a "$QT_SITE/shiboken6-6.6.3.dist-info" "$STAGE/usr/lib/sealbox/python3/site-packages/"

install -m 0644 README.md "$STAGE/usr/share/doc/sealbox/README.md"
install -m 0644 debian/copyright "$STAGE/usr/share/doc/sealbox/copyright"
install -m 0755 data/sealbox "$STAGE/usr/bin/sealbox"

cat > "$STAGE/DEBIAN/control" <<'CONTROL'
Package: sealbox
Version: 1.3.0
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Ruslan Filatov <frwdc5@gmail.com>
Depends: python3 (>= 3.12), python3-nacl, python3-keyring, gnome-keyring, libgl1, libegl1, libxkbcommon0, libdbus-1-3, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-randr0, libxcb-render-util0, libxcb-xinerama0, libxcb-xkb1, libxkbcommon-x11-0
Description: offline signed messaging and multi-mode file encryption
 Sealbox supports signed public-key messaging, password and combined-factor messaging, and multi-mode file encryption.
 Private identities are stored in an Argon2id/XChaCha20-Poly1305 encrypted vault
 in GNOME Keyring; no plaintext private-key fallback is used.
CONTROL

chmod 0755 "$STAGE/usr/bin/sealbox"
find "$STAGE/usr/lib/sealbox" -type d -exec chmod 0755 {} +
find "$STAGE/usr/lib/sealbox" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/usr/lib/sealbox/python3/site-packages/PySide6/Qt/plugins/platforms" 2>/dev/null || true

dpkg-deb --build --root-owner-group -Zgzip -z6 "$STAGE" "$OUT"
printf 'Built package: %s\n' "$OUT"
printf 'Package size: '
du -h "$OUT" | awk '{print $1}'
