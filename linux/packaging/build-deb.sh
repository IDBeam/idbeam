#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Touhid Shaikh
# Builds idbeam_VERSION_ARCH.deb. Usage: packaging/build-deb.sh [amd64|arm64]
set -eu
cd "$(dirname "$0")/.."
ARCH=${1:-$(dpkg --print-architecture)}
VERSION=$(sed -n 's/^const version = "\(.*\)"/\1/p' main.go)
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
R=$D/root; mkdir -p "$R/DEBIAN"; chmod 755 "$R"
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath \
  -ldflags "-s -w -X main.binPath=/usr/bin/idbeam" -o "$D/idbeam" .
put() { install -D -m "$1" "$2" "$R/$3"; }
# Packages live in /usr, not /usr/local.
moved() { sed 's#/usr/local/bin/idbeam#/usr/bin/idbeam#g; s#/usr/local/lib/idbeam#/usr/lib/idbeam#g' "$2" > "$D/f"; put "$1" "$D/f" "$3"; }
put 0755 "$D/idbeam" usr/bin/idbeam
moved 0755 packaging/idbeam-desktop usr/bin/idbeam-desktop
put 0755 packaging/idbeam-ssh-keygen usr/bin/idbeam-ssh-keygen
moved 0644 ../desktop/idbeam_desktop.py usr/lib/idbeam/idbeam_desktop.py
for f in logo icon chevron; do put 0644 ../desktop/$f.png usr/lib/idbeam/$f.png; done
put 0644 ../desktop/icon.png usr/share/icons/hicolor/256x256/apps/idbeam.png
put 0644 packaging/idbeam.desktop usr/share/applications/idbeam.desktop
moved 0644 packaging/com.touhidshaikh.idbeam.policy usr/share/polkit-1/actions/com.touhidshaikh.idbeam.policy
moved 0644 packaging/idbeam.service usr/lib/systemd/system/idbeam.service
moved 0644 packaging/idbeam-ssh-agent.service usr/lib/systemd/user/idbeam-ssh-agent.service
put 0644 config.example.json usr/share/doc/idbeam/config.example.json # built-in defaults apply without one
cat > "$R/DEBIAN/control" <<C
Package: idbeam
Version: $VERSION
Architecture: $ARCH
Maintainer: Touhid Shaikh <support@idbeam.app>
Homepage: https://www.idbeam.app
Depends: sudo, adduser, libpam-modules, systemd
Recommends: python3-pyqt6 | python3-pyside6.qtwidgets, pkexec | policykit-1
Section: admin
Priority: optional
Installed-Size: $(du -sk "$R" | cut -f1)
Description: approve sudo, SSH and more from your phone or watch
 The IDBeam service, command line and desktop app. Pair it with the IDBeam
 app for Android. Installing it does not change sudo until you turn it on.
C
cat > "$R/DEBIAN/postinst" <<'P'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  id idbeam >/dev/null 2>&1 || adduser --system --group --no-create-home --home /nonexistent --quiet idbeam
  # Versions released under earlier names use the same port, so IDBeam cannot
  # start next to them. Their pairings do not carry over.
  for old in countersign droidauth biogate; do
    [ -e "/usr/local/bin/$old" ] || [ -e "/etc/systemd/system/$old.service" ] || continue
    [ ! -x "/usr/local/bin/$old" ] || "/usr/local/bin/$old" disable || true
    # Never remove a program that sudo or a desktop prompt still points at.
    if grep -qs "/usr/local/bin/$old " /etc/pam.d/*; then
      echo "Could not turn off $old. Run: sudo $old disable, then install IDBeam again." >&2; continue
    fi
    if [ -d /run/systemd/system ]; then systemctl disable --now "$old.service" >/dev/null 2>&1 || true; fi
    for f in $(grep -l "/usr/local/bin/$old tripped" /usr/local/bin/* 2>/dev/null || true); do rm -f "$f"; done
    rm -rf "/usr/local/lib/$old"
    rm -f "/etc/systemd/system/$old.service" "/etc/systemd/user/$old-ssh-agent.service" \
      "/usr/local/bin/$old" "/usr/local/bin/$old-desktop" "/usr/local/bin/$old-ssh-keygen" \
      "/usr/share/applications/$old.desktop" "/usr/share/icons/hicolor/256x256/apps/$old.png" \
      "/usr/share/polkit-1/actions/com.touhidshaikh.$old.policy"
    if [ -L "/usr/bin/$old" ]; then rm -f "/usr/bin/$old"; fi
    echo "Removed the old $old version. If your phone is not paired with IDBeam yet, run: sudo idbeam pair"
  done
  # Take over from a copy installed with install.sh.
  if [ -x /usr/local/bin/idbeam ]; then
    rm -rf /usr/local/lib/idbeam
    rm -f /etc/systemd/system/idbeam.service /etc/systemd/user/idbeam-ssh-agent.service \
      /usr/local/bin/idbeam /usr/local/bin/idbeam-desktop /usr/local/bin/idbeam-ssh-keygen
    for f in $(grep -l "/usr/local/bin/idbeam tripped" /usr/local/bin/* 2>/dev/null || true); do
      sed -i 's#/usr/local/bin/idbeam#/usr/bin/idbeam#' "$f"
    done
  fi
  # Keep what was turned on, and point it at this copy.
  if grep -qs "BEGIN idbeam" /etc/pam.d/sudo; then idbeam enable >/dev/null; fi
  if grep -qs "BEGIN idbeam" /etc/pam.d/polkit-1; then idbeam enable desktop >/dev/null; fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable idbeam.service >/dev/null 2>&1 || true
    systemctl restart idbeam.service || true
  fi
fi
P
cat > "$R/DEBIAN/prerm" <<'P'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
  # sudo must never point at a program that is about to disappear.
  idbeam disable >/dev/null
  if [ -d /run/systemd/system ]; then systemctl disable --now idbeam.service >/dev/null 2>&1 || true; fi
fi
P
cat > "$R/DEBIAN/postrm" <<'P'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  rm -rf /var/lib/idbeam /etc/idbeam /var/log/idbeam.log /var/log/idbeam.log.1 /etc/sudoers.d/idbeam-access-*
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
P
chmod 755 "$R/DEBIAN/postinst" "$R/DEBIAN/prerm" "$R/DEBIAN/postrm"
mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$R" "dist/idbeam_${VERSION}_${ARCH}.deb"
