#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Touhid Shaikh
# Builds and installs IDBeam. It does not touch sudo; that is "idbeam enable".
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -ne 0 ]; then echo "Run: sudo ./install.sh"; exit 1; fi
if dpkg -s idbeam >/dev/null 2>&1; then
  echo "IDBeam is installed as a package. Update it with a newer .deb, or remove it first: sudo apt remove idbeam"; exit 1
fi
DESKTOP=yes
[ "${1:-}" = "--server" ] && DESKTOP=no # no desktop app, for servers
if command -v go >/dev/null 2>&1; then
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o idbeam .
elif [ ! -x ./idbeam ]; then
  echo "Go is needed to build: apt install golang-go"; exit 1
fi

# Remove versions released under the earlier names. Their pairings do not carry over.
for old in countersign droidauth biogate; do
  if [ -x "/usr/local/bin/$old" ]; then
    "/usr/local/bin/$old" disable
    systemctl disable --now "$old.service" || true
    for f in $(grep -l "/usr/local/bin/$old tripped" /usr/local/bin/* 2>/dev/null || true); do rm -f "$f"; done
    rm -rf "/usr/local/lib/$old"
    rm -f "/etc/systemd/system/$old.service" "/etc/systemd/user/$old-ssh-agent.service" \
      "/usr/local/bin/$old" "/usr/local/bin/$old-desktop" "/usr/local/bin/$old-ssh-keygen" \
      "/usr/share/applications/$old.desktop" "/usr/share/icons/hicolor/256x256/apps/$old.png" \
      "/usr/share/polkit-1/actions/com.touhidshaikh.$old.policy"
    [ -L "/usr/bin/$old" ] && rm -f "/usr/bin/$old"
    echo "Removed the old $old version. Pair your phone again."
  fi
done

id idbeam >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin idbeam
put() { install -D -o root -g root -m "$1" "$2" "$3"; }
put 0755 idbeam /usr/local/bin/idbeam
# Some systems keep /usr/local/bin out of sudo's search path.
[ -e /usr/bin/idbeam ] || ln -s /usr/local/bin/idbeam /usr/bin/idbeam
put 0755 packaging/idbeam-ssh-keygen /usr/local/bin/idbeam-ssh-keygen
if [ "$DESKTOP" = yes ]; then
  put 0755 packaging/idbeam-desktop /usr/local/bin/idbeam-desktop
  put 0644 ../desktop/idbeam_desktop.py /usr/local/lib/idbeam/idbeam_desktop.py
  put 0644 ../desktop/logo.png /usr/local/lib/idbeam/logo.png
  put 0644 ../desktop/icon.png /usr/local/lib/idbeam/icon.png
  put 0644 ../desktop/chevron.png /usr/local/lib/idbeam/chevron.png
  put 0644 ../desktop/icon.png /usr/share/icons/hicolor/256x256/apps/idbeam.png
  put 0644 packaging/idbeam.desktop /usr/share/applications/idbeam.desktop
  put 0644 packaging/com.touhidshaikh.idbeam.policy /usr/share/polkit-1/actions/com.touhidshaikh.idbeam.policy
fi
put 0644 packaging/idbeam-ssh-agent.service /etc/systemd/user/idbeam-ssh-agent.service
put 0644 packaging/idbeam.service /etc/systemd/system/idbeam.service
[ -e /etc/idbeam/config.json ] || [ ! -e /etc/biogate/config.json ] || put 0644 /etc/biogate/config.json /etc/idbeam/config.json
[ -e /etc/idbeam/config.json ] || put 0644 config.example.json /etc/idbeam/config.json
systemctl daemon-reload
systemctl enable idbeam.service
systemctl restart idbeam.service
if [ "$DESKTOP" = yes ] && ! python3 -c "import PySide6.QtWidgets" 2>/dev/null && ! python3 -c "import PyQt6.QtWidgets" 2>/dev/null; then
  echo "For the desktop app, also run: sudo apt install python3-pyqt6"
fi
echo "Installed. Pair a phone with: sudo idbeam pair"
[ "$DESKTOP" = yes ] && echo "Or open IDBeam from the app menu." || true
