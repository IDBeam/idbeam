#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Touhid Shaikh
set -eu
if [ "$(id -u)" -ne 0 ]; then echo "Run: sudo ./uninstall.sh"; exit 1; fi
/usr/local/bin/idbeam disable
[ "$(readlink /usr/bin/idbeam 2>/dev/null)" = /usr/local/bin/idbeam ] && rm -f /usr/bin/idbeam || true
for d in $(grep -l "^# IDBeam decoy" /usr/local/bin/* 2>/dev/null || true); do rm -f "$d"; done
systemctl disable --now idbeam.service || true
rm -rf /usr/local/lib/idbeam
rm -f /etc/systemd/system/idbeam.service /etc/systemd/user/idbeam-ssh-agent.service \
  /usr/local/bin/idbeam /usr/local/bin/idbeam-desktop /usr/local/bin/idbeam-ssh-keygen \
  /usr/share/icons/hicolor/256x256/apps/idbeam.png /usr/share/applications/idbeam.desktop \
  /usr/share/polkit-1/actions/com.touhidshaikh.idbeam.policy
systemctl daemon-reload
echo "Removed. Pairings are still in /var/lib/idbeam; delete that folder to forget them."
