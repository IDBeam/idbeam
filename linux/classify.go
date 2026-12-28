// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

const (
	tierRoutine   = "routine"
	tierNormal    = "normal"
	tierSensitive = "sensitive"
)

// Commands that give a root shell, destroy data or weaken security. This list
// can be dodged with scripts, so it only ever ADDS a step (number matching).
// What the watch may approve comes from the exact-match routine list instead.
var sensitiveCommands = set("sh", "bash", "zsh", "fish", "dash", "ksh", "su", "rm", "dd", "shred",
	"wipefs", "fdisk", "parted", "cryptsetup", "visudo", "sudoedit", "passwd", "chpasswd",
	"useradd", "usermod", "userdel", "chmod", "chown", "python", "python3", "perl", "ruby",
	"node", "env", "nsenter", "chroot", "insmod", "modprobe", "idbeam", "tee", "crontab")

var sensitivePaths = []string{"/etc/pam.d", "/etc/sudoers", "/etc/shadow", "/etc/passwd",
	"/etc/ssh", "authorized_keys", "/etc/idbeam", "/var/lib/idbeam", "/etc/ld.so.preload"}

var sudoOptsWithValue = "CDghpRrtTUu"

func set(items ...string) map[string]bool {
	m := map[string]bool{}
	for _, i := range items {
		m[i] = true
	}
	return m
}

func classify(argv []string, routine [][]string) string {
	if len(argv) == 0 {
		return tierSensitive
	}
	args := argv[1:]
	for _, r := range routine {
		if len(r) > 0 && equal(args, r) {
			return tierRoutine
		}
	}
	s := parseSudo(argv)
	if s.shell || s.edit || s.env || s.chroot || s.unknown {
		return tierSensitive
	}
	if len(s.cmd) > 0 && sensitiveCommands[filepath.Base(s.cmd[0])] {
		return tierSensitive
	}
	joined := strings.Join(args, " ")
	for _, p := range sensitivePaths {
		if strings.Contains(joined, p) {
			return tierSensitive
		}
	}
	return tierNormal
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// display renders argv unambiguously: anything outside plain ASCII is escaped,
// so control characters or right-to-left overrides cannot disguise a command.
func display(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = quoteArg(a)
	}
	return strings.Join(out, " ")
}

func quoteArg(a string) string {
	if a == "" {
		return `""`
	}
	for _, r := range a {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-_=+./,:@%^", r)
		if !ok {
			return strconv.QuoteToASCII(a)
		}
	}
	return a
}

// printable makes a name that came from another device safe to show in a terminal.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}
