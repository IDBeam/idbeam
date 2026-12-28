// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"path/filepath"
	"strings"
)

// sudoArgs is what a sudo command line asks for. Anything this parser does not
// know is marked as unknown, and every caller treats that as dangerous.
type sudoArgs struct {
	cmd                               []string
	shell, edit, env, chroot, unknown bool
}

var longPlain = set("--askpass", "--background", "--bell", "--help", "--list", "--no-update", "--non-interactive",
	"--preserve-groups", "--remove-timestamp", "--reset-timestamp", "--set-home", "--stdin", "--validate", "--version")

var longWithValue = set("--user", "--group", "--prompt", "--chdir", "--host", "--close-from", "--command-timeout",
	"--other-user", "--role", "--type")

func parseSudo(argv []string) (s sudoArgs) {
	if len(argv) == 0 {
		s.unknown = true
		return s
	}
	if filepath.Base(argv[0]) == "sudoedit" {
		s.edit = true
	}
	i := 1
	for ; i < len(argv); i++ {
		a := argv[i]
		if a == "--" {
			i++
			break
		}
		if strings.HasPrefix(a, "--") {
			name, _, hasValue := strings.Cut(a, "=")
			switch {
			case name == "--login" || name == "--shell":
				s.shell = true
			case name == "--edit":
				s.edit = true
			case name == "--preserve-env":
				s.env = true
			case name == "--chroot":
				s.chroot = true
				if !hasValue {
					i++
				}
			case longWithValue[name]:
				if !hasValue {
					i++
				}
			case !longPlain[name]:
				s.unknown = true // sudo accepts shortened names, such as --she
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			for j := 1; j < len(a); j++ {
				switch c := a[j]; {
				case c == 'i' || c == 's':
					s.shell = true
				case c == 'e':
					s.edit = true
				case c == 'E':
					s.env = true
				case c == 'R':
					s.chroot = true
				case strings.IndexByte("AbBHkKlnNPSvV", c) >= 0, strings.IndexByte(sudoOptsWithValue, c) >= 0:
				default:
					s.unknown = true
				}
				if strings.IndexByte(sudoOptsWithValue, a[j]) >= 0 {
					if j == len(a)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		if strings.Contains(a, "=") && !strings.HasPrefix(a, "/") && !strings.HasPrefix(a, "=") {
			s.env = true // VAR=value before the command
			continue
		}
		break
	}
	if i < len(argv) {
		s.cmd = argv[i:]
	}
	return s
}
