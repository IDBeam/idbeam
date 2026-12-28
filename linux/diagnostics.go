// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// runDiagnostics prints what helps to find a fault. It leaves out commands,
// names, addresses and keys, so that it can be shared as it is.
func runDiagnostics() error {
	line := func(name string, v any) { fmt.Printf("%-18s %v\n", name+":", v) }
	run := func(name string, args ...string) string {
		out, err := exec.Command(name, args...).Output()
		if err != nil && len(out) == 0 {
			return "unavailable"
		}
		return strings.TrimSpace(string(out))
	}
	line("IDBeam", version+" "+runtime.GOARCH+" "+binPath)
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		if m := regexp.MustCompile(`(?m)^PRETTY_NAME="?([^"\n]*)`).FindSubmatch(b); m != nil {
			line("System", printable(string(m[1])))
		}
	}
	line("Kernel", run("uname", "-r"))
	line("Desktop", os.Getenv("XDG_CURRENT_DESKTOP")+" "+os.Getenv("XDG_SESSION_TYPE"))
	line("Service", run("systemctl", "is-active", "idbeam"))
	line("Lock state", strings.ReplaceAll(run("loginctl", "show-session", os.Getenv("XDG_SESSION_ID"), "-p", "Type", "-p", "LockedHint", "-p", "State"), "\n", " "))
	var helpers []string
	for h := range polkitHelpers {
		if _, err := os.Stat(h); err == nil {
			helpers = append(helpers, h)
		}
	}
	line("polkit helper", strings.Join(helpers, " "))
	line("sudo", run("sh", "-c", "sudo -V | head -1"))
	if st, err := os.Lstat("/usr/bin/sudo"); err == nil && st.Mode()&os.ModeSymlink != 0 {
		to, _ := filepath.EvalSymlinks("/usr/bin/sudo")
		line("sudo is", to)
	}
	k, err := dial(ctlReq{Cmd: "overview"})
	if err != nil {
		line("Overview", err)
		return nil
	}
	m, err := k.next()
	if err != nil || m.Overview == nil {
		line("Overview", m.Text)
		return nil
	}
	o := m.Overview
	line("Asks for", fmt.Sprintf("sudo=%v desktop=%v paused=%ds", o.Protected, o.Desktop, o.Paused))
	line("Settings", fmt.Sprintf("timeout=%d number=%s bluetooth=%v walk_lock=%v auto_lock=%v watch_commands=%d port=%d",
		o.Config.Timeout, o.Config.NumberMatch, o.Config.Bluetooth, o.Config.WalkLock, o.Config.AutoLock, len(o.Config.Routine), o.Config.Port))
	if o.Config.Bluetooth {
		problem := o.BTProblem
		if problem == "" {
			problem = "ready"
		}
		line("Bluetooth", problem)
	}
	line("Network", fmt.Sprintf("addresses=%d allow_from=%d", len(o.Addresses), len(o.AllowFrom)))
	if o.Team != nil {
		line("Team", fmt.Sprintf("version=%d rules=%d emergency=%v", o.Team.Version, len(o.Team.Rules), o.Team.Emergency))
	}
	for i, d := range o.Devices {
		line(fmt.Sprintf("Phone %d", i+1), fmt.Sprintf("connected=%v via=%q near=%v watch=%v", d.Online, d.Via, d.Near, d.Watch != ""))
	}
	if h, err := dial(ctlReq{Cmd: "history"}); err == nil {
		if m, err := h.next(); err == nil {
			l := m.History
			if len(l) > 15 {
				l = l[len(l)-15:]
			}
			fmt.Println("Last events (without their content):")
			for _, e := range l {
				fmt.Printf("  %s  %-9s %s\n", e["time"], e["event"], e["result"])
			}
		}
	}
	return nil
}
