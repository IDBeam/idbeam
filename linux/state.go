// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// PCState is what paired phones and watches show about this PC.
type PCState struct {
	Power   string   `json:"power"`   // awake | sleeping | off
	Desktop bool     `json:"desktop"` // someone is signed in to a desktop
	Locked  bool     `json:"locked"`
	MACs    []string `json:"macs,omitempty"`  // only cards that can wake the PC
	BT      string   `json:"bt,omitempty"`    // Bluetooth address, if phones may use it
	Sudo    bool     `json:"sudo"`            // sudo asks IDBeam
	Script  string   `json:"script"`          // a script that is trusted right now
	Walk    bool     `json:"walk"`            // lock when the phone leaves Bluetooth range
	Addrs   []string `json:"addrs,omitempty"` // where else phones can reach this PC
	Port    int      `json:"port,omitempty"`
}

func (a PCState) same(b PCState) bool {
	return a.Power == b.Power && a.Desktop == b.Desktop && a.Locked == b.Locked && a.BT == b.BT && a.Walk == b.Walk && a.Sudo == b.Sudo && a.Script == b.Script && equal(a.Addrs, b.Addrs)
}

// usesIDBeam reports whether a PAM service asks IDBeam.
func usesIDBeam(service string) bool {
	b, err := os.ReadFile(filepath.Join(pamDir, service))
	return err == nil && strings.Contains(string(b), markBegin)
}

type desktop struct {
	id     string
	locked bool
}

// desktops lists one account's graphical sessions.
func (d *Daemon) desktops(user string) []desktop {
	out, err := exec.Command(d.loginctl, "list-sessions", "--no-legend").Output()
	if err != nil {
		return nil
	}
	var l []desktop
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		props, err := exec.Command(d.loginctl, "show-session", f[0], "-p", "Name", "-p", "Type", "-p", "LockedHint").Output()
		if err != nil {
			continue
		}
		p := "\n" + string(props) + "\n"
		if strings.Contains(p, "\nName="+user+"\n") &&
			(strings.Contains(p, "\nType=x11\n") || strings.Contains(p, "\nType=wayland\n")) {
			l = append(l, desktop{f[0], strings.Contains(p, "\nLockedHint=yes\n")})
		}
	}
	return l
}

func (d *Daemon) readState(user string) PCState {
	l := d.desktops(user)
	d.mu.Lock()
	s := PCState{Power: d.power, Desktop: len(l) > 0, Locked: len(l) > 0, Sudo: usesIDBeam("sudo")}
	s.Script = d.scriptName(user)
	s.Addrs, s.Port = d.cfg.addresses(), d.cfg.Port
	if d.cfg.Bluetooth {
		s.BT, s.Walk = d.btAddress, d.cfg.WalkLock
	}
	d.mu.Unlock()
	for _, g := range l {
		s.Locked = s.Locked && g.locked
	}
	return s
}

// wakeAddresses returns the wired cards that are set up for Wake-on-LAN.
func wakeAddresses() []string {
	var out []string
	is, _ := net.Interfaces()
	for _, i := range is {
		b, err := os.ReadFile(filepath.Join("/sys/class/net", i.Name, "device/power/wakeup"))
		if err == nil && strings.TrimSpace(string(b)) == "enabled" && len(i.HardwareAddr) == 6 {
			out = append(out, i.HardwareAddr.String())
		}
	}
	return out
}

func (d *Daemon) lookAgain() {
	select {
	case d.recheck <- struct{}{}:
	default:
	}
}

// sendState tells one phone, if anything changed since the account's last update.
func (d *Daemon) sendState(s *session, always bool) {
	st := d.readState(s.dev.User)
	d.mu.Lock()
	old, known := d.states[s.dev.User]
	d.states[s.dev.User] = st
	d.mu.Unlock()
	if always || !known || !old.same(st) {
		st.MACs = wakeAddresses()
		s.send(Msg{T: "state", State: &st})
	}
}

func (d *Daemon) connected() []*session {
	d.mu.Lock()
	defer d.mu.Unlock()
	var l []*session
	for _, s := range d.sessions {
		l = append(l, s)
	}
	return l
}

// watchState notices when the screen is locked or unlocked by other means.
func (d *Daemon) watchState() {
	for {
		every := 4 * time.Second
		if d.eventful.Load() {
			every = time.Minute // only a safety net, changes are announced
		}
		select {
		case <-time.After(every):
		case <-d.recheck:
			time.Sleep(400 * time.Millisecond) // the lock screen needs a moment
		}
		by := map[string][]*session{}
		for _, s := range d.connected() {
			by[s.dev.User] = append(by[s.dev.User], s)
		}
		for user, l := range by {
			st := d.readState(user)
			d.mu.Lock()
			old, known := d.states[user]
			d.states[user] = st
			d.mu.Unlock()
			if known && old.same(st) {
				continue
			}
			st.MACs = wakeAddresses()
			for _, s := range l {
				s.send(Msg{T: "state", State: &st})
			}
		}
	}
}

// setPower announces sleep, wake-up or shutdown right away.
func (d *Daemon) setPower(p string) {
	if p != "awake" && p != "sleeping" && p != "off" {
		return
	}
	d.mu.Lock()
	d.power = p
	d.mu.Unlock()
	for _, s := range d.connected() {
		d.sendState(s, true)
	}
}

// holdSleep delays sleep for the moment it takes to tell the phones.
func holdSleep() (release func()) {
	c := exec.Command("systemd-inhibit", "--what=sleep", "--mode=delay", "--who=IDBeam",
		"--why=Tell your phone that the PC is going to sleep", "cat")
	in, err := c.StdinPipe()
	if err != nil || c.Start() != nil {
		return func() {}
	}
	go c.Wait()
	return func() { in.Close() }
}

// goodbye runs when the service stops. Phones see the difference between a PC
// that is shutting down and a service that was only restarted.
func (d *Daemon) goodbye() {
	out, _ := exec.Command("systemctl", "is-system-running").Output()
	if strings.TrimSpace(string(out)) == "stopping" {
		d.setPower("off")
		time.Sleep(200 * time.Millisecond)
	}
}

/* ---------- desktop password prompts ---------- */

var polkitHelpers = map[string]bool{
	"/usr/lib/polkit-1/polkit-agent-helper-1":     true,
	"/usr/libexec/polkit-agent-helper-1":          true,
	"/usr/lib/policykit-1/polkit-agent-helper-1":  true,
	"/usr/libexec/polkit-1/polkit-agent-helper-1": true,
}

// pkexecHint names the waiting program when it was started with pkexec, and
// only if there is exactly one. It is a hint: other prompts have no such trace.
func pkexecHint() string {
	es, _ := os.ReadDir("/proc")
	found := ""
	for _, e := range es {
		if exe, err := os.Readlink(filepath.Join("/proc", e.Name(), "exe")); err != nil || exe != "/usr/bin/pkexec" {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(b) == 0 {
			continue
		}
		if found != "" {
			return ""
		}
		found = shorten(display(strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")), 300)
	}
	return found
}

func isCode(s string) bool {
	if len(s) < 6 || len(s) > 8 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
