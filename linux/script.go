// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Approving a script: one fingerprint and number, then everything that script
// runs with sudo is allowed until it ends or the time is up.
//
// A shell puts each command line you type into its own process group, led by the
// first program: "bash setup.sh", "make", "python3 deploy.py". That leader is the
// script. sudo typed by hand leads its own group, so it is never part of one.

const scriptAllowed = "allowed by script approval"

type job struct {
	key   string // process ID and start time, which together are never reused
	label string // how it was started, as the process itself reports it
}

type caller struct {
	argv         []string
	cwd, session string
	proc         string // this sudo process
	job          job    // empty when typed by hand
}

func ownerOf(st os.FileInfo) uint32 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return s.Uid
	}
	return ^uint32(0)
}

func procKey(pid int) string {
	f, err := procStat(pid)
	if err != nil || f[0] == "Z" {
		return ""
	}
	return strconv.Itoa(pid) + ":" + f[19]
}

func alive(key string) bool {
	pid, err := strconv.Atoi(strings.SplitN(key, ":", 2)[0])
	return err == nil && key != "" && procKey(pid) == key
}

// Programs that run for hours and start commands of many kinds. Trusting one of
// these would be trusting everything done in it, so they are never offered.
var notScripts = set("claude", "codex", "aider", "gemini", "vim", "nvim", "vi", "emacs", "nano", "less", "man",
	"tmux", "screen", "zellij", "code", "ssh", "mc", "ranger", "watch", "script", "su", "sudo", "login")

// findJob returns the script that started this sudo, or nothing.
func findJob(sudoPid int, uid uint32) job {
	f, err := procStat(sudoPid)
	if err != nil {
		return job{}
	}
	leader, err := strconv.Atoi(f[2])
	if err != nil || leader <= 1 || leader == sudoPid || f[2] == f[3] {
		// f[2] == f[3]: the group is the shell itself, not something it started.
		return job{}
	}
	// Any program may move itself into a group. Only real descendants count.
	pid, found := sudoPid, false
	for i := 0; i < 64 && pid > 1 && !found; i++ {
		s, err := procStat(pid)
		if err != nil {
			return job{}
		}
		if pid, err = strconv.Atoi(s[1]); err != nil {
			return job{}
		}
		found = pid == leader
	}
	if !found {
		return job{}
	}
	st, err := os.Stat(fmt.Sprintf("/proc/%d", leader))
	if err != nil || ownerOf(st) != uid {
		return job{}
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", leader))
	if err != nil || len(raw) == 0 {
		return job{}
	}
	argv := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	for i, a := range argv {
		// The program itself, and the one an interpreter runs.
		if i < 2 && notScripts[strings.TrimSuffix(filepath.Base(a), ".js")] {
			return job{}
		}
	}
	return job{procKey(leader), shorten(display(argv), 200)}
}

var neverInScripts = set("idbeam", "visudo", "sudoedit", "passwd", "chpasswd", "su", "usermod", "useradd")

// scriptMay keeps a few commands out of a script's approval: those that open a
// lasting root shell, and those that change who may become root. This is a net
// for honest scripts. A hostile one can hide what it does, which is why the
// phone says plainly that approving a script trusts all of it.
func scriptMay(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	joined := strings.Join(argv, " ")
	for _, p := range sensitivePaths {
		if strings.Contains(joined, p) {
			return false
		}
	}
	s := parseSudo(argv)
	if s.shell || s.edit || s.chroot || s.unknown || len(s.cmd) == 0 {
		return false
	}
	cmd := filepath.Base(s.cmd[0])
	switch cmd {
	case "sh", "bash", "zsh", "fish", "dash", "ksh":
		return len(s.cmd) > 1 // a bare shell would stay open after the script
	}
	return !neverInScripts[cmd]
}

func (d *Daemon) addScript(r Request, j job) {
	minutes := d.config().ScriptMinutes
	until := time.Now().Add(time.Duration(minutes) * time.Minute)
	d.mu.Lock()
	d.grants = append(d.grants, grant{User: r.User, Command: j.label, Job: j.key, Until: until})
	d.mu.Unlock()
	d.lookAgain()
	go func() { // notice the end, so that phones and the desktop stop showing it
		for alive(j.key) && d.scriptUntil(r.User, j.key) {
			time.Sleep(time.Second)
		}
		n := d.dropScript(r.User, j.key)
		d.audit("script", map[string]string{"user": r.User, "command": j.label,
			"result": fmt.Sprintf("ended, %d more commands ran without asking", n)})
		d.lookAgain()
	}()
}

func (d *Daemon) scriptUntil(user, key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range d.grants {
		if g.Job == key && g.User == user && time.Now().Before(g.Until) {
			return true
		}
	}
	return false
}

// dropScript ends a script's approval and returns how many commands used it.
func (d *Daemon) dropScript(user, key string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := d.grants[:0]
	for _, g := range d.grants {
		if g.Job != key || g.User != user {
			keep = append(keep, g)
		}
	}
	d.grants = keep
	n := d.used[key]
	delete(d.used, key)
	return n
}

// scriptAllows checks one command against the user's approved scripts.
func (d *Daemon) scriptAllows(user string, c caller) bool {
	if c.job.key == "" || !scriptMay(c.argv) || !alive(c.job.key) || !d.scriptUntil(user, c.job.key) {
		return false
	}
	d.mu.Lock()
	d.used[c.job.key]++
	d.mu.Unlock()
	return true
}

// scriptName is the script that is trusted right now, if any. The caller holds d.mu.
func (d *Daemon) scriptName(user string) string {
	for _, g := range d.grants {
		if g.Job != "" && g.User == user && time.Now().Before(g.Until) {
			return g.Command
		}
	}
	return ""
}

/* ---------- after a skipped or refused request ---------- */

// sudo runs PAM again after a mistyped password. Whoever chose the password once
// should not get the phone request again for the same command.
func (d *Daemon) choosePassword(proc string) {
	if proc == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, t := range d.passwords {
		if time.Since(t) > 10*time.Minute {
			delete(d.passwords, k)
		}
	}
	d.passwords[proc] = time.Now()
}

func (d *Daemon) passwordChosen(proc string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.passwords[proc]
	return ok
}
