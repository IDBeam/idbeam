// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// askPhone returns (approved, reached the phone, reason).
func askPhone(title, text string) (bool, bool, string) {
	cwd, _ := os.Getwd()
	k, err := dial(ctlReq{Cmd: "ask", Title: title, Text: text, Cwd: cwd})
	if err != nil {
		return false, false, err.Error()
	}
	defer k.c.Close()
	m, err := k.next()
	if err != nil {
		return false, false, err.Error()
	}
	return m.OK, m.Event == "result", m.Text
}

// runAsk implements "ask" (only answer) and "run" (answer, then run it).
func runAsk(args []string, execute bool) error {
	title := "A program"
	if len(args) >= 2 && args[0] == "--title" {
		title, args = args[1], args[2:]
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("say what to approve, for example: idbeam run -- make deploy")
	}
	ok, _, why := askPhone(title, display(args))
	if !ok {
		return errors.New(why)
	}
	if !execute {
		return nil
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, args, os.Environ())
}

var riskyPrograms = set("rm", "dd", "shred", "mkfs", "wipefs", "chmod", "chown", "kill", "killall", "pkill",
	"ssh", "scp", "rsync", "crontab", "systemctl", "sudo", "doas", "eval", "nc", "ncat")

var riskyPhrases = []string{"push --force", "push -f", "reset --hard", "clean -f", "branch -D", "kubectl delete",
	"terraform apply", "terraform destroy", "prune", "drop table", "drop database", "npm publish", "| sh", "|sh",
	"| bash", "|bash", ".ssh/", ".env", ".aws/", ".gnupg", "id_rsa", "id_ed25519"}

// riskyShell picks out agent commands worth interrupting someone for. It is a
// convenience, not a sandbox: a determined program can phrase its way past it.
func riskyShell(cmd string) bool {
	l := strings.ToLower(cmd)
	for _, p := range append(append([]string{}, riskyPhrases...), sensitivePaths...) {
		if strings.Contains(l, strings.ToLower(p)) {
			return true
		}
	}
	for _, w := range strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(" \t\n;|&()`$\"'<>{}", r) }) {
		b := filepath.Base(w)
		if riskyPrograms[b] || strings.HasPrefix(b, "mkfs.") {
			return true
		}
	}
	return false
}

// runClaudeHook is a PreToolUse hook for Claude Code. Printing nothing leaves
// Claude Code's own permission rules in charge.
func runClaudeHook() error {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	var in struct {
		Tool  string `json:"tool_name"`
		Input struct {
			Command string `json:"command"`
		} `json:"tool_input"`
	}
	if json.Unmarshal(b, &in) != nil || in.Tool != "Bash" || !riskyShell(in.Input.Command) {
		return nil
	}
	ok, reached, why := askPhone("Claude Code", in.Input.Command)
	decision, reason := "ask", "IDBeam could not reach your phone: "+why
	if reached && ok {
		decision, reason = "allow", "Approved on your phone or watch"
	} else if reached {
		decision, reason = "deny", "The user refused this on their phone: "+why
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"hookSpecificOutput": map[string]string{
		"hookEventName": "PreToolUse", "permissionDecision": decision, "permissionDecisionReason": reason}})
}

/* ---------- settings ---------- */

func changeConfig(f func(*Config) error) error {
	if os.Geteuid() != 0 {
		return errors.New("run this with sudo")
	}
	c, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	if err := f(&c); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return err
	}
	if err := writeAtomic(configPath, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return simple(ctlReq{Cmd: "reload"}, "Saved.")
}

func setOption(key, value string) error {
	return changeConfig(func(c *Config) error {
		switch key {
		case "timeout_seconds":
			n, err := strconv.Atoi(value)
			if err != nil || n < 5 || n > 120 {
				return errors.New("timeout_seconds must be between 5 and 120")
			}
			c.Timeout = n
		case "number_match":
			if value != "sensitive" && value != "always" && value != "never" {
				return errors.New("number_match must be sensitive, always or never")
			}
			c.NumberMatch = value
		case "auto_lock":
			if value != "on" && value != "off" {
				return errors.New("auto_lock must be on or off")
			}
			c.AutoLock = value == "on"
		case "script_minutes":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 120 {
				return errors.New("script_minutes must be between 0 and 120 (0 never offers it)")
			}
			c.ScriptMinutes = n
		case "allow_from":
			l := splitList(value, "any")
			if _, err := parseNetworks(l); err != nil {
				return err
			}
			c.AllowFrom = l
		case "addresses":
			l := splitList(value, "none")
			for _, a := range l {
				if !validAddress(a) {
					return fmt.Errorf("%q is not a name or address", a)
				}
			}
			c.Addresses = l
		case "bluetooth":
			if value != "on" && value != "off" {
				return errors.New("bluetooth must be on or off")
			}
			c.Bluetooth = value == "on"
			c.WalkLock = c.WalkLock && c.Bluetooth
		case "walk_away":
			switch value {
			case "off", "bluetooth", "network":
			default:
				return errors.New("walk_away must be off, bluetooth or network")
			}
			c.WalkLock, c.AutoLock = value == "bluetooth", value == "network"
			c.Bluetooth = c.Bluetooth || c.WalkLock
		default:
			return errors.New("settings: timeout_seconds, number_match, script_minutes, bluetooth, walk_away, allow_from, addresses")
		}
		return nil
	})
}

// splitList reads "a,b c". The word none (or any) empties the list.
func splitList(s, none string) []string {
	if s == none {
		return nil
	}
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

func watchCommand(add bool, args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("give the exact command, for example: sudo idbeam watch-allow -- apt update")
	}
	return changeConfig(func(c *Config) error {
		var next [][]string
		for _, r := range c.Routine {
			if !equal(r, args) {
				next = append(next, r)
			}
		}
		if add {
			argv := append([]string{"sudo"}, args...)
			if classify(argv, nil) != tierNormal || !timedOK(argv, tierNormal) {
				return fmt.Errorf("%q is too powerful for a watch tap", display(args))
			}
			next = append(next, args)
		} else if len(next) == len(c.Routine) {
			return errors.New("that command is not on the list")
		}
		c.Routine = next
		return nil
	})
}
