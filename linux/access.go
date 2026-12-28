// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Access for a limited time is a sudoers file with an end date. sudo itself
// enforces the end, so it holds even if IDBeam is stopped or removed.

const (
	accessPrefix = "idbeam-access-"
	accessFormat = "20060102150405Z"
)

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./@%+-]+$`)

type access struct {
	User     string    `json:"user"`
	Until    time.Time `json:"until"`
	Commands string    `json:"commands"`
	path     string
}

// File names with a dot are ignored by sudo, and account names may have one.
func accessPath(user string) string {
	return filepath.Join(sudoersDir, accessPrefix+hex.EncodeToString([]byte(user)))
}

func listAccess() []access {
	var out []access
	fs, _ := filepath.Glob(filepath.Join(sudoersDir, accessPrefix+"*"))
	for _, f := range fs {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		a := access{path: f}
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "# user: "); ok {
				a.User = v
			}
			if v, ok := strings.CutPrefix(l, "# until: "); ok {
				a.Until, _ = time.Parse(time.RFC3339, v)
			}
			if v, ok := strings.CutPrefix(l, "# commands: "); ok {
				a.Commands = v
			}
		}
		out = append(out, a)
	}
	return out
}

func accessRule(user string, until time.Time, commands [][]string) (string, error) {
	if !regexp.MustCompile(`^[a-z_][a-z0-9_.-]*$`).MatchString(user) {
		return "", errors.New("that account name cannot be used here")
	}
	what, label := "ALL", "everything"
	if len(commands) > 0 {
		var l, names []string
		for _, c := range commands {
			for _, w := range c {
				if !plainWord.MatchString(w) {
					return "", fmt.Errorf("%q has characters that sudo rules treat specially", w)
				}
			}
			p, err := exec.LookPath(c[0])
			if err != nil {
				return "", err
			}
			if p, err = filepath.Abs(p); err != nil {
				return "", err
			}
			if !systemDirs[filepath.Dir(p)] {
				return "", fmt.Errorf("%s is not in a system folder, so its contents could be swapped", p)
			}
			entry := p
			if len(c) > 1 {
				entry += " " + strings.Join(c[1:], " ")
			} else {
				entry += ` ""` // exactly this, with no arguments
			}
			l, names = append(l, entry), append(names, strings.Join(c, " "))
		}
		what, label = strings.Join(l, ", "), strings.Join(names, ", ")
	}
	return fmt.Sprintf("# Added by IDBeam. sudo ignores this rule after the date below.\n# user: %s\n# until: %s\n# commands: %s\n"+
		"%s ALL=(ALL:ALL) NOTAFTER=%s PASSWD: %s\n",
		user, until.UTC().Format(time.RFC3339), label, user, until.UTC().Format(accessFormat), what), nil
}

func cleanAccess() {
	for _, a := range listAccess() {
		if !a.Until.IsZero() && time.Now().After(a.Until) {
			os.Remove(a.path)
		}
	}
}

func runAccess(args []string) error {
	usage := errors.New("use: sudo idbeam access grant USER 30m [-- COMMAND]\n     sudo idbeam access revoke USER\n     sudo idbeam access list")
	if len(args) == 0 {
		return usage
	}
	if os.Geteuid() != 0 {
		return errors.New("run this with sudo")
	}
	cleanAccess()
	switch {
	case args[0] == "list" && len(args) == 1:
		l := listAccess()
		if len(l) == 0 {
			fmt.Println("Nobody has time-limited access.")
		}
		for _, a := range l {
			fmt.Printf("%s: %s, until %s (%s left)\n", a.User, a.Commands, a.Until.Local().Format("2 Jan 15:04"), time.Until(a.Until).Round(time.Minute))
		}
		return nil
	case args[0] == "revoke" && len(args) == 2:
		if err := os.Remove(accessPath(args[1])); err != nil {
			return errors.New(args[1] + " has no time-limited access")
		}
		return simple(ctlReq{Cmd: "access", User: args[1], Text: "ended early"},
			"Ended. A root shell that is already open stays open; close it with: sudo pkill -KILL -u root -t TERMINAL")
	case args[0] == "grant" && len(args) >= 3:
	default:
		return usage
	}
	user := args[1]
	if _, err := osuser.Lookup(user); err != nil {
		return err
	}
	long, err := time.ParseDuration(args[2])
	if err != nil || long < time.Minute {
		return errors.New("give a time such as 30m or 2h")
	}
	limit := 480
	if p, err := readPolicy(); err != nil {
		return err
	} else if p != nil {
		limit = p.MaxAccess
	}
	if long > time.Duration(limit)*time.Minute {
		return fmt.Errorf("the longest time allowed here is %s", minutesText(limit))
	}
	var commands [][]string
	if len(args) > 3 {
		if args[3] != "--" || len(args) == 4 {
			return usage
		}
		commands = [][]string{args[4:]}
	}
	until := time.Now().Add(long).Truncate(time.Second)
	text, err := accessRule(user, until, commands)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "idbeam-access-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	tmp.WriteString(text)
	tmp.Close()
	os.Chmod(tmp.Name(), 0o440)
	if out, err := exec.Command("visudo", "-cf", tmp.Name()).CombinedOutput(); err != nil {
		return fmt.Errorf("sudo does not accept this rule, so nothing was changed: %s", strings.TrimSpace(string(out)))
	}
	if err := writeAtomic(accessPath(user), []byte(text), 0o440); err != nil {
		return err
	}
	what := "everything"
	if len(commands) > 0 {
		what = display(commands[0])
	}
	return simple(ctlReq{Cmd: "access", User: user, Text: fmt.Sprintf("%s, until %s", what, until.Format("15:04 on 2 Jan"))},
		fmt.Sprintf("%s may use sudo until %s: %s", user, until.Local().Format("15:04 on 2 Jan"), what))
}
