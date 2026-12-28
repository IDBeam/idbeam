// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"unicode"
)

// lastFailure is the reason the service gave when it last stopped. Reading the
// system log needs root or the adm group, so this may find nothing.
func lastFailure() string {
	out, err := exec.Command("journalctl", "-u", "idbeam", "-b", "-n", "60", "-o", "cat", "--no-pager", "-q").Output()
	if err != nil {
		return ""
	}
	why := ""
	for _, l := range strings.Split(string(out), "\n") {
		if s, ok := strings.CutPrefix(l, "idbeam: "); ok {
			why = strings.Map(func(r rune) rune {
				if unicode.IsPrint(r) {
					return r
				}
				return -1
			}, s)
		} else if strings.Contains(l, " listening on port ") {
			why = ""
		}
	}
	return why
}

// runCheck answers "why is my phone not asking?" one step at a time.
func runCheck() error {
	bad := 0
	say := func(ok bool, good, wrong string) bool {
		if ok {
			fmt.Println("  ok   ", good)
		} else {
			fmt.Println("  FIX  ", wrong)
			bad++
		}
		return ok
	}
	k, err := dial(ctlReq{Cmd: "overview"})
	if !say(err == nil, "The IDBeam service is running.", "The service is not running. Start it: sudo systemctl restart idbeam") {
		if why := lastFailure(); why != "" {
			fmt.Println("        It stopped because: " + why)
		} else {
			fmt.Println("        To see why it stopped: sudo journalctl -u idbeam -n 20")
		}
		return errors.New("fix this first, then run the check again")
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	if m.Overview == nil {
		return errors.New(m.Text)
	}
	o := m.Overview
	online := false
	for _, d := range o.Devices {
		online = online || d.Online
	}
	say(len(o.Devices) > 0, "A phone is paired with "+o.User+".", "No phone is paired. Run: sudo idbeam pair")
	if len(o.Devices) > 0 {
		say(online, "Your phone is connected.",
			fmt.Sprintf("Your phone is not connected. Use the same Wi-Fi or VPN, open IDBeam on it, and allow port %d in any firewall. See also: idbeam network", o.Config.Port))
	}
	say(o.Protected, "sudo asks your phone.", "sudo does not use IDBeam yet. Run: sudo idbeam enable")
	say(o.Paused == 0, "Requests are not paused.", "Requests are paused after a report. Run: sudo idbeam unblock")
	if out, err := exec.Command("sudo", "-n", "-k", "true").CombinedOutput(); err == nil {
		say(false, "", "Your account may use sudo without a password, so sudo never asks anyone. Look for NOPASSWD in: sudo -l")
	} else {
		_ = out
	}
	if _, err := os.Stat("/usr/bin/idbeam"); err != nil {
		say(false, "", "\"sudo idbeam\" may not be found. Run install.sh again.")
	}
	if o.Config.Bluetooth {
		say(o.BTProblem == "", "Bluetooth is ready.", "Bluetooth: "+o.BTProblem+".")
	}
	if o.Team != nil {
		say(o.Protected || len(o.Team.Rules) == 0, fmt.Sprintf("Team rules: version %d, %d for your account here.", o.Team.Version, len(o.Team.Rules)),
			"Team rules are set, but sudo does not use IDBeam, so they have no effect.")
		for _, r := range o.Team.Rules {
			if o.Team.Online[r.Approvers] == 0 {
				fmt.Printf("  note  Nobody in %s is connected, so rule %q cannot be approved right now.\n", r.Approvers, r.Name)
			}
		}
	}
	if o.Desktop {
		fmt.Println("  ok    Desktop password prompts ask your phone too.")
	} else {
		fmt.Println("  note  Desktop password prompts still use your password. To change that: sudo idbeam enable desktop")
	}
	if online && o.Paused == 0 {
		fmt.Println("\nSending a test request. Approve it on your phone.")
		t, err := dial(ctlReq{Cmd: "test"})
		if err != nil {
			return err
		}
		m, err := t.next()
		if err != nil {
			return err
		}
		say(m.OK, "Your phone answered.", "The test was not approved: "+m.Text+". Check that IDBeam may show notifications.")
	}
	if bad > 0 {
		return fmt.Errorf("%d thing(s) to fix", bad)
	}
	fmt.Println("\nEverything works.")
	return nil
}

func runOTP(args []string) error {
	name := strings.Join(args, " ")
	fmt.Fprintln(os.Stderr, "Choose the code on your phone.")
	k, err := dial(ctlReq{Cmd: "otp", Text: name})
	if err != nil {
		return err
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	if !m.OK {
		return errors.New(m.Text)
	}
	fmt.Println(m.Code)
	return nil
}
