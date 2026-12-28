// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	routine := [][]string{{"apt", "update"}}
	cases := map[string]string{
		"sudo apt update":                      tierRoutine,
		"sudo apt update -o X=1":               tierNormal,
		"sudo -u root apt update":              tierNormal,
		"sudo LD_PRELOAD=/tmp/x.so apt update": tierSensitive,
		"sudo /tmp/apt update":                 tierNormal,
		"sudo systemctl restart nginx":         tierNormal,
		"sudo -i":                              tierSensitive,
		"sudo -ns":                             tierSensitive,
		"sudo --shell":                         tierSensitive,
		"sudo bash":                            tierSensitive,
		"sudo -u bob /bin/bash -c id":          tierSensitive,
		"sudo -ubob rm -rf /x":                 tierSensitive,
		"sudo -- rm x":                         tierSensitive,
		"sudo vim /etc/pam.d/sudo":             tierSensitive,
		"sudoedit /etc/hosts":                  tierSensitive,
	}
	for c, want := range cases {
		if got := classify(strings.Fields(c), routine); got != want {
			t.Errorf("%q: got %s, want %s", c, got, want)
		}
	}
	if classify([]string{"sudo", "apt update"}, routine) == tierRoutine {
		t.Error("one argument with a space must not match two arguments")
	}
}

func TestDisplayCannotBeDisguised(t *testing.T) {
	for _, bad := range []string{"a\nb", "a\x1b[2Kb", "a\u202eb", "\u0430pt", "a b"} {
		got := display([]string{"sudo", bad})
		for _, r := range got {
			if r < 32 || r > 126 {
				t.Errorf("unsafe character in %q", got)
			}
		}
		if got == "sudo "+bad {
			t.Errorf("%q was not quoted", bad)
		}
	}
}

func TestPamEditRoundTrip(t *testing.T) {
	orig := "#%PAM-1.0\nsession required pam_limits.so\n@include common-auth\n@include common-account\n"
	on, err := addBlock(orig)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := addBlock(on); again != on {
		t.Error("enabling twice changed the file again")
	}
	if strings.Index(on, "pam_exec") > strings.Index(on, "common-auth") {
		t.Error("our line must come before the password")
	}
	if stripBlock(on) != orig {
		t.Error("disable did not restore the original")
	}
	if _, err := addBlock("account required pam_permit.so\n"); err == nil {
		t.Error("expected an error without an auth line")
	}
}

func TestScriptMay(t *testing.T) {
	for c, want := range map[string]bool{
		"sudo modprobe v4l2loopback":                true,
		"sudo sh -c x":                              true,
		"sudo -u root udevadm trigger":              true,
		"sudo FOO=1 install -m644 a /etc/b":         true,
		"sudo tee /etc/modprobe.d/x.conf":           true,
		"sudo -i":                                   false,
		"sudo -s":                                   false,
		"sudo bash":                                 false,
		"sudo -u bob bash":                          false,
		"sudo su -":                                 false,
		"sudo visudo":                               false,
		"sudo idbeam disable":                       false,
		"sudo tee /etc/sudoers.d/x":                 false,
		"sudo sh -c echo>>/etc/pam.d/sudo":          false,
		"sudo sh -c cat>/root/.ssh/authorized_keys": false,
		"sudo": false,
	} {
		if got := scriptMay(strings.Fields(c)); got != want {
			t.Errorf("%q: got %v, want %v", c, got, want)
		}
	}
}
