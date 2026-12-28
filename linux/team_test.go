// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPolicy = `{"version":1,"name":"T","groups":{"admins":["@asha","carol"]},
"rules":[{"name":"prod","hosts":["web-*"],"users":["bob"],"commands":["systemctl stop *","rm *","reboot"],"approvers":"admins"}]}`

func TestRules(t *testing.T) {
	p, err := parsePolicy([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	for c, want := range map[string]bool{
		"sudo systemctl stop nginx":              true,
		"sudo systemctl --no-block stop nginx":   true,
		"sudo -u root /usr/bin/systemctl stop x": true,
		"sudo /tmp/systemctl status x":           true, // a copy could be anything
		"sudo systemctl status nginx":            false,
		"sudo rm /x":                             true,
		"sudo -n rm /x":                          true,
		"sudo reboot":                            true,
		"sudo ls /":                              false,
		"sudo -l":                                false,
		"sudo -v":                                false,
		"sudo -i":                                true,
		"sudo -s":                                true,
		"sudo --she":                             true,
		"sudo --login":                           true,
		"sudo -ns":                               true,
		"sudo -e /etc/hosts":                     true,
		"sudoedit /etc/hosts":                    true,
		"sudo LD_PRELOAD=/tmp/x ls":              true,
		"sudo A=1 -u root rm x":                  true,
		"sudo bash -c reboot":                    true,
		"sudo python3.13 x.py":                   true,
		"sudo env rm x":                          true,
		"sudo busybox rm x":                      true,
		"sudo idbeam team leave":                 true,
		"sudo cat /etc/sudoers":                  true,
		"sudo ./x":                               true,
		"sudo -R /x ls":                          true,
	} {
		if got := p.ruleFor("web-1", "bob", strings.Fields(c)) != nil; got != want {
			t.Errorf("%q: got %v, want %v", c, got, want)
		}
	}
	if p.ruleFor("laptop", "bob", []string{"sudo", "reboot"}) != nil || p.ruleFor("web-1", "eve", []string{"sudo", "reboot"}) != nil {
		t.Error("the rule applies to the wrong PC or account")
	}
}

func TestBadPoliciesAreRefused(t *testing.T) {
	for _, bad := range []string{
		`{}`, `{"version":0}`, `{"version":1} x`,
		`{"version":1,"rulez":[]}`,
		`{"version":1,"groups":{"a":[]}}`,
		`{"version":1,"rules":[{"name":"x","commands":["rm"],"approvers":"nobody"}]}`,
		`{"version":1,"groups":{"a":["b"]},"rules":[{"name":"x","commands":["r[m"],"approvers":"a"}]}`,
		`{"version":1,"groups":{"a":["b"]},"rules":[{"name":"x","commands":[],"approvers":"a"}]}`,
		`{"version":1,"allow_from":["10.0.0.0/99"]}`,
	} {
		if _, err := parsePolicy([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := parsePolicy([]byte(examplePolicy)); err != nil {
		t.Error("the example is not valid:", err)
	}
}

func TestSignedPolicy(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	trust := base64.StdEncoding.EncodeToString(pub)
	pack := func(k ed25519.PrivateKey, body, signed string) []byte {
		b, _ := json.Marshal(signedPolicy{base64.StdEncoding.EncodeToString([]byte(body)),
			base64.StdEncoding.EncodeToString(ed25519.Sign(k, []byte(signed)))})
		return b
	}
	if b, err := openPolicy(pack(priv, testPolicy, labelPolicy+testPolicy), trust); err != nil || string(b) != testPolicy {
		t.Error("a good signature was refused:", err)
	}
	for name, b := range map[string][]byte{
		"unsigned": []byte(testPolicy), "other key": pack(other, testPolicy, labelPolicy+testPolicy),
		"changed": pack(priv, testPolicy+" ", labelPolicy+testPolicy), "no label": pack(priv, testPolicy, testPolicy),
	} {
		if _, err := openPolicy(b, trust); err == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestNetworks(t *testing.T) {
	l, err := parseNetworks([]string{"10.8.0.0/24", "192.168.1.5", "fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	for a, want := range map[string]bool{"10.8.0.9": true, "10.8.1.9": false, "192.168.1.5": true, "192.168.1.6": false,
		"::ffff:10.8.0.9": true, "fd12::1": true, "2001:db8::1": false} {
		if got := fromAllowed(l, &net.TCPAddr{IP: net.ParseIP(a), Port: 9}); got != want {
			t.Errorf("%s: got %v", a, got)
		}
	}
	if !fromAllowed(nil, &net.TCPAddr{IP: net.ParseIP("1.2.3.4")}) {
		t.Error("an empty list must allow everyone")
	}
}

func TestAccessRule(t *testing.T) {
	until := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	s, err := accessRule("bob", until, nil)
	if err != nil || !strings.Contains(s, "bob ALL=(ALL:ALL) NOTAFTER=20300102030405Z PASSWD: ALL\n") {
		t.Error(s, err)
	}
	if _, err := accessRule("bob", until, [][]string{{"ls", "/x,ALL"}}); err == nil {
		t.Error("a comma would add a second command")
	}
	for _, u := range []string{"%wheel", "ALL,bob", "#0", "a b", "ALL"} {
		if _, err := accessRule(u, until, nil); err == nil {
			t.Error("accepted account name", u)
		}
	}
}

func TestLogShowsChanges(t *testing.T) {
	d := &Daemon{auditLog: filepath.Join(t.TempDir(), "log"), host: "pc", flush: make(chan struct{}, 1)}
	for _, r := range []string{"a", "b", "c", "d"} {
		d.audit("sudo", map[string]string{"result": r})
	}
	if n, err := verifyLog(d.auditLog); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	good, _ := os.ReadFile(d.auditLog)
	l := strings.SplitAfter(string(good), "\n")
	for name, bad := range map[string]string{"changed": strings.Replace(string(good), `"b"`, `"x"`, 1), "removed": l[0] + l[2] + l[3],
		"added": l[0] + "{\"event\":\"x\"}\n" + l[1] + l[2] + l[3]} {
		os.WriteFile(d.auditLog, []byte(bad), 0o600)
		if _, err := verifyLog(d.auditLog); err == nil {
			t.Error("not noticed:", name)
		}
	}
	// The chain goes on after a restart.
	os.WriteFile(d.auditLog, good, 0o600)
	again := &Daemon{auditLog: d.auditLog, host: "pc", flush: make(chan struct{}, 1)}
	again.audit("sudo", map[string]string{"result": "e"})
	if n, err := verifyLog(d.auditLog); n != 5 || err != nil {
		t.Error(n, err)
	}
}

func TestReasonCannotImitatePayload(t *testing.T) {
	if teamMessage("12", "a\n{}", "{}") == teamMessage("12", "a", "{}\n{}") {
		t.Error("two different approvals have the same bytes")
	}
}
