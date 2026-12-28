// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Team features: commands that need a second person, who may approve them, and
// one signed set of rules for many PCs.
//
// The rules are checked twice. The daemon asks both people. The gate, a separate
// PAM step that reads the rules from disk itself, refuses the password, and it
// does so even when the daemon is not running.

const labelPolicy = "IDBEAM-POLICY-v1\n"

// Policy is the same for every PC of a team.
type Policy struct {
	Version       int                 `json:"version"` // must grow with every change
	Name          string              `json:"name"`
	Groups        map[string][]string `json:"groups"` // group to people: "@name" is an approver, "name" a local account
	Rules         []Rule              `json:"rules"`
	SecondTimeout int                 `json:"second_timeout_seconds,omitempty"`
	MaxAccess     int                 `json:"max_access_minutes,omitempty"`
	AllowFrom     []string            `json:"allow_from,omitempty"` // replaces the PC's own setting
	Revoked       []string            `json:"revoked,omitempty"`    // people ("@name", "name") or phone key IDs
}

type Rule struct {
	Name      string   `json:"name"`
	Hosts     []string `json:"hosts,omitempty"`
	Users     []string `json:"users,omitempty"`
	Commands  []string `json:"commands"`
	Approvers string   `json:"approvers"`
}

var groupName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
var approverName = regexp.MustCompile(`^@[a-z0-9][a-z0-9._-]{0,31}$`)

func parsePolicy(b []byte) (*Policy, error) {
	p := &Policy{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a misspelled key must not silently weaken a rule
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("the policy is not valid: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the policy has extra text at the end")
	}
	if p.Version < 1 {
		return nil, errors.New("the policy needs a version of 1 or more")
	}
	if p.SecondTimeout == 0 {
		p.SecondTimeout = 120
	}
	if p.SecondTimeout < 15 || p.SecondTimeout > 300 {
		return nil, errors.New("second_timeout_seconds must be between 15 and 300")
	}
	if p.MaxAccess == 0 {
		p.MaxAccess = 480
	}
	if p.MaxAccess < 1 || p.MaxAccess > 7*24*60 {
		return nil, errors.New("max_access_minutes must be between 1 and 10080")
	}
	for g, who := range p.Groups {
		if !groupName.MatchString(g) {
			return nil, fmt.Errorf("group %q: use a-z, 0-9, - and _", g)
		}
		if len(who) == 0 {
			return nil, fmt.Errorf("group %q is empty", g)
		}
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Name == "" {
			return nil, fmt.Errorf("rule %d needs a name", i+1)
		}
		if len(r.Commands) == 0 {
			return nil, fmt.Errorf("rule %q has no commands", r.Name)
		}
		if _, ok := p.Groups[r.Approvers]; !ok {
			return nil, fmt.Errorf("rule %q: there is no group %q", r.Name, r.Approvers)
		}
		if len(r.Hosts) == 0 {
			r.Hosts = []string{"*"}
		}
		if len(r.Users) == 0 {
			r.Users = []string{"*"}
		}
		for _, l := range [][]string{r.Hosts, r.Users, r.Commands} {
			for _, v := range l {
				if strings.TrimSpace(v) == "" {
					return nil, fmt.Errorf("rule %q has an empty entry", r.Name)
				}
				for _, w := range strings.Fields(v) {
					if _, err := path.Match(w, ""); err != nil {
						return nil, fmt.Errorf("rule %q: bad pattern %q", r.Name, v)
					}
				}
			}
		}
	}
	if _, err := parseNetworks(p.AllowFrom); err != nil {
		return nil, err
	}
	return p, nil
}

func policyPath() string    { return filepath.Join(stateDir, "policy.json") }
func emergencyPath() string { return filepath.Join(stateDir, "emergency.json") }

// readPolicy returns nil without an error when there is no policy.
func readPolicy() (*Policy, error) {
	b, err := os.ReadFile(policyPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parsePolicy(b)
}

func anyMatch(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

// Programs that can run or change anything, so a rule would mean nothing if its
// users could start them alone. No list like this is complete: the real limit is
// what sudoers lets someone run.
var escapes = set("sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "busybox", "su", "sudo", "doas", "visudo", "sudoedit",
	"passwd", "chpasswd", "useradd", "usermod", "gpasswd", "groupmod", "adduser", "python", "perl", "ruby", "node", "php", "lua",
	"env", "nsenter", "unshare", "chroot", "insmod", "modprobe", "idbeam", "tee", "crontab", "at", "batch", "systemd-run", "find",
	"awk", "gawk", "mawk", "sed", "vim", "vi", "nvim", "nano", "emacs", "ed", "less", "more", "man", "xargs", "nice", "ionice",
	"timeout", "nohup", "setsid", "strace", "ltrace", "gdb", "script", "watch", "docker", "podman", "ssh", "rsync", "cp", "mv",
	"install", "ln", "dd", "dpkg", "rpm", "snap", "flatpak", "pip", "npm", "gem", "make", "git", "tar", "zip", "expect", "socat",
	"nc", "runuser", "setpriv", "capsh", "mount", "pkexec", "machinectl", "chown", "chmod", "setfacl", "debugfs", "openssl", "curl", "wget")

var systemDirs = set("/bin", "/sbin", "/usr/bin", "/usr/sbin")

// escapesRules reports whether a command could be used to get around a rule.
func escapesRules(c sudoArgs) bool {
	if c.shell || c.edit || c.env || c.chroot || c.unknown {
		return true
	}
	if len(c.cmd) == 0 {
		return false // sudo -l, -v and the like run nothing
	}
	prog := c.cmd[0]
	if strings.Contains(prog, "/") && !systemDirs[filepath.Dir(filepath.Clean(prog))] {
		return true // could be a copy of anything
	}
	base := filepath.Base(prog)
	if escapes[base] || escapes[strings.TrimRight(base, "0123456789.")] {
		return true
	}
	joined := strings.Join(c.cmd, " ")
	for _, p := range sensitivePaths {
		if strings.Contains(joined, p) {
			return true
		}
	}
	return false
}

// matchCommand is generous on purpose: the program is compared by name, wherever
// it is, and the other words must appear in this order with anything in between.
// So "systemctl stop *" also catches "systemctl --no-block stop nginx".
func matchCommand(pattern string, cmd []string) bool {
	words := strings.Fields(pattern)
	if len(words) == 0 || len(cmd) == 0 {
		return false
	}
	if ok, _ := path.Match(path.Base(words[0]), filepath.Base(cmd[0])); !ok {
		return false
	}
	args := cmd[1:]
	for _, w := range words[1:] {
		if w == "*" {
			continue
		}
		hit := false
		for len(args) > 0 && !hit {
			hit, _ = path.Match(w, args[0])
			args = args[1:]
		}
		if !hit {
			return false
		}
	}
	return true
}

// ruleFor finds the rule that makes a command need a second person, or nil.
func (p *Policy) ruleFor(host, user string, argv []string) *Rule {
	if p == nil {
		return nil
	}
	c := parseSudo(argv)
	var first *Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		if !anyMatch(r.Hosts, host) || !anyMatch(r.Users, user) {
			continue
		}
		for _, pat := range r.Commands {
			if matchCommand(pat, c.cmd) {
				return r
			}
		}
		if first == nil {
			first = r
		}
	}
	if first != nil && escapesRules(c) {
		return first
	}
	return nil
}

/* ---------- emergency code ---------- */

type emergency struct {
	Codes []string             `json:"codes"` // SHA-256 of each unused code
	Open  map[string]time.Time `json:"open"`  // account to the end of its emergency access
}

const emergencyFor = 15 * time.Minute

func readEmergency() emergency {
	e := emergency{Open: map[string]time.Time{}}
	if b, err := os.ReadFile(emergencyPath()); err == nil {
		json.Unmarshal(b, &e)
	}
	return e
}

func (e emergency) save() error {
	for u, t := range e.Open {
		if time.Now().After(t) {
			delete(e.Open, u)
		}
	}
	b, _ := json.Marshal(e)
	return writeAtomic(emergencyPath(), b, 0o600)
}

func emergencyOpen(user string) bool { return time.Now().Before(readEmergency().Open[user]) }

func hashCode(code string) string {
	c := strings.ToUpper(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, code))
	h := sha256.Sum256([]byte(c))
	return hex.EncodeToString(h[:])
}

func (d *Daemon) newEmergency() (string, error) {
	b := make([]byte, 15) // 120 bits: too many to guess, so a plain hash is enough
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	raw := base32.StdEncoding.EncodeToString(b)
	d.teamMu.Lock()
	defer d.teamMu.Unlock()
	e := readEmergency()
	if len(e.Codes) >= 5 {
		return "", errors.New("there are already 5 unused codes. Clear them first: sudo idbeam team emergency --clear")
	}
	e.Codes = append(e.Codes, hashCode(raw))
	var parts []string
	for i := 0; i < len(raw); i += 4 {
		parts = append(parts, raw[i:i+4])
	}
	return strings.Join(parts, "-"), e.save()
}

func (d *Daemon) useEmergency(user, code, reason string) error {
	want := hashCode(code)
	d.teamMu.Lock()
	e := readEmergency()
	hit := -1
	for i, h := range e.Codes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			hit = i
		}
	}
	if hit < 0 {
		d.teamMu.Unlock()
		time.Sleep(2 * time.Second)
		d.audit("emergency", map[string]string{"user": user, "reason": reason, "result": "wrong code"})
		d.alertAll(user + " tried a wrong emergency code on " + d.host + ".")
		return errors.New("that code is not valid")
	}
	e.Codes = append(e.Codes[:hit], e.Codes[hit+1:]...)
	e.Open[user] = time.Now().Add(emergencyFor)
	err := e.save()
	d.teamMu.Unlock()
	d.audit("emergency", map[string]string{"user": user, "reason": reason, "result": "opened for 15 minutes"})
	d.alertAll("EMERGENCY ACCESS: " + user + " may use sudo alone on " + d.host + " for 15 minutes. Reason: " + reason)
	return err
}

/* ---------- the gate ---------- */

// runGate is the PAM step between the phone and the password. Exit code 1 ends
// the attempt. It decides from files that only root can change, and refuses
// whenever it cannot tell.
func runGate() int {
	if os.Getenv("PAM_TYPE") != "auth" {
		return 0
	}
	p, err := readPolicy()
	if err != nil {
		fmt.Println("IDBeam: the team rules cannot be read, so sudo is refused.")
		return 1
	}
	if p == nil {
		return 0
	}
	user := os.Getenv("PAM_RUSER") // who runs sudo, also when it asks for another account's password
	if user == "" {
		user = os.Getenv("PAM_USER")
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", os.Getppid()))
	argv := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	if err != nil || len(raw) == 0 {
		argv = []string{"sudo", "-s"} // unknown, so assume the worst
	}
	host, _ := os.Hostname()
	r := p.ruleFor(printable(host), user, argv)
	if r == nil || emergencyOpen(user) {
		return 0
	}
	if k, err := dial(ctlReq{Cmd: "status"}); err != nil {
		fmt.Printf("IDBeam: this needs a second person (rule %q), and the IDBeam service is not running.\n", r.Name)
	} else {
		k.c.Close()
	}
	return 1
}

/* ---------- two people ---------- */

func (d *Daemon) policyNow() *Policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.policy
}

func keyID(dev Device) string {
	h := sha256.Sum256([]byte(dev.ApproveKey))
	return hex.EncodeToString(h[:6])
}

// isApprover marks a phone that was paired only to approve for others.
func isApprover(user string) bool { return strings.HasPrefix(user, "@") }

// mayBeSecond is the heart of two-person approval: a member of the group, and
// neither the same account nor the same phone as the person who asks.
func (d *Daemon) mayBeSecond(dev Device, group []string, asker string) bool {
	if dev.User == asker || dev.User == "@"+asker || !set(group...)[dev.User] {
		return false
	}
	for _, own := range d.store.forUser(asker) {
		if own.ApproveKey == dev.ApproveKey || own.TransportKey == dev.TransportKey {
			return false
		}
	}
	return true
}

func (d *Daemon) twoPeople(rule *Rule, p *Policy, req Request, gone <-chan struct{}, send func(ctlResp)) (bool, string, map[string]string) {
	who := map[string]string{"rule": rule.Name}
	req.Rule, req.Tier, req.Match, req.Watch, req.Timed, req.Script = rule.Name, tierSensitive, true, false, false, ""
	number := randomDigits(100, 2)
	v, err := d.ask(req, "", number, gone, func(waiting bool) {
		if waiting {
			send(ctlResp{Event: "queued", Rule: rule.Name})
		} else {
			send(ctlResp{Event: "asking", Number: number, Rule: rule.Name})
		}
	})
	who["device"], who["reason"] = v.by, v.reason
	if err != nil {
		return false, err.Error(), who
	}
	if !v.ok {
		return false, v.why, who
	}
	group := p.Groups[rule.Approvers]
	pick := func(dev Device) bool { return d.mayBeSecond(dev, group, req.User) }
	online := map[string]bool{}
	for _, s := range d.connected() {
		if pick(s.dev) {
			online[s.dev.User] = true
		}
	}
	if len(online) == 0 {
		d.chat(req.User + " needs a second approval on " + d.host + " (rule " + rule.Name + "), but nobody in " + rule.Approvers + " is connected.")
		return false, "nobody in the group " + rule.Approvers + " is connected", who
	}
	send(ctlResp{Event: "second", Rule: rule.Name, Text: fmt.Sprintf("%d connected in %s", len(online), rule.Approvers)})
	d.chat(req.User + " needs a second approval on " + d.host + " (rule " + rule.Name + "). Reason: " + v.reason)
	second := req
	second.Kind, second.Match, second.First, second.Reason = "second", false, v.by, v.reason
	v2, err := d.askSome(second, askOpts{pick: pick, queue: "second " + req.User, seen: 25 * time.Second, ttl: p.SecondTimeout, cancel: gone})
	who["second"], who["second_device"] = v2.user, v2.by
	if err != nil {
		return false, "no second person: " + err.Error(), who
	}
	if !v2.ok {
		d.chat("Refused: " + req.User + " on " + d.host + " (rule " + rule.Name + "), by " + v2.user + ".")
		return false, "the second person said no (" + v2.why + ")", who
	}
	// The rules or the group may have changed while people were deciding.
	now := d.policyNow()
	if now == nil || now.Version != p.Version {
		return false, "the team rules changed meanwhile, so please try again", who
	}
	d.chat("Approved: " + req.User + " on " + d.host + " (rule " + rule.Name + "), by " + v2.user + ".")
	return true, "approved by two people", who
}

/* ---------- where the rules come from ---------- */

// Team holds what must stay secret or belongs to root alone, so it is kept apart
// from the settings that every account may read.
type Team struct {
	Trust     string `json:"trust,omitempty"`      // Ed25519 public key that signs policies
	PolicyURL string `json:"policy_url,omitempty"` // looked at every 15 minutes
	LogURL    string `json:"log_url,omitempty"`    // https://... or syslog+tls://host:port
	LogToken  string `json:"log_token,omitempty"`
	Chat      string `json:"chat_webhook,omitempty"`
}

var teamPath = "/etc/idbeam/team.json"

func readTeam() (Team, error) {
	var t Team
	b, err := os.ReadFile(teamPath)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	return t, json.Unmarshal(b, &t)
}

type signedPolicy struct {
	Policy string `json:"policy"` // base64 of the exact policy file
	Sig    string `json:"sig"`
}

// openPolicy checks who signed a policy. Without a trusted key a plain file is
// accepted, because only root can hand one over.
func openPolicy(b []byte, trust string) ([]byte, error) {
	var s signedPolicy
	signed := json.Unmarshal(b, &s) == nil && s.Policy != "" && s.Sig != ""
	if trust == "" {
		if signed {
			return nil, errors.New("this policy is signed. First say whose signature counts: sudo idbeam team trust KEY")
		}
		return b, nil
	}
	if !signed {
		return nil, errors.New("this PC accepts only signed policies")
	}
	key, err := base64.StdEncoding.DecodeString(trust)
	body, err2 := base64.StdEncoding.DecodeString(s.Policy)
	sig, err3 := base64.StdEncoding.DecodeString(s.Sig)
	if err != nil || err2 != nil || err3 != nil || len(key) != ed25519.PublicKeySize ||
		!ed25519.Verify(key, append([]byte(labelPolicy), body...), sig) {
		return nil, errors.New("the policy's signature is not valid")
	}
	return body, nil
}

// applyPolicy puts a policy into force. An older one is refused, so that nobody
// can bring back rules or people that were removed.
func (d *Daemon) applyPolicy(b []byte, by string) (string, error) {
	d.teamMu.Lock()
	defer d.teamMu.Unlock()
	t, err := readTeam()
	if err != nil {
		return "", err
	}
	body, err := openPolicy(b, t.Trust)
	if err != nil {
		return "", err
	}
	p, err := parsePolicy(body)
	if err != nil {
		return "", err
	}
	if old, err := os.ReadFile(policyPath()); err == nil {
		if bytes.Equal(old, body) {
			return "This policy is already active.", nil
		}
		if o, err := parsePolicy(old); err == nil && p.Version <= o.Version {
			return "", fmt.Errorf("version %d is already active. Raise the version number", o.Version)
		}
	}
	if err := writeAtomic(policyPath(), body, 0o600); err != nil {
		return "", err
	}
	d.mu.Lock()
	d.policy = p
	d.mu.Unlock()
	gone := d.enforceRevoked()
	d.pushNetwork()
	d.lookAgain()
	d.audit("policy", map[string]string{"command": fmt.Sprintf("%s, version %d", p.Name, p.Version), "device": by, "result": "active"})
	d.chat(fmt.Sprintf("New team rules are active on %s: version %d.", d.host, p.Version))
	text := fmt.Sprintf("Version %d is active: %d rule(s), %d group(s).", p.Version, len(p.Rules), len(p.Groups))
	if gone > 0 {
		text += fmt.Sprintf(" Removed %d phone(s).", gone)
	}
	return text, nil
}

func (p *Policy) revokes(dev Device) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Revoked {
		if r == dev.User || strings.EqualFold(r, keyID(dev)) {
			return true
		}
	}
	return false
}

// enforceRevoked removes the phones of people who left.
func (d *Daemon) enforceRevoked() int {
	p, n := d.policyNow(), 0
	for _, dev := range d.store.list() {
		if p.revokes(dev) && d.drop(dev, "removed by the team policy") == nil {
			n++
		}
	}
	return n
}

// drop removes one phone and cuts its connections.
func (d *Daemon) drop(dev Device, why string) error {
	err := d.store.remove(dev.ID)
	d.dropGrants(dev.User)
	d.mu.Lock()
	for _, s := range []*session{d.sessions[dev.ID], d.presence[dev.ID]} {
		if s != nil {
			s.conn.Close()
		}
	}
	d.mu.Unlock()
	if err != nil {
		why = err.Error()
	}
	d.audit("revoke", map[string]string{"user": dev.User, "device": dev.Name, "result": why})
	return err
}

// followPolicy fetches the team's policy from time to time.
func (d *Daemon) followPolicy() {
	last := ""
	for {
		if t, err := readTeam(); err == nil && t.PolicyURL != "" && t.Trust != "" {
			b, err := d.outbound(outJob{Kind: "get", URL: t.PolicyURL})
			if err == nil {
				_, err = d.applyPolicy(b, "policy address")
			}
			if msg := errText(err); msg != last {
				last = msg
				if err != nil {
					d.audit("policy", map[string]string{"command": "fetch", "result": msg})
				}
			}
		}
		select {
		case <-time.After(15 * time.Minute):
		case <-d.refetch:
		}
	}
}

// loadTeam picks up changed team settings.
func (d *Daemon) loadTeam() {
	t, err := readTeam()
	d.logging.Store(err == nil && t.LogURL != "")
	select {
	case d.refetch <- struct{}{}:
	default:
	}
}

/* ---------- command line ---------- */

const teamUsage = `Team rules, for companies

  sudo idbeam team status                 what is active on this PC
  idbeam team example                     print a policy to start from
  idbeam team test FILE USER -- COMMAND   would this need a second person?
  sudo idbeam team apply FILE             use this policy
  sudo idbeam team set KEY                policy_url, log_url, log_token, chat_webhook
                                          (asks for the value, so it stays out of logs)
  sudo idbeam team unset KEY
  sudo idbeam team emergency [--clear]    make a one-time emergency code
  sudo idbeam team leave                  remove the rules and team settings

Signed policies, one for many PCs
  idbeam team keygen FILE                 make a signing key (keep it offline)
  idbeam team sign KEYFILE FILE           sign a policy, printed to the screen
  sudo idbeam team trust PUBLICKEY        accept only policies signed by this key

Approvers
  sudo idbeam pair --approver NAME        pair a colleague's phone, only to approve
`

const examplePolicy = `{
  "version": 1,
  "name": "Example team",
  "groups": {
    "admins": ["@asha", "@ben", "carol"]
  },
  "rules": [
    {
      "name": "production",
      "hosts": ["web-*", "db-*"],
      "users": ["*"],
      "commands": ["systemctl stop *", "systemctl restart *", "rm *", "reboot", "shutdown *"],
      "approvers": "admins"
    }
  ],
  "second_timeout_seconds": 120,
  "max_access_minutes": 480,
  "allow_from": ["10.8.0.0/24"],
  "revoked": []
}
`

func runTeam(args []string) error {
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	need := func(n int, hint string) error {
		if len(args) != n {
			return errors.New("use: " + hint)
		}
		return nil
	}
	root := func() error {
		if os.Geteuid() != 0 {
			return errors.New("run this with sudo")
		}
		return nil
	}
	switch cmd {
	case "example":
		fmt.Print(examplePolicy)
		return nil
	case "test":
		if len(args) < 4 || args[2] != "--" {
			return errors.New("use: idbeam team test FILE USER -- COMMAND")
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		p, err := parsePolicy(b)
		if err != nil {
			return err
		}
		host, _ := os.Hostname()
		if r := p.ruleFor(printable(host), args[1], append([]string{"sudo"}, args[3:]...)); r != nil {
			fmt.Printf("Yes, on %s: rule %q, approved by the group %q.\n", host, r.Name, r.Approvers)
		} else {
			fmt.Printf("No, on %s one person is enough.\n", host)
		}
		return nil
	case "keygen":
		if err := need(1, "idbeam team keygen FILE"); err != nil {
			return err
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(args[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed())); err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		fmt.Printf("Private key: %s\nKeep it offline. Whoever has it decides the rules on every PC.\n\nOn each PC run:\n  sudo idbeam team trust %s\n",
			args[0], base64.StdEncoding.EncodeToString(pub))
		return nil
	case "sign":
		if err := need(2, "idbeam team sign KEYFILE FILE"); err != nil {
			return err
		}
		kb, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return errors.New("that is not a signing key")
		}
		b, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		if _, err := parsePolicy(b); err != nil {
			return err
		}
		sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), append([]byte(labelPolicy), b...))
		return json.NewEncoder(os.Stdout).Encode(signedPolicy{base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(sig)})
	case "status", "apply", "set", "unset", "trust", "emergency", "leave":
		if err := root(); err != nil {
			return err
		}
	default:
		fmt.Print(teamUsage)
		return nil
	}

	switch cmd {
	case "status":
		k, err := dial(ctlReq{Cmd: "team"})
		if err != nil {
			return err
		}
		m, err := k.next()
		if err != nil {
			return err
		}
		fmt.Println(m.Text)
		return nil
	case "apply":
		if err := need(1, "sudo idbeam team apply FILE"); err != nil {
			return err
		}
		b, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		k, err := dial(ctlReq{Cmd: "policy", Data: base64.StdEncoding.EncodeToString(b)})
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
		fmt.Println(m.Text)
		if !usesIDBeam("sudo") {
			fmt.Println("sudo does not use IDBeam here yet, so the rules have no effect. Run: sudo idbeam enable")
		}
		return refreshPAM()
	case "emergency":
		if len(args) == 1 && args[0] == "--clear" {
			return simple(ctlReq{Cmd: "emergency-clear"}, "All unused emergency codes were cleared.")
		}
		k, err := dial(ctlReq{Cmd: "emergency-new"})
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
		fmt.Printf("\n    %s\n\nPrint this, seal it, and store it safely. It is not shown again.\n"+
			"It works once. In an emergency, run without sudo: idbeam emergency\nEveryone connected is told when it is used.\n", m.Code)
		return nil
	case "leave":
		os.Remove(teamPath)
		if err := simple(ctlReq{Cmd: "team-leave"}, "The team rules and settings were removed."); err != nil {
			return err
		}
		return refreshPAM()
	}

	t, err := readTeam()
	if err != nil {
		return err
	}
	if cmd == "trust" {
		if err := need(1, "sudo idbeam team trust PUBLICKEY"); err != nil {
			return err
		}
		if k, err := base64.StdEncoding.DecodeString(args[0]); err != nil || len(k) != ed25519.PublicKeySize {
			return errors.New("that is not a public key from: idbeam team keygen")
		}
		t.Trust = args[0]
	} else {
		if err := need(1, "sudo idbeam team "+cmd+" KEY"); err != nil {
			return err
		}
		value := ""
		if cmd == "set" {
			fmt.Fprint(os.Stderr, "Paste the value: ")
			value, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			value = strings.TrimSpace(value)
			if value == "" {
				return errors.New("nothing was entered")
			}
		}
		switch args[0] {
		case "policy_url":
			if value != "" && t.Trust == "" {
				return errors.New("first say whose signature counts: sudo idbeam team trust KEY")
			}
			err, t.PolicyURL = checkURL(value, false), value
		case "log_url":
			err, t.LogURL = checkURL(value, true), value
		case "log_token":
			t.LogToken = value
		case "chat_webhook":
			err, t.Chat = checkURL(value, false), value
		default:
			err = errors.New("settings: policy_url, log_url, log_token, chat_webhook")
		}
		if err != nil {
			return err
		}
	}
	b, _ := json.MarshalIndent(t, "", "  ")
	if err := os.MkdirAll(filepath.Dir(teamPath), 0o755); err != nil {
		return err
	}
	if err := writeAtomic(teamPath, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := refreshPAM(); err != nil {
		return err
	}
	return simple(ctlReq{Cmd: "reload"}, "Saved.")
}

func runEmergency() error {
	in := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, "This lets you use sudo alone for 15 minutes. Everyone is told.\nReason: ")
	reason, _ := in.ReadString('\n')
	if len(strings.TrimSpace(reason)) < 5 {
		return errors.New("give a short reason")
	}
	fmt.Fprint(os.Stderr, "Emergency code: ")
	code, _ := in.ReadString('\n')
	return simple(ctlReq{Cmd: "emergency", Code: strings.TrimSpace(code), Text: strings.TrimSpace(reason)},
		"Open for 15 minutes. sudo still asks your own phone, or your password.")
}

// teamText describes the team side of this PC to root.
func (d *Daemon) teamText() string {
	p := d.policyNow()
	t, _ := readTeam()
	var b strings.Builder
	if p == nil {
		b.WriteString("No team rules are active.\n")
	} else {
		fmt.Fprintf(&b, "Policy: %s, version %d\n", p.Name, p.Version)
		for _, r := range p.Rules {
			on := ""
			if !anyMatch(r.Hosts, d.host) {
				on = " (not on this PC)"
			}
			fmt.Fprintf(&b, "  Rule %s: %s, approved by %s%s\n", r.Name, strings.Join(r.Commands, ", "), r.Approvers, on)
		}
		online := map[string]bool{}
		for _, s := range d.connected() {
			online[s.dev.User] = true
		}
		for g, l := range p.Groups {
			var who []string
			for _, u := range l {
				state := "no phone here"
				if len(d.store.forUser(u)) > 0 {
					state = "offline"
				}
				if online[u] {
					state = "connected"
				}
				who = append(who, u+" ("+state+")")
			}
			fmt.Fprintf(&b, "  Group %s: %s\n", g, strings.Join(who, ", "))
		}
	}
	yes := func(name, v string) {
		if v == "" {
			v = "not set"
		} else if name != "Signing key" {
			v = "set"
		}
		fmt.Fprintf(&b, "%s: %s\n", name, v)
	}
	yes("Signing key", t.Trust)
	yes("Policy address", t.PolicyURL)
	yes("Central log", t.LogURL)
	if t.LogURL != "" {
		fmt.Fprintf(&b, "  %s\n", d.outboxText())
	}
	yes("Chat messages", t.Chat)
	fmt.Fprintf(&b, "Unused emergency codes: %d\n", len(readEmergency().Codes))
	if p != nil && !usesIDBeam("sudo") {
		b.WriteString("WARNING: sudo does not use IDBeam on this PC, so no rule applies. Run: sudo idbeam enable\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func shortReason(s string) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > 200 {
		r = r[:200]
	}
	return plainText(string(r))
}

func minutesText(m int) string {
	if m%60 == 0 {
		return strconv.Itoa(m/60) + " h"
	}
	return strconv.Itoa(m) + " min"
}
