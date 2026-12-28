// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (d *Daemon) config() Config {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cfg
}

/* ---------- timed approvals ---------- */

// grant allows one exact command to run again for a few minutes, from the same
// terminal session and folder. Session is the shell's process ID and start
// time: terminal names like pts/0 are reused as soon as a window closes.
type grant struct {
	User, Command, Cwd, Session string
	Job                         string // set for a script: everything below this process
	Until                       time.Time
}

// timedOK is strict: the program must come from a system folder, so that its
// contents cannot be swapped by the user (or malware) while the timer runs.
func timedOK(argv []string, tier string) bool {
	if tier == tierSensitive || len(argv) < 2 || strings.HasPrefix(argv[1], "-") {
		return false
	}
	c := argv[1]
	if !strings.Contains(c, "/") {
		return true
	}
	switch filepath.Dir(filepath.Clean(c)) {
	case "/bin", "/sbin", "/usr/bin", "/usr/sbin":
		return true
	}
	return false
}

// procStat returns the fields after the name in /proc/PID/stat, so that index 0
// is the state, 1 the parent, 3 the session and 19 the start time.
func procStat(pid int) ([]string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 20 {
		return nil, errors.New("cannot read process details")
	}
	return f, nil
}

// terminalSession identifies the shell session a process belongs to, or "".
func terminalSession(pid int) string {
	f, err := procStat(pid)
	if err != nil {
		return ""
	}
	leader, err := strconv.Atoi(f[3])
	if err != nil || leader <= 0 {
		return ""
	}
	l, err := procStat(leader)
	if err != nil {
		return ""
	}
	return f[3] + ":" + l[19]
}

func (d *Daemon) addGrant(r Request, session string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.grants = append(d.grants, grant{User: r.User, Command: r.Command, Cwd: r.Cwd, Session: session, Until: time.Now().Add(timedFor)})
}

func (d *Daemon) granted(r Request, session string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now, hit := time.Now(), false
	keep := d.grants[:0]
	for _, g := range d.grants {
		if now.Before(g.Until) {
			keep = append(keep, g)
			hit = hit || g.Job == "" && g.User == r.User && g.Command == r.Command && g.Cwd == r.Cwd && g.Session == session
		}
	}
	d.grants = keep
	return hit
}

func (d *Daemon) dropGrants(user string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	keep := d.grants[:0]
	for _, g := range d.grants {
		if g.User != user {
			keep = append(keep, g)
		}
	}
	d.grants = keep
}

/* ---------- auto-lock ---------- */

func (d *Daemon) maybeAutoLock(dev Device) {
	if !d.config().AutoLock {
		return
	}
	time.Sleep(20 * time.Second) // a Wi-Fi hiccup is not a walk away
	d.mu.Lock()
	asleep := d.power != "awake"
	d.mu.Unlock()
	if _, still := d.store.get(dev.ID); !still || asleep || !d.config().AutoLock {
		return
	}
	d.mu.Lock()
	for _, s := range d.sessions {
		if s.dev.User == dev.User {
			d.mu.Unlock()
			return
		}
	}
	d.mu.Unlock()
	d.dropGrants(dev.User)
	err := d.loginSession(dev.User, "lock-session")
	d.audit("auto_lock", map[string]string{"user": dev.User, "device": dev.Name, "result": errText(err)})
}

/* ---------- alerts ---------- */

func (d *Daemon) alert(user, text string) {
	d.mu.Lock()
	var to []*session
	for _, s := range d.sessions {
		if s.dev.User == user {
			to = append(to, s)
		}
	}
	if len(to) == 0 && len(d.alerts[user]) < 20 {
		d.alerts[user] = append(d.alerts[user], text)
	}
	d.mu.Unlock()
	for _, s := range to {
		s.send(Msg{T: "alert", Text: text})
	}
}

func (d *Daemon) flushAlerts(s *session) {
	d.mu.Lock()
	l := d.alerts[s.dev.User]
	delete(d.alerts, s.dev.User)
	d.mu.Unlock()
	for _, t := range l {
		s.send(Msg{T: "alert", Text: t})
	}
}

/* ---------- what an ordinary user may ask the daemon ---------- */

type OverviewDevice struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	Watch  string    `json:"watch"`
	Online bool      `json:"online"`
	Near   bool      `json:"near"` // within Bluetooth range
	Via    string    `json:"via"`  // how requests reach it: network, bluetooth or nothing
	Added  time.Time `json:"added"`
}

type OverviewGrant struct {
	Command string `json:"command"`
	Script  bool   `json:"script"`
	Seconds int    `json:"seconds"`
}

// OverviewTeam shows people which rules apply to them.
type OverviewTeam struct {
	Name      string         `json:"name"`
	Version   int            `json:"version"`
	Rules     []Rule         `json:"rules"`
	Online    map[string]int `json:"online"` // group to people connected who may approve for this account
	Emergency bool           `json:"emergency"`
}

func (d *Daemon) overviewTeam(user string) *OverviewTeam {
	p := d.policyNow()
	if p == nil {
		return nil
	}
	t := &OverviewTeam{Name: p.Name, Version: p.Version, Rules: []Rule{}, Online: map[string]int{}, Emergency: emergencyOpen(user)}
	for _, r := range p.Rules {
		if anyMatch(r.Hosts, d.host) && anyMatch(r.Users, user) {
			t.Rules = append(t.Rules, r)
		}
	}
	l := d.connected()
	for g, who := range p.Groups {
		seen := map[string]bool{}
		for _, s := range l {
			if d.mayBeSecond(s.dev, who, user) {
				seen[s.dev.User] = true
			}
		}
		t.Online[g] = len(seen)
	}
	return t
}

type Overview struct {
	Version   string           `json:"version"`
	Host      string           `json:"host"`
	User      string           `json:"user"`
	Protected bool             `json:"protected"`
	Desktop   bool             `json:"desktop"` // polkit prompts too
	State     PCState          `json:"state"`
	BTProblem string           `json:"bluetooth_problem"`
	Paused    int              `json:"paused_seconds"`
	Devices   []OverviewDevice `json:"devices"`
	Grants    []OverviewGrant  `json:"grants"`
	Config    Config           `json:"config"`
	Decoys    []string         `json:"decoys"`
	Addresses []string         `json:"addresses"`
	AllowFrom []string         `json:"allow_from"`
	Team      *OverviewTeam    `json:"team,omitempty"`
}

func (d *Daemon) overview(user string) *Overview {
	o := &Overview{Version: version, Host: d.host, User: user, Config: d.config(), Decoys: listDecoys(),
		Devices: []OverviewDevice{}, Grants: []OverviewGrant{}}
	o.Protected, o.Desktop = usesIDBeam("sudo"), usesIDBeam("polkit-1")
	o.Team, o.Addresses, o.AllowFrom = d.overviewTeam(user), o.Config.addresses(), append([]string{}, d.allowFrom()...)
	devs := d.store.forUser(user)
	d.mu.Lock()
	defer d.mu.Unlock()
	o.State = d.states[user]
	if o.Config.Bluetooth {
		o.BTProblem = d.btProblem
	}
	for _, v := range devs {
		s, via := d.sessions[v.ID], ""
		if s != nil {
			via = "network"
			if s.bt {
				via = "bluetooth"
			}
		}
		o.Devices = append(o.Devices, OverviewDevice{v.ID, v.Name, v.WatchName, s != nil, d.near(user, v.ID), via, v.Added})
	}
	for _, g := range d.grants {
		if s := int(time.Until(g.Until).Seconds()); g.User == user && s > 0 {
			o.Grants = append(o.Grants, OverviewGrant{g.Command, g.Job != "", s})
		}
	}
	if s := int(time.Until(d.blocked[user]).Seconds()); s > 0 {
		o.Paused = s
	}
	return o
}

// history leaves out commands covered by a script approval, which would push
// everything else out. The log has them all, and a summary says how many ran.
func (d *Daemon) history(user string) []map[string]string {
	f, err := os.Open(d.auditLog)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 1<<20 {
		f.Seek(-1<<20, 2)
	}
	var out []map[string]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]string
		if json.Unmarshal(sc.Bytes(), &m) == nil && m["user"] == user && m["result"] != scriptAllowed {
			out = append(out, m)
		}
	}
	if len(out) > 200 {
		out = out[len(out)-200:]
	}
	return out
}

// controlUser handles commands that need no root. They only ever show or act on
// the caller's own account, which the kernel identifies.
func (d *Daemon) controlUser(c *net.UnixConn, in *bufio.Scanner, uid uint32, r ctlReq, send func(ctlResp)) bool {
	switch r.Cmd {
	case "overview", "history", "clear-grants", "ssh-sign", "ssh-keys", "ask", "tripped", "test", "otp", "emergency":
	default:
		return false
	}
	u, err := osuser.LookupId(strconv.Itoa(int(uid)))
	if err != nil {
		send(ctlResp{Event: "error", Text: "unknown account"})
		return true
	}
	user := u.Username
	waitGone := func() <-chan struct{} {
		gone := make(chan struct{})
		go func() { in.Scan(); close(gone) }()
		return gone
	}
	switch r.Cmd {
	case "overview":
		send(ctlResp{Event: "overview", OK: true, Overview: d.overview(user)})
	case "history":
		send(ctlResp{Event: "history", OK: true, History: d.history(user)})
	case "ssh-keys":
		var l []Device
		for _, v := range d.store.forUser(user) {
			l = append(l, Device{ID: v.ID, Name: v.Name, SSHKey: v.SSHKey})
		}
		send(ctlResp{Event: "ssh-keys", OK: true, Devices: l})
	case "clear-grants":
		d.dropGrants(user)
		d.lookAgain()
		send(ctlResp{Event: "done", OK: true})
	case "tripped":
		name := printable(r.Text)
		d.audit("decoy", map[string]string{"user": user, "command": name, "cwd": shorten(quoteArg(r.Cwd), 200), "result": "decoy was run"})
		d.alert(user, "Decoy command \""+name+"\" was run on "+d.host+". If that was not you, someone is exploring your account.")
		send(ctlResp{Event: "done", OK: true})
	case "emergency":
		err := d.useEmergency(user, r.Code, shortReason(r.Text))
		send(ctlResp{Event: "done", OK: err == nil, Text: errText(err)})
	case "ask":
		if r.Text == "" || len(r.Text) > maxCmdLength {
			send(ctlResp{Event: "result", Text: "the text is empty or too long"})
			return true
		}
		req := Request{Kind: "ask", User: user, Command: plainText(r.Text), Cwd: shorten(quoteArg(r.Cwd), 300),
			Note: printable(r.Title), Tier: tierNormal, Watch: true}
		v, err := d.ask(req, "", "", waitGone())
		why := v.why
		if err != nil {
			why = err.Error()
		}
		d.audit("ask", map[string]string{"user": user, "command": req.Command, "program": req.Note, "device": v.by, "result": why})
		// "answered" separates a real no from a phone that could not be reached.
		ev := "result"
		if err != nil {
			ev = "unavailable"
		}
		send(ctlResp{Event: ev, OK: err == nil && v.ok, Text: why})
	case "test":
		v, err := d.ask(Request{Kind: "test", User: user, Command: "Test request", Tier: tierRoutine, Watch: true}, "", "", waitGone())
		why := v.why
		if err != nil {
			why = err.Error()
		}
		d.audit("test", map[string]string{"user": user, "device": v.by, "result": why})
		send(ctlResp{Event: "result", OK: err == nil && v.ok, Text: why})
	case "otp":
		req := Request{Kind: "otp", User: user, Command: printable(r.Text), Tier: tierNormal}
		v, err := d.ask(req, "", "", waitGone())
		why := v.why
		if err != nil {
			why = err.Error()
		}
		// The code itself is never written to the log.
		d.audit("otp", map[string]string{"user": user, "command": req.Command, "device": v.by, "result": why})
		send(ctlResp{Event: "result", OK: err == nil && v.ok, Text: why, Code: v.code})
	case "ssh-sign":
		d.sshSign(user, r, waitGone(), send)
	}
	return true
}

// plainText keeps line breaks out and escapes everything unusual.
func plainText(s string) string {
	q := strconv.QuoteToASCII(s)
	q = q[1 : len(q)-1]
	return strings.ReplaceAll(q, `\"`, `"`)
}

func shorten(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func (d *Daemon) sshSign(user string, r ctlReq, gone <-chan struct{}, send func(ctlResp)) {
	refuse := func(t string) { send(ctlResp{Event: "result", Text: t}) }
	data, err := base64.StdEncoding.DecodeString(r.Data)
	if err != nil || len(data) > 16*1024 {
		refuse("the data to sign is too long")
		return
	}
	what, err := describeSSH(data)
	if err != nil {
		refuse(err.Error())
		return
	}
	var dev Device
	for _, v := range d.store.forUser(user) {
		if v.SSHKey == r.Key {
			dev = v
		}
	}
	if dev.ID == "" {
		refuse("no phone holds this key")
		return
	}
	req := Request{Kind: "ssh", User: user, Command: what, Note: shorten(plainText(r.Text), 200), Tier: tierNormal, Data: r.Data}
	v, err := d.ask(req, dev.ID, "", gone)
	why := v.why
	if err != nil {
		why = err.Error()
	}
	d.audit("ssh", map[string]string{"user": user, "command": what, "program": req.Note, "device": v.by, "result": why})
	send(ctlResp{Event: "result", OK: err == nil && v.ok, Text: why, Sig: v.sig})
}

/* ---------- decoy commands ---------- */

const decoyMark = "# IDBeam decoy"

var decoyDir = "/usr/local/bin"

func listDecoys() []string {
	out := []string{}
	es, _ := os.ReadDir(decoyDir)
	for _, e := range es {
		if e.Type().IsRegular() && isDecoy(filepath.Join(decoyDir, e.Name())) {
			out = append(out, e.Name())
		}
	}
	return out
}

func isDecoy(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 64)
	n, _ := f.Read(b)
	return bytes.Contains(b[:n], []byte(decoyMark))
}

func addDecoy(name string) error {
	if len(name) < 2 || len(name) > 40 {
		return errors.New("use a name of 2 to 40 characters")
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return errors.New("use only a-z, 0-9 and - in the name")
		}
	}
	for _, dir := range []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", decoyDir} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return errors.New("a command with that name already exists")
		}
	}
	return writeAtomic(filepath.Join(decoyDir, name),
		[]byte("#!/bin/sh\n"+decoyMark+"\nexec "+binPath+" tripped "+name+"\n"), 0o755)
}

func removeDecoy(name string) error {
	p := filepath.Join(decoyDir, filepath.Base(name))
	if !isDecoy(p) {
		return errors.New("that is not a decoy")
	}
	return os.Remove(p)
}
