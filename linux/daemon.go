// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	seenTimeout  = 4 * time.Second // phone must acknowledge this fast, or we fall back
	reportBlock  = 15 * time.Minute
	pingEvery    = 2 * time.Minute
	pingAutoLock = 30 * time.Second // notice sooner that the phone has gone
	timedFor     = 10 * time.Minute
	maxUnauthed  = 16
	maxCmdLength = 4096
)

type session struct {
	conn  net.Conn
	bt    bool // arrived over Bluetooth
	wmu   sync.Mutex
	dev   Device
	nonce string
}

func (s *session) send(m Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = s.conn.Write(append(b, '\n'))
	return err
}

type verdict struct {
	ok       bool
	why      string
	by       string
	decision string
	user     string // the account of the phone that answered
	reason   string // given by the first of two people
	sig      string // for ssh: the signature itself
	code     string // for otp: the code the user sent
}

type pending struct {
	req     Request
	payload string
	number  string
	to      map[string]bool // the devices that were asked, and may answer
	seen    chan struct{}
	once    sync.Once
	done    chan verdict // buffered, written once
}

type pairing struct {
	user    string
	claimed bool
	offer   chan pairOffer
}

type pairOffer struct {
	name, code string
	answer     chan bool // true once the typed code matched and the device is saved
	finish     func() (string, error)
}

type Daemon struct {
	store    *Store
	fp, host string
	auditLog string
	sudoExe  string
	loginctl string

	mu                   sync.Mutex
	cfg                  Config
	grants               []grant
	used                 map[string]int       // commands run per approved script
	passwords            map[string]time.Time // sudo processes whose user chose the password
	alerts               map[string][]string  // waiting for the phone to come online
	power                string               // awake | sleeping | off
	states               map[string]PCState   // last known, by account
	presence             map[string]*session  // Bluetooth links that only show a phone is near
	netIn                *json.Encoder        // settings for the network process
	btAddress, btProblem string
	recheck              chan struct{} // look at the lock state now
	sessions             map[string]*session
	pend                 map[string]*pending
	turns                map[string]chan struct{} // held by the request on screen, by account
	queued               map[string]int
	eventful             atomic.Bool              // the system bus reports changes
	prompts              map[string]desktopPrompt // open polkit questions, by cookie
	blocked              map[string]time.Time
	pairing              *pairing
	unauthed             chan struct{}
	policy               *Policy       // team rules in force
	teamMu               sync.Mutex    // held while team files change
	refetch              chan struct{} // look for a new policy now

	logMu      sync.Mutex
	logSeq     int
	logPrev    string
	logProblem string
	logging    atomic.Bool // a central log is set up
	flush      chan struct{}
}

func newDaemon(cfg Config, stateDir, auditLog string) (*Daemon, error) {
	st, err := openStore(stateDir)
	if err != nil {
		return nil, err
	}
	_, fp, err := hostIdentity(stateDir)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	exe, err := filepath.EvalSymlinks("/usr/bin/sudo")
	if err != nil {
		return nil, err
	}
	pol, err := readPolicy()
	if err != nil {
		return nil, fmt.Errorf("team rules: %w", err)
	}
	return &Daemon{cfg: cfg, store: st, fp: fp, used: map[string]int{}, passwords: map[string]time.Time{}, alerts: map[string][]string{}, power: "awake", states: map[string]PCState{}, recheck: make(chan struct{}, 1), presence: map[string]*session{}, host: printable(host), auditLog: auditLog,
		sudoExe: exe, loginctl: "/usr/bin/loginctl", sessions: map[string]*session{}, pend: map[string]*pending{},
		turns: map[string]chan struct{}{}, queued: map[string]int{}, prompts: map[string]desktopPrompt{}, blocked: map[string]time.Time{}, unauthed: make(chan struct{}, maxUnauthed), policy: pol, refetch: make(chan struct{}, 1), flush: make(chan struct{}, 1)}, nil
}

/* ---------- network side ---------- */

func (d *Daemon) handleDevice(c net.Conn, bt bool) {
	var once sync.Once
	release := func() { once.Do(func() { <-d.unauthed }) }
	defer release()
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	s := &session{conn: c, bt: bt, nonce: randomHex(32)}
	in := bufio.NewScanner(c)
	in.Buffer(make([]byte, 4096), maxFrame)
	next := func() (Msg, bool) {
		var m Msg
		return m, in.Scan() && json.Unmarshal(in.Bytes(), &m) == nil
	}
	if s.send(Msg{T: "hello", V: protocolVersion, Host: d.host, FP: d.fp, Nonce: s.nonce}) != nil {
		return
	}
	first, ok := next()
	if !ok {
		return
	}
	if first.T == "pair_commit" {
		d.handlePair(s, first, next)
		return
	}
	dev, found := d.store.get(first.Device)
	if first.T != "auth" || !found || !verify(dev.TransportKey, authMessage(d.fp, s.nonce), first.Sig) {
		s.send(Msg{T: "error", Text: "not_paired"})
		return
	}
	release()
	c.SetDeadline(time.Time{})
	s.dev = dev
	if first.Role == "presence" {
		if bt {
			d.keepPresence(s, next)
		}
		return
	}
	d.mu.Lock()
	// Checked again under the lock so a revoke cannot slip in between.
	if _, still := d.store.get(dev.ID); !still {
		d.mu.Unlock()
		return
	}
	if old := d.sessions[dev.ID]; old != nil {
		old.conn.Close()
	}
	d.sessions[dev.ID] = s
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		gone := d.sessions[dev.ID] == s
		if gone {
			delete(d.sessions, dev.ID)
		}
		d.mu.Unlock()
		if gone {
			if bt {
				go d.linkLost(dev)
			}
			d.maybeAutoLock(dev)
		}
	}()
	if s.send(Msg{T: "ready", User: dev.User, Watch: dev.WatchKey != ""}) != nil {
		return
	}
	// The PC does the pinging: an incoming packet wakes a dozing phone, while a
	// timer on the phone would not run.
	d.flushAlerts(s)
	d.sendState(s, true)
	every := pingEvery
	if d.config().AutoLock {
		every = pingAutoLock
	}
	stopPing := make(chan struct{})
	defer close(stopPing)
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if s.send(Msg{T: "ping"}) != nil {
					c.Close()
					return
				}
			case <-stopPing:
				return
			}
		}
	}()
	for {
		c.SetReadDeadline(time.Now().Add(3 * every))
		m, ok := next()
		if !ok {
			return
		}
		d.handleMsg(s, m)
	}
}

// keepPresence holds a second link whose only job is to break when the phone
// goes out of Bluetooth range. It carries no requests and accepts no commands.
func (d *Daemon) keepPresence(s *session, next func() (Msg, bool)) {
	id := s.dev.ID
	d.mu.Lock()
	if _, still := d.store.get(id); !still {
		d.mu.Unlock()
		return
	}
	if old := d.presence[id]; old != nil {
		old.conn.Close()
	}
	d.presence[id] = s
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		gone := d.presence[id] == s
		if gone {
			delete(d.presence, id)
		}
		d.mu.Unlock()
		if gone {
			go d.linkLost(s.dev)
		}
	}()
	if s.send(Msg{T: "ready", User: s.dev.User}) != nil {
		return
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(pingAutoLock)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if s.send(Msg{T: "ping"}) != nil {
					s.conn.Close()
					return
				}
			case <-stop:
				return
			}
		}
	}()
	for {
		s.conn.SetReadDeadline(time.Now().Add(3 * pingAutoLock))
		if _, ok := next(); !ok {
			return
		}
	}
}

func (d *Daemon) handleMsg(s *session, m Msg) {
	if isApprover(s.dev.User) && m.T == "action" {
		return // a colleague who approves for others has no say over the PC itself
	}
	switch m.T {
	case "seen":
		if p := d.lookup(m.ID, s.dev.ID); p != nil {
			p.once.Do(func() { close(p.seen) })
		}
	case "respond":
		d.respond(s, m)
	case "action":
		switch m.Kind {
		case "lock":
			err := d.loginSession(s.dev.User, "lock-session")
			d.audit("lock", map[string]string{"user": s.dev.User, "device": s.dev.Name, "result": errText(err)})
			s.send(Msg{T: "result", OK: err == nil, Kind: "lock", Text: errText(err)})
			d.lookAgain()
		case "end-grants":
			d.dropGrants(s.dev.User)
			d.lookAgain()
		case "sleep":
			d.audit("sleep", map[string]string{"user": s.dev.User, "device": s.dev.Name, "result": "ok"})
			s.send(Msg{T: "result", OK: true, Kind: "sleep", Text: "going to sleep"})
			go exec.Command("systemctl", "suspend").Run()
		case "unlock":
			go d.unlock(s)
		}
	case "enroll_watch":
		s.send(d.enrollWatch(s, m))
	case "unpair":
		// The phone's owner removed this PC there. It can only remove itself.
		err := d.store.remove(s.dev.ID)
		d.dropGrants(s.dev.User)
		d.audit("revoke", map[string]string{"user": s.dev.User, "device": s.dev.Name, "result": errText(err)})
		s.send(Msg{T: "result", OK: err == nil, Kind: "unpair", Text: errText(err)})
		d.mu.Lock()
		if p := d.presence[s.dev.ID]; p != nil {
			p.conn.Close()
		}
		d.mu.Unlock()
		s.conn.Close()
	case "remove_watch":
		err := d.store.setWatch(s.dev.ID, "", "")
		d.audit("watch_removed", map[string]string{"user": s.dev.User, "device": s.dev.Name})
		s.send(Msg{T: "result", OK: err == nil, Kind: "remove_watch", Text: errText(err)})
	}
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// enrollWatch accepts a watch key only when the phone's fingerprint-gated key signed it.
func (d *Daemon) enrollWatch(s *session, m Msg) Msg {
	fail := func(t string) Msg { return Msg{T: "result", Kind: "enroll_watch", Text: t} }
	dev, ok := d.store.get(s.dev.ID)
	if !ok || !verify(dev.ApproveKey, labelWatch+m.Payload, m.Sig) {
		return fail("bad signature")
	}
	var e WatchEnrollment
	if json.Unmarshal([]byte(m.Payload), &e) != nil || e.Host != d.fp || e.Nonce != s.nonce {
		return fail("stale or misdirected enrollment")
	}
	if _, err := parseKey(e.Key); err != nil {
		return fail("bad watch key")
	}
	if e.Key == dev.ApproveKey || e.Key == dev.TransportKey {
		return fail("the watch needs its own key")
	}
	if err := d.store.setWatch(dev.ID, e.Key, printable(e.Name)); err != nil {
		return fail(err.Error())
	}
	d.audit("watch_added", map[string]string{"user": dev.User, "device": dev.Name, "watch": printable(e.Name)})
	return Msg{T: "result", OK: true, Kind: "enroll_watch"}
}

/* ---------- approvals ---------- */

func (d *Daemon) lookup(id, device string) *pending {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.pend[id]; p != nil && p.to[device] {
		return p
	}
	return nil
}

// take removes a request so that it can be answered only once.
func (d *Daemon) take(id, device string) *pending {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pend[id]
	if p == nil || !p.to[device] {
		return nil
	}
	delete(d.pend, id)
	return p
}

func (d *Daemon) respond(s *session, m Msg) {
	p := d.take(m.ID, s.dev.ID)
	if p == nil {
		s.send(Msg{T: "result", ID: m.ID, Text: "This request has expired."})
		return
	}
	v := d.judge(s, m, p)
	v.user = s.dev.User
	p.done <- v
	s.send(Msg{T: "result", ID: m.ID, OK: v.ok, Text: v.why})
}

func (d *Daemon) judge(s *session, m Msg, p *pending) verdict {
	by := s.dev.Name
	switch m.Decision {
	case "deny":
		return verdict{why: "denied", by: by}
	case "report":
		d.mu.Lock()
		d.blocked[p.req.User] = time.Now().Add(reportBlock)
		d.mu.Unlock()
		d.dropGrants(p.req.User)
		return verdict{why: "reported as not me", by: by}
	case "approve":
		if p.req.Rule != "" && p.req.Kind == "sudo" {
			return verdict{why: "this needs a second person, so the phone app must be version 1.0 or newer", by: by}
		}
	case "approve-team":
		if p.req.Rule == "" || p.req.Kind != "sudo" || m.Signer == "watch" {
			return verdict{why: "this does not need a second person", by: by}
		}
	case "approve-script":
		if p.req.Script == "" || m.Signer == "watch" {
			return verdict{why: "this is not part of a script", by: by}
		}
	case "approve-10m":
		if !p.req.Timed || m.Signer == "watch" {
			return verdict{why: "this needs approving every time", by: by}
		}
	default:
		return verdict{why: "unknown decision", by: by}
	}
	dev, ok := d.store.get(s.dev.ID) // fresh copy: it may have been revoked
	if !ok {
		return verdict{why: "device was revoked", by: by}
	}
	if p.req.Kind == "ssh" {
		// The phone signs the SSH data itself, with a key used for nothing else.
		data, err := base64.StdEncoding.DecodeString(p.req.Data)
		if err != nil || m.Signer == "watch" || !verify(dev.SSHKey, string(data), m.Sig) {
			return verdict{why: "invalid signature", by: by}
		}
		return verdict{ok: true, why: "approved", by: by, sig: m.Sig}
	}
	if p.req.Kind == "otp" && !isCode(m.Match) {
		return verdict{why: "no code was sent", by: by}
	}
	key := dev.ApproveKey
	if m.Signer == "watch" {
		by = dev.WatchName + " (watch)"
		if !p.req.Watch {
			return verdict{why: "a watch may not approve this", by: by}
		}
		key = dev.WatchKey
	}
	signed := approveMessage(m.Decision, m.Match, p.payload)
	if m.Decision == "approve-team" {
		signed = teamMessage(m.Match, m.Reason, p.payload)
	}
	if key == "" || !verify(key, signed, m.Sig) {
		return verdict{why: "invalid signature", by: by}
	}
	if p.req.Kind == "otp" {
		// The signature covers the code, so it cannot be swapped on the way.
		return verdict{ok: true, why: "sent", by: by, code: m.Match}
	}
	want := ""
	if p.req.Match || m.Decision == "approve-script" {
		want = p.number // a whole script always needs the number
	}
	if subtle.ConstantTimeCompare([]byte(m.Match), []byte(want)) != 1 {
		return verdict{why: "wrong number", by: by}
	}
	if m.Decision == "approve-team" && len(strings.TrimSpace(m.Reason)) < 3 {
		return verdict{why: "no reason was given", by: by}
	}
	return verdict{ok: true, why: "approved", by: by, decision: m.Decision, reason: shortReason(m.Reason)}
}

// unnamedPrompt is shown when polkit's reason is not known.
const unnamedPrompt = "Administrator rights for a desktop program"

var (
	errNoDevice = errors.New("phone not connected")
	errUnpaired = errors.New("no phone paired")
	errPassword = errors.New("password chosen")
	errBusy     = errors.New("too many requests are waiting")
	errBlocked  = errors.New("approvals are paused because a request was reported")
	errSilent   = errors.New("phone did not respond")
	errTimeout  = errors.New("timed out")
	errCanceled = errors.New("cancelled")
)

// askOpts says whom to ask, and how patiently.
type askOpts struct {
	pick     func(Device) bool
	queue    string // requests with the same name wait for each other
	number   string
	seen     time.Duration // a phone must show the request within this time
	ttl      int
	cancel   <-chan struct{}
	progress func(waiting bool)
}

// reachable fails fast, before joining a queue that cannot end well.
func (d *Daemon) reachable(user string, pick func(Device) bool) error {
	d.mu.Lock()
	paused := time.Now().Before(d.blocked[user])
	d.mu.Unlock()
	if paused {
		return errBlocked
	}
	for _, s := range d.connected() {
		if pick(s.dev) {
			return nil
		}
	}
	return errNoDevice
}

// ask shows a request on the user's phones (or only the one with this ID) and waits for one signed answer.
func (d *Daemon) ask(r Request, only string, number string, cancel <-chan struct{}, progress ...func(waiting bool)) (verdict, error) {
	return d.askSome(r, askOpts{queue: r.User, number: number, seen: seenTimeout, ttl: d.config().Timeout, cancel: cancel,
		pick: func(v Device) bool { return v.User == r.User && (only == "" || only == v.ID) },
		progress: func(waiting bool) {
			for _, f := range progress {
				f(waiting)
			}
		}})
}

func (d *Daemon) askSome(r Request, o askOpts) (verdict, error) {
	tell := func(waiting bool) {
		if o.progress != nil {
			o.progress(waiting)
		}
	}
	if err := d.reachable(r.User, o.pick); err != nil {
		return verdict{}, err
	}
	release, err := d.takeTurn(o.queue, o.cancel, func() { tell(true) })
	if err != nil {
		return verdict{}, err
	}
	defer release()
	if r.skip != nil && r.skip() {
		return verdict{ok: true, why: scriptAllowed}, nil
	}
	r.V, r.ID, r.Host, r.Name, r.TTL = protocolVersion, randomHex(16), d.fp, d.host, o.ttl
	b, err := json.Marshal(r)
	if err != nil {
		return verdict{}, err
	}
	p := &pending{req: r, payload: string(b), number: o.number, to: map[string]bool{}, seen: make(chan struct{}), done: make(chan verdict, 1)}

	var to []*session
	for _, s := range d.connected() {
		if o.pick(s.dev) {
			to = append(to, s)
			p.to[s.dev.ID] = true
		}
	}
	if len(to) == 0 {
		return verdict{}, errNoDevice
	}
	d.mu.Lock()
	if time.Now().Before(d.blocked[r.User]) {
		d.mu.Unlock()
		return verdict{}, errBlocked
	}
	d.pend[r.ID] = p
	d.mu.Unlock()
	tell(false)
	defer func() {
		d.mu.Lock()
		delete(d.pend, r.ID)
		d.mu.Unlock()
		for _, s := range to {
			s.send(Msg{T: "cancel", ID: r.ID})
		}
	}()

	for _, s := range to {
		go s.send(Msg{T: "request", ID: r.ID, Payload: p.payload})
	}
	seen := time.After(o.seen)
	expire := time.After(time.Duration(r.TTL) * time.Second)
	cancel := o.cancel
	acked := p.seen
	for {
		select {
		case v := <-p.done:
			return v, nil
		case <-acked:
			acked, seen = nil, nil
		case <-seen:
			return verdict{}, errSilent
		case <-expire:
			return verdict{}, errTimeout
		case <-cancel:
			return verdict{}, errCanceled
		}
	}
}

func (d *Daemon) unlock(s *session) {
	v, err := d.ask(Request{Kind: "unlock", User: s.dev.User, Command: "Unlock the screen",
		Tier: tierRoutine, Watch: true}, s.dev.ID, "", nil)
	if err == nil && v.ok {
		err = d.loginSession(s.dev.User, "unlock-session")
		d.lookAgain()
	}
	why := v.why
	if err != nil {
		why = err.Error()
	}
	d.audit("unlock", map[string]string{"user": s.dev.User, "device": v.by, "result": why})
	if err != nil {
		s.send(Msg{T: "result", Kind: "unlock", Text: err.Error()})
	}
}

// loginSession locks or unlocks every graphical session of one user.
func (d *Daemon) loginSession(user, verb string) error {
	n := 0
	for _, g := range d.desktops(user) {
		if exec.Command(d.loginctl, verb, g.id).Run() == nil {
			n++
		}
	}
	if n == 0 {
		return errors.New("no desktop session found")
	}
	return nil
}

/* ---------- pairing ---------- */

func (d *Daemon) handlePair(s *session, commit Msg, next func() (Msg, bool)) {
	d.mu.Lock()
	p := d.pairing
	if p == nil || p.claimed {
		d.mu.Unlock()
		s.send(Msg{T: "error", Text: "pairing_closed"})
		return
	}
	p.claimed = true // one attempt per "idbeam pair"
	d.mu.Unlock()

	fail := func(t string) {
		s.send(Msg{T: "error", Text: t})
		close(p.offer)
	}
	nonce := randomHex(32)
	if s.send(Msg{T: "pair_nonce", Nonce: nonce}) != nil {
		close(p.offer)
		return
	}
	r, ok := next()
	if !ok || r.T != "pair_reveal" || len(r.Nonce) != 64 ||
		pairCommit(r.Nonce, r.Approve, r.Transport, r.SSH, r.Name) != commit.Commit {
		fail("pair_failed")
		return
	}
	if _, err := parseKey(r.Approve); err != nil {
		fail("bad_key")
		return
	}
	if _, err := parseKey(r.SSH); err != nil || r.SSH == r.Approve || r.SSH == r.Transport {
		fail("bad_key")
		return
	}
	if _, err := parseKey(r.Transport); err != nil || r.Transport == r.Approve {
		fail("bad_key")
		return
	}
	dev := Device{ID: randomHex(8), User: p.user, Name: printable(r.Name), ApproveKey: r.Approve,
		TransportKey: r.Transport, SSHKey: r.SSH, Added: time.Now().UTC().Truncate(time.Second)}
	if d.policyNow().revokes(dev) {
		fail("pair_failed")
		return
	}
	answer := make(chan bool, 1)
	p.offer <- pairOffer{name: dev.Name, answer: answer,
		code:   pairCode(d.fp, r.Approve, r.Transport, r.SSH, r.Nonce, nonce, r.Name),
		finish: func() (string, error) { return dev.ID, d.store.add(dev) }}
	s.conn.SetDeadline(time.Now().Add(2 * time.Minute))
	select {
	case ok := <-answer:
		if ok {
			s.send(Msg{T: "pair_ok", Device: dev.ID, User: dev.User, Host: d.host})
		} else {
			s.send(Msg{T: "error", Text: "pair_failed"})
		}
	case <-time.After(2 * time.Minute):
	}
}

/* ---------- local control socket ---------- */

type ctlReq struct {
	Cmd     string `json:"cmd"`
	Service string `json:"service,omitempty"`
	User    string `json:"user,omitempty"`
	TTY     string `json:"tty,omitempty"`
	ID      string `json:"id,omitempty"`
	Code    string `json:"code,omitempty"`
	Text    string `json:"text,omitempty"`
	Title   string `json:"title,omitempty"`
	Key     string `json:"key,omitempty"`
	Data    string `json:"data,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
}

type ctlResp struct {
	Event    string              `json:"event"`
	OK       bool                `json:"ok"`
	Text     string              `json:"text,omitempty"`
	Number   string              `json:"number,omitempty"`
	Script   bool                `json:"script,omitempty"` // the number is only for allowing a whole script
	Devices  []Device            `json:"devices,omitempty"`
	Online   []string            `json:"online,omitempty"`
	Sig      string              `json:"sig,omitempty"`
	Code     string              `json:"code,omitempty"`
	Rule     string              `json:"rule,omitempty"` // two people are needed; a password will not do
	Overview *Overview           `json:"overview,omitempty"`
	History  []map[string]string `json:"history,omitempty"`
}

func (d *Daemon) serveControl(l *net.UnixListener) error {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go d.handleControl(c)
	}
}

func peer(c *net.UnixConn) (*syscall.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *syscall.Ucred
	var e error
	if err := raw.Control(func(fd uintptr) {
		cred, e = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, e
}

func (d *Daemon) handleControl(c *net.UnixConn) {
	defer c.Close()
	cred, err := peer(c)
	if err != nil {
		return
	}
	in := bufio.NewScanner(c)
	in.Buffer(make([]byte, 4096), 2*maxFetch) // a policy comes in one line
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var r ctlReq
	if !in.Scan() || json.Unmarshal(in.Bytes(), &r) != nil {
		return
	}
	c.SetReadDeadline(time.Time{})
	send := func(m ctlResp) { json.NewEncoder(c).Encode(m) }
	if r.Cmd == "status" {
		send(ctlResp{Event: "status", OK: true, Text: d.host})
		return
	}
	if d.controlUser(c, in, cred.Uid, r, send) {
		return
	}
	if cred.Uid != 0 {
		send(ctlResp{Event: "error", Text: "this needs root (use sudo)"})
		return
	}
	switch r.Cmd {
	case "power":
		d.setPower(r.Text)
		send(ctlResp{Event: "done", OK: true})
	case "pam":
		d.controlPAM(c, in, int(cred.Pid), r, send)
	case "pair":
		d.controlPair(in, r, send)
	case "devices":
		d.mu.Lock()
		var on []string
		for id := range d.sessions {
			on = append(on, id)
		}
		d.mu.Unlock()
		send(ctlResp{Event: "devices", OK: true, Devices: d.store.list(), Online: on})
	case "revoke", "revoke-watch":
		dev, _ := d.store.get(r.ID)
		var err error
		if r.Cmd == "revoke" {
			err = d.drop(dev, "ok")
		} else {
			err = d.store.setWatch(r.ID, "", "")
			d.audit(r.Cmd, map[string]string{"user": dev.User, "device": dev.Name, "result": errText(err)})
		}
		send(ctlResp{Event: "done", OK: err == nil, Text: errText(err)})
	case "team":
		send(ctlResp{Event: "team", OK: true, Text: d.teamText()})
	case "policy":
		b, err := base64.StdEncoding.DecodeString(r.Data)
		text := ""
		if err == nil {
			text, err = d.applyPolicy(b, "root")
		}
		if err != nil {
			text = err.Error()
		}
		send(ctlResp{Event: "policy", OK: err == nil, Text: text})
	case "team-leave":
		d.teamMu.Lock()
		os.Remove(policyPath())
		os.Remove(emergencyPath())
		d.teamMu.Unlock()
		d.mu.Lock()
		d.policy = nil
		d.mu.Unlock()
		d.logging.Store(false)
		d.pushNetwork()
		d.audit("policy", map[string]string{"command": "team rules", "result": "removed"})
		send(ctlResp{Event: "done", OK: true})
	case "emergency-new":
		code, err := d.newEmergency()
		d.audit("emergency", map[string]string{"command": "new code", "result": errText(err)})
		send(ctlResp{Event: "code", OK: err == nil, Text: errText(err), Code: code})
	case "emergency-clear":
		d.teamMu.Lock()
		e := readEmergency()
		e.Codes = nil
		err := e.save()
		d.teamMu.Unlock()
		d.audit("emergency", map[string]string{"command": "codes cleared", "result": errText(err)})
		send(ctlResp{Event: "done", OK: err == nil, Text: errText(err)})
	case "access":
		text := shorten(plainText(r.Text), 300)
		d.audit("access", map[string]string{"user": r.User, "command": text, "result": "ok"})
		d.alert(r.User, "Your sudo access on "+d.host+": "+text)
		d.chat("sudo access for " + r.User + " on " + d.host + " changed. See the log for details.")
		send(ctlResp{Event: "done", OK: true})
	case "reload":
		cfg, err := loadConfig(configPath)
		if err == nil {
			d.mu.Lock()
			cfg.Port = d.cfg.Port
			d.cfg = cfg
			d.mu.Unlock()
			d.pushNetwork()
			d.loadTeam()
			d.lookAgain()
		}
		send(ctlResp{Event: "done", OK: err == nil, Text: errText(err)})
	case "unblock":
		d.mu.Lock()
		d.blocked = map[string]time.Time{}
		d.mu.Unlock()
		send(ctlResp{Event: "done", OK: true})
	}
}

// callingProcess finds the program that started our helper through PAM, and
// checks that it is the real one. For sudo it also reads the command, from the
// kernel's view of the process: sudo is setuid, so the user cannot alter it.
func (d *Daemon) callingProcess(service string, helperPid int, user string) (c caller, err error) {
	f, err := procStat(helperPid)
	if err != nil {
		return c, err
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return c, err
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", ppid))
	if err != nil {
		return c, err
	}
	if service == "polkit-1" {
		if !polkitHelpers[exe] {
			return c, fmt.Errorf("not called by polkit (%s)", exe)
		}
		return c, nil
	}
	if exe != d.sudoExe {
		return c, fmt.Errorf("not called by sudo (%s)", exe)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", ppid))
	if err != nil {
		return c, err
	}
	if len(raw) == 0 || len(raw) > maxCmdLength {
		return c, errors.New("the command is too long to show on a phone")
	}
	c.argv = strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	c.cwd, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", ppid))
	c.session, c.proc = terminalSession(ppid), procKey(ppid)
	if u, err := osuser.Lookup(user); err == nil {
		if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			c.job = findJob(ppid, uint32(uid))
		}
	}
	return c, nil
}

func (d *Daemon) controlPAM(c *net.UnixConn, in *bufio.Scanner, pid int, r ctlReq, send func(ctlResp)) {
	refuse := func(err error) { send(ctlResp{Event: "result", Text: err.Error()}) }
	if r.Service != "sudo" && r.Service != "sudo-i" && r.Service != "polkit-1" {
		refuse(errors.New("this service is not supported"))
		return
	}
	from, err := d.callingProcess(r.Service, pid, r.User)
	if err != nil {
		refuse(err)
		return
	}
	argv, cwd, session := from.argv, from.cwd, from.session
	if d.passwordChosen(from.proc) {
		refuse(errPassword)
		return
	}
	cfg := d.config()
	if r.Service != "polkit-1" {
		pol := d.policyNow()
		if rule := pol.ruleFor(d.host, r.User, argv); rule != nil && !emergencyOpen(r.User) {
			gone := make(chan struct{})
			go func() { in.Scan(); close(gone) }()
			req := Request{Kind: "sudo", User: r.User, Command: display(argv), Cwd: quoteArg(cwd), TTY: printable(r.TTY)}
			ok, why, kv := d.twoPeople(rule, pol, req, gone, send)
			if !ok {
				d.choosePassword(from.proc) // sudo tries again by itself; do not ask everyone twice
			}
			kv["user"], kv["command"], kv["cwd"], kv["tty"], kv["tier"], kv["result"] = r.User, req.Command, req.Cwd, req.TTY, tierSensitive, why
			d.audit("sudo", kv)
			send(ctlResp{Event: "result", OK: ok, Text: why, Rule: rule.Name})
			return
		}
	}
	number := ""
	var req Request
	if r.Service == "polkit-1" {
		req = Request{Kind: "desktop", User: r.User, Command: unnamedPrompt, Note: pkexecHint(), Tier: tierNormal}
		if p, ok := d.currentPrompt(); ok && p.message != "" {
			req.Command, req.Cwd = p.message, p.action
			if p.command != "" {
				req.Note = p.command
			}
		}
	} else {
		tier := classify(argv, cfg.Routine)
		if cfg.NumberMatch == "always" || cfg.NumberMatch == "sensitive" && tier == tierSensitive {
			number = randomDigits(100, 2)
		}
		req = Request{Kind: "sudo", User: r.User, Command: display(argv), Cwd: quoteArg(cwd), TTY: printable(r.TTY),
			Tier: tier, Match: number != "", Watch: tier == tierRoutine && number == ""}
		if from.job.key != "" && cfg.ScriptMinutes > 0 && r.TTY != "" && scriptMay(argv) {
			req.Script = from.job.label
			if number == "" {
				number = randomDigits(100, 2) // only needed to allow the whole script
			}
			req.skip = func() bool { return d.scriptAllows(r.User, from) }
		}
		req.Timed = !req.Match && r.TTY != "" && session != "" && timedOK(argv, tier)
	}
	record := func(result, by string) {
		d.audit(req.Kind, map[string]string{"user": r.User, "command": req.Command, "cwd": req.Cwd, "tty": req.TTY,
			"program": req.Note, "tier": req.Tier, "device": by, "result": result})
	}
	if d.scriptAllows(r.User, from) {
		record(scriptAllowed, "")
		send(ctlResp{Event: "result", OK: true})
		return
	}
	if req.Timed && d.granted(req, session) {
		record("allowed by timed approval", "")
		send(ctlResp{Event: "result", OK: true})
		return
	}

	d.mu.Lock()
	online := false
	for _, s := range d.sessions {
		online = online || s.dev.User == r.User
	}
	d.mu.Unlock()
	if !online {
		if len(d.store.forUser(r.User)) == 0 {
			refuse(errUnpaired)
		} else {
			refuse(errNoDevice)
		}
		return
	}
	gone := make(chan struct{})
	go func() { in.Scan(); close(gone) }() // the helper exits if the user skips
	v, err := d.ask(req, "", number, gone, func(waiting bool) {
		if waiting {
			send(ctlResp{Event: "queued"})
		} else {
			send(ctlResp{Event: "asking", Number: number, Script: req.Script != "" && !req.Match})
		}
	})
	why := v.why
	if err != nil {
		why = err.Error()
	} else if v.ok && v.decision == "approve-10m" {
		d.addGrant(req, session)
		why = "approved for 10 minutes"
	} else if v.ok && v.decision == "approve-script" {
		d.addScript(req, from.job)
		why = "approved for the whole script"
	}
	if err != nil || !v.ok {
		d.choosePassword(from.proc)
	}
	record(why, v.by)
	send(ctlResp{Event: "result", OK: err == nil && v.ok, Text: why})
}

func (d *Daemon) controlPair(in *bufio.Scanner, r ctlReq, send func(ctlResp)) {
	p := &pairing{user: r.User, offer: make(chan pairOffer, 1)}
	d.mu.Lock()
	if d.pairing != nil {
		d.mu.Unlock()
		send(ctlResp{Event: "error", Text: "pairing is already running"})
		return
	}
	d.pairing = p
	d.mu.Unlock()
	defer func() { d.mu.Lock(); d.pairing = nil; d.mu.Unlock() }()
	send(ctlResp{Event: "waiting", OK: true, Text: d.host})

	lines := make(chan ctlReq)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		defer close(lines)
		for in.Scan() {
			var m ctlReq
			if json.Unmarshal(in.Bytes(), &m) != nil {
				return
			}
			select {
			case lines <- m:
			case <-quit:
				return
			}
		}
	}()
	var o pairOffer
	var ok bool
	select {
	case o, ok = <-p.offer:
		if !ok {
			send(ctlResp{Event: "error", Text: "the phone's pairing attempt failed"})
			return
		}
	case <-lines:
		return
	case <-time.After(3 * time.Minute):
		send(ctlResp{Event: "error", Text: "no phone tried to pair"})
		return
	}
	send(ctlResp{Event: "code", OK: true, Text: o.name})
	var typed ctlReq
	select {
	case typed, ok = <-lines:
	case <-time.After(2 * time.Minute):
		ok = false
	}
	digits := strings.Join(strings.Fields(typed.Code), "")
	if !ok || subtle.ConstantTimeCompare([]byte(digits), []byte(o.code)) != 1 {
		o.answer <- false
		d.audit("pair", map[string]string{"user": r.User, "device": o.name, "result": "code mismatch"})
		send(ctlResp{Event: "error", Text: "The code did not match, so nothing was paired."})
		return
	}
	id, err := o.finish()
	o.answer <- err == nil
	d.audit("pair", map[string]string{"user": r.User, "device": o.name, "id": id, "result": errText(err)})
	if err != nil {
		send(ctlResp{Event: "error", Text: err.Error()})
		return
	}
	send(ctlResp{Event: "paired", OK: true, Text: o.name})
}
