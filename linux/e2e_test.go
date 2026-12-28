// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

//go:build e2e

package main

// End-to-end tests: a real service, real sudo in a real terminal, and simulated
// phones. They change this system's PAM and sudoers files, so run them only on a
// throwaway machine:
//
//	sudo IDBEAM_E2E=1 go test -tags e2e -run E2E -v .

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	alice = "idb-alice"
	bob   = "idb-bob"
	pass  = "pw123"
)

/* ---------- a phone ---------- */

type key struct{ *ecdsa.PrivateKey }

func newKey() key { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return key{k} }
func (k key) pub() string {
	b, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return base64.StdEncoding.EncodeToString(b)
}
func (k key) sign(m string) string {
	h := sha256.Sum256([]byte(m))
	s, _ := ecdsa.SignASN1(rand.Reader, k.PrivateKey, h[:])
	return base64.StdEncoding.EncodeToString(s)
}

type phone struct {
	t                       *testing.T
	name                    string
	approve, transport, ssh key
	id, fp                  string
	mu                      sync.Mutex
	conn                    *tls.Conn
	answer                  func(p *phone, r Request, payload string) Msg
	reqs                    []Request
	alerts, results         []string
	state                   PCState
	closed                  chan struct{}
}

func (p *phone) dial() (*bufio.Scanner, Msg, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:47800", &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err != nil {
		return nil, Msg{}, err
	}
	h := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	p.fp, p.conn = hex.EncodeToString(h[:]), c
	in := bufio.NewScanner(c)
	in.Buffer(make([]byte, 4096), maxFrame)
	var hello Msg
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if !in.Scan() || json.Unmarshal(in.Bytes(), &hello) != nil {
		return nil, hello, fmt.Errorf("no greeting: %v", in.Err())
	}
	c.SetReadDeadline(time.Time{})
	return in, hello, nil
}

func (p *phone) send(m Msg) {
	b, _ := json.Marshal(m)
	p.mu.Lock()
	p.conn.Write(append(b, '\n'))
	p.mu.Unlock()
}

func pairPhone(t *testing.T, name string, reuse *phone, args ...string) *phone {
	t.Helper()
	p := &phone{t: t, name: name, approve: newKey(), transport: newKey(), ssh: newKey()}
	if reuse != nil {
		p.approve, p.transport, p.ssh = reuse.approve, reuse.transport, reuse.ssh
	}
	c := exec.Command(binPath, append([]string{"pair", "--json"}, args...)...)
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Wait()
	ev := bufio.NewScanner(out)
	next := func() (m ctlResp) { ev.Scan(); json.Unmarshal(ev.Bytes(), &m); return m }
	if m := next(); m.Event != "waiting" {
		t.Fatal("pairing did not start: ", m.Text)
	}
	r, _, err := p.dial()
	if err != nil {
		t.Fatal(err)
	}
	defer p.conn.Close()
	read := func() (m Msg) { r.Scan(); json.Unmarshal(r.Bytes(), &m); return m }
	nonce := randomHex(32)
	p.send(Msg{T: "pair_commit", Commit: pairCommit(nonce, p.approve.pub(), p.transport.pub(), p.ssh.pub(), name)})
	pc := read()
	p.send(Msg{T: "pair_reveal", Nonce: nonce, Name: name, Approve: p.approve.pub(), Transport: p.transport.pub(), SSH: p.ssh.pub()})
	if m := next(); m.Event != "code" {
		return nil // refused, for example because the phone was revoked
	}
	fmt.Fprintln(in, pairCode(p.fp, p.approve.pub(), p.transport.pub(), p.ssh.pub(), nonce, pc.Nonce, name))
	m := read()
	if m.T != "pair_ok" {
		t.Fatal("pairing failed: ", m.Text)
	}
	p.id = m.Device
	return p
}

func (p *phone) connect() error {
	in, hello, err := p.dial()
	if err != nil {
		return err
	}
	p.send(Msg{T: "auth", Device: p.id, Sig: p.transport.sign(authMessage(p.fp, hello.Nonce))})
	if !in.Scan() || !strings.Contains(in.Text(), `"ready"`) {
		return fmt.Errorf("refused: %s", in.Text())
	}
	p.closed = make(chan struct{})
	go func() {
		defer close(p.closed)
		for in.Scan() {
			var m Msg
			json.Unmarshal(in.Bytes(), &m)
			p.mu.Lock()
			f := p.answer
			switch m.T {
			case "alert":
				p.alerts = append(p.alerts, m.Text)
			case "result":
				p.results = append(p.results, m.Text)
			case "state":
				p.state = *m.State
			}
			p.mu.Unlock()
			if m.T == "request" {
				var r Request
				json.Unmarshal([]byte(m.Payload), &r)
				p.mu.Lock()
				p.reqs = append(p.reqs, r)
				p.mu.Unlock()
				p.send(Msg{T: "seen", ID: r.ID})
				go func() {
					if a := f(p, r, m.Payload); a.T != "" {
						p.send(a)
					}
				}()
			}
		}
	}()
	return nil
}

func (p *phone) set(f func(*phone, Request, string) Msg) { p.mu.Lock(); p.answer = f; p.mu.Unlock() }
func (p *phone) count() int                              { p.mu.Lock(); defer p.mu.Unlock(); return len(p.reqs) }
func (p *phone) last() Request                           { p.mu.Lock(); defer p.mu.Unlock(); return p.reqs[len(p.reqs)-1] }

var shown struct {
	sync.Mutex
	number string
}

func number() string {
	time.Sleep(500 * time.Millisecond)
	shown.Lock()
	defer shown.Unlock()
	return shown.number
}

func say(decision, reason string) func(*phone, Request, string) Msg {
	return func(p *phone, r Request, payload string) Msg {
		n := ""
		if r.Match || decision == "approve-script" {
			n = number()
		}
		m := Msg{T: "respond", ID: r.ID, Decision: decision, Match: n, Signer: "phone", Reason: reason}
		if decision == "approve-team" && r.Rule == "" {
			m.Decision, m.Reason = "approve", ""
			m.Sig = p.approve.sign(approveMessage("approve", n, payload))
		} else if decision == "approve-team" {
			m.Sig = p.approve.sign(teamMessage(n, reason, payload))
		} else {
			m.Sig = p.approve.sign(approveMessage(decision, n, payload))
		}
		return m
	}
}

func silent(*phone, Request, string) Msg { return Msg{} }

/* ---------- a terminal ---------- */

type result struct {
	out  string
	code int
	took time.Duration
}

// terminal runs a command line in bash on a new terminal, as one user, and types
// the password whenever sudo asks for it.
func terminal(user, line string, typePassword bool) result {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		panic(err)
	}
	defer m.Close()
	var n, unlock uint32
	syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n)))
	syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock)))
	name := "/dev/pts/" + strconv.Itoa(int(n))
	s, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		panic(err)
	}
	u, _ := osuser.Lookup(user)
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	os.Chown(name, uid, gid)
	c := exec.Command("bash", "--norc", "-ic", line+"; exit $?")
	c.Dir, c.Env = "/tmp", []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "TERM=dumb", "HOME=/tmp", "LANG=C"}
	c.Stdin, c.Stdout, c.Stderr = s, s, s
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	start := time.Now()
	if err := c.Start(); err != nil {
		panic(err)
	}
	s.Close()
	var mu sync.Mutex
	var out strings.Builder
	num := regexp.MustCompile(`enter:? (\d\d)`)
	asked := regexp.MustCompile(`password for [^:]*: `)
	typed := 0
	go func() {
		b := make([]byte, 4096)
		for {
			k, err := m.Read(b)
			if err != nil {
				return
			}
			mu.Lock()
			out.Write(b[:k])
			t := out.String()
			mu.Unlock()
			if l := num.FindAllStringSubmatch(t, -1); l != nil {
				shown.Lock()
				shown.number = l[len(l)-1][1]
				shown.Unlock()
			}
			if a := len(asked.FindAllString(t, -1)); a > typed {
				typed = a
				if typePassword {
					io.WriteString(m, pass+"\n")
				} else {
					m.Write([]byte{3})
				}
			}
		}
	}()
	err = c.Wait()
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	code := c.ProcessState.ExitCode()
	return result{out.String(), code, time.Since(start)}
}

/* ---------- the machine ---------- */

func must(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func fails(t *testing.T, want, name string, args ...string) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err == nil || !strings.Contains(string(out), want) {
		t.Errorf("%s %v: expected %q, got %v %s", name, args, want, err, out)
	}
}

func startService(t *testing.T) func() {
	t.Helper()
	logf, _ := os.OpenFile("/tmp/idbeam-e2e.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	c := exec.Command(binPath, "daemon")
	c.Stdout, c.Stderr = logf, logf
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if exec.Command(binPath, "status").Run() == nil {
			break
		}
		if i > 50 {
			t.Fatal("the service did not start, see /tmp/idbeam-e2e.log")
		}
		time.Sleep(100 * time.Millisecond)
	}
	return func() { c.Process.Signal(syscall.SIGTERM); c.Wait(); time.Sleep(300 * time.Millisecond) }
}

func policyFile(t *testing.T, version int, extra string) string {
	host, _ := os.Hostname()
	f := filepath.Join(t.TempDir(), "p.json")
	os.WriteFile(f, []byte(fmt.Sprintf(`{"version":%d,"name":"E2E","second_timeout_seconds":15,
"groups":{"admins":["@asha","%s","@%s"]},
"rules":[{"name":"prod","hosts":["%s"],"users":["%s"],"commands":["whoami","rm *"],"approvers":"admins"}]%s}`,
		version, bob, alice, host, alice, extra)), 0o644)
	os.Chmod(filepath.Dir(f), 0o755)
	return f
}

func TestE2E(t *testing.T) {
	if os.Getenv("IDBEAM_E2E") != "1" || os.Geteuid() != 0 {
		t.Skip("run as root with IDBEAM_E2E=1 on a throwaway machine")
	}
	if exec.Command("systemctl", "is-active", "--quiet", "idbeam").Run() == nil {
		t.Fatal("IDBeam is in use on this machine")
	}
	pam, _ := os.ReadFile("/etc/pam.d/sudo")
	clean := func() {
		exec.Command(binPath, "disable").Run()
		for _, u := range []string{alice, bob} {
			exec.Command("userdel", "-f", u).Run()
			os.Remove(accessPath(u))
		}
		for _, p := range []string{"/etc/idbeam", stateDir, auditPath, "/etc/sudoers.d/idb-e2e", binPath} {
			os.RemoveAll(p)
		}
	}
	clean()
	t.Cleanup(func() {
		clean()
		if now, _ := os.ReadFile("/etc/pam.d/sudo"); string(now) != string(pam) {
			t.Error("sudo's PAM file was not restored")
		}
	})
	b := exec.Command("go", "build", "-o", binPath, ".")
	b.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := b.CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	os.Chmod(binPath, 0o755)
	for _, u := range []string{alice, bob} {
		must(t, "useradd", "-M", "-s", "/bin/bash", u)
		c := exec.Command("chpasswd")
		c.Stdin = strings.NewReader(u + ":" + pass)
		if err := c.Run(); err != nil {
			t.Fatal(err)
		}
	}
	if exec.Command("id", "idbeam").Run() != nil {
		must(t, "useradd", "--system", "--no-create-home", "idbeam")
	}
	os.WriteFile("/etc/sudoers.d/idb-e2e", []byte("Defaults lecture=never\n"+alice+" ALL=(ALL) ALL\n"), 0o440)
	stop := startService(t)
	defer func() { stop() }()

	a := pairPhone(t, "Alice phone", nil, "--user", alice)
	a.set(say("approve", ""))
	if err := a.connect(); err != nil {
		t.Fatal(err)
	}
	must(t, binPath, "enable")
	yes := func(r result, name string) {
		t.Helper()
		if !strings.Contains(r.out, "\nroot") {
			t.Errorf("%s: expected root, got %d %q", name, r.code, r.out)
		}
	}
	no := func(r result, name, why string) {
		t.Helper()
		if strings.Contains(r.out, "\nroot") || r.code == 0 || !strings.Contains(r.out, why) {
			t.Errorf("%s: expected a refusal with %q, got %d %q", name, why, r.code, r.out)
		}
	}

	t.Run("one person", func(t *testing.T) {
		yes(terminal(alice, "sudo whoami", false), "approved on the phone")
		a.set(say("deny", ""))
		r := terminal(alice, "sudo whoami", true)
		yes(r, "password after a denial")
		if !strings.Contains(r.out, "denied") {
			t.Error("the denial was not shown")
		}
		a.set(func(p *phone, r Request, payload string) Msg {
			return Msg{T: "respond", ID: r.ID, Decision: "approve", Signer: "phone", Sig: p.transport.sign(approveMessage("approve", "", payload))}
		})
		if r := terminal(alice, "sudo whoami", false); strings.Contains(r.out, "\nroot") {
			t.Error("a signature with the wrong key was accepted")
		}
		a.set(say("approve", ""))
		os.WriteFile("/tmp/idb-script.sh", []byte("#!/bin/bash\nfor i in 1 2 3 4 5; do sudo echo step$i; done\n"), 0o755)
		defer os.Remove("/tmp/idb-script.sh")
		a.set(say("approve-script", ""))
		n := a.count()
		if r := terminal(alice, "/tmp/idb-script.sh", false); strings.Count(r.out, "\nstep") != 5 || a.count() != n+1 {
			t.Errorf("script approval: %d requests, %q", a.count()-n, r.out)
		}
		a.set(say("approve", ""))
	})

	asha := pairPhone(t, "Asha phone", nil, "--approver", "asha")
	asha.set(say("approve", ""))
	if err := asha.connect(); err != nil {
		t.Fatal(err)
	}
	must(t, binPath, "team", "apply", policyFile(t, 1, ""))
	a.set(say("approve-team", "restore the backup"))

	t.Run("two people", func(t *testing.T) {
		yes(terminal(alice, "sudo whoami", false), "both approve")
		r := asha.last()
		if r.Kind != "second" || r.User != alice || r.Reason != "restore the backup" || r.Rule != "prod" || r.First != "Alice phone" || !strings.Contains(r.Command, "whoami") {
			t.Errorf("the second person sees %+v", r)
		}
		n := asha.count()
		yes(terminal(alice, "sudo id -un", false), "a command without a rule")
		if asha.count() != n {
			t.Error("the second person was asked without need")
		}
		asha.set(say("deny", ""))
		no(terminal(alice, "sudo whoami", true), "second says no, then the password", "second person said no")
		asha.set(say("approve", ""))
		a.set(say("deny", ""))
		no(terminal(alice, "sudo whoami", true), "first says no, then the password", "denied")
		a.set(say("approve-team", "x"))
		no(terminal(alice, "sudo whoami", true), "no reason", "no reason")
		a.set(say("approve", ""))
		no(terminal(alice, "sudo whoami", true), "an old app", "version 1.0")
		a.set(func(p *phone, r Request, payload string) Msg { // the reason is changed on the way
			m := say("approve-team", "honest reason")(p, r, payload)
			m.Reason = "other reason"
			return m
		})
		no(terminal(alice, "sudo whoami", true), "changed reason", "invalid signature")
		a.set(say("approve-team", "restore the backup"))
	})

	t.Run("ways around", func(t *testing.T) {
		asha.set(say("deny", ""))
		for _, c := range []string{"sudo bash -c whoami", "sudo -s whoami", "sudo -i whoami", "sudo env whoami", "sudo A=1 whoami",
			"sudo /usr/bin/whoami", "sudo -u root whoami", "sudo -- whoami", "sudo --she whoami",
			"cp /usr/bin/whoami /tmp/idb-w; sudo /tmp/idb-w", "echo whoami | sudo sh"} {
			no(terminal(alice, c, true), c, "")
		}
		os.Remove("/tmp/idb-w")
		if r := terminal(alice, "sudo rm /tmp/none", true); !strings.Contains(r.out, "refused") {
			t.Errorf("rm: %q", r.out)
		}
		// Script approval must not cover a command that needs two people.
		os.WriteFile("/tmp/idb-script.sh", []byte("#!/bin/bash\nsudo echo one\nsudo whoami\n"), 0o755)
		defer os.Remove("/tmp/idb-script.sh")
		a.set(func(p *phone, r Request, payload string) Msg {
			if r.Rule == "" {
				return say("approve-script", "")(p, r, payload)
			}
			return say("approve-team", "restore the backup")(p, r, payload)
		})
		no(terminal(alice, "/tmp/idb-script.sh", true), "inside an approved script", "second person said no")
		a.set(say("approve-team", "restore the backup"))
		asha.set(say("approve", ""))

		// The same phone, paired once more under an approver name, is still one person.
		self := pairPhone(t, "Alice again", a, "--approver", "ben")
		self.set(say("approve", ""))
		if err := self.connect(); err != nil {
			t.Fatal(err)
		}
		asha.set(silent)
		no(terminal(alice, "sudo whoami", true), "own phone as second person", "timed out")
		if self.count() != 0 {
			t.Error("the asker's own phone was asked to approve as second person")
		}
		must(t, binPath, "revoke", self.id)
		// An approver cannot answer a request that was not sent to them.
		asha.set(say("approve", ""))
		a.set(func(p *phone, r Request, payload string) Msg {
			asha.send(Msg{T: "respond", ID: r.ID, Decision: "approve-team", Match: number(), Signer: "phone", Reason: "stolen",
				Sig: asha.approve.sign(teamMessage(number(), "stolen", payload))})
			time.Sleep(300 * time.Millisecond)
			return say("deny", "")(p, r, payload)
		})
		no(terminal(alice, "sudo whoami", true), "approver answers for the first person", "denied")
		a.set(say("approve-team", "restore the backup"))
	})

	t.Run("kotlin core", func(t *testing.T) {
		cp := os.Getenv("IDBEAM_CORE_CP")
		if cp == "" {
			t.Skip("set IDBEAM_CORE_CP to test the Kotlin module too")
		}
		dir := t.TempDir()
		mode, code, num := dir+"/mode", dir+"/code", dir+"/num"
		os.WriteFile(mode, []byte("team"), 0o600)
		must(t, binPath, "revoke", a.id) // this phone takes its place
		c := exec.Command(binPath, "pair", "--json", "--user", alice)
		in, _ := c.StdinPipe()
		out, _ := c.StdoutPipe()
		c.Start()
		ev := bufio.NewScanner(out)
		ev.Scan()
		var said safeBuffer
		k := exec.Command("java", "-cp", cp, "com.touhidshaikh.idbeam.core.FakePhoneKt", "127.0.0.1", mode, code, num)
		k.Stdin, _ = os.Open("/dev/null")
		k.Stdout, k.Stderr = &said, &said
		if err := k.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { k.Process.Kill(); k.Wait() }()
		ev.Scan()
		for i := 0; i < 50 && len(readFile(code)) != 6; i++ {
			time.Sleep(100 * time.Millisecond)
		}
		fmt.Fprintln(in, readFile(code))
		ev.Scan()
		c.Wait()
		for i := 0; i < 150 && !strings.Contains(said.String(), "STATE"); i++ {
			time.Sleep(100 * time.Millisecond)
		}
		if !strings.Contains(said.String(), "READY") {
			t.Fatal("the Kotlin phone did not get in: ", said.String())
		}
		for _, want := range []string{"PAIRED " + alice, "PIN_OK", "AUTH_OK", "REACH true", "not found", "not running on it", "different computer", "| null", "port=47800"} {
			if !strings.Contains(said.String(), want) {
				t.Errorf("missing %q in: %s", want, said.String())
			}
		}
		stopNum := make(chan struct{})
		defer close(stopNum)
		go func() {
			for {
				select {
				case <-stopNum:
					return
				case <-time.After(100 * time.Millisecond):
					shown.Lock()
					os.WriteFile(num, []byte(shown.number), 0o600)
					shown.Unlock()
				}
			}
		}()
		yes(terminal(alice, "sudo whoami", false), "Kotlin phone first, Go phone second")
		if r := asha.last(); !strings.Contains(r.Reason, "outage") {
			t.Error("the reason did not arrive: ", r.Reason)
		}
		l := must(t, binPath, "devices")
		must(t, binPath, "revoke", regexp.MustCompile(`(?m)^(\w+)  Test phone`).FindStringSubmatch(l)[1])
		b := pairPhone(t, "Alice phone", a, "--user", alice)
		a.id = b.id
		if err := a.connect(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("nobody there", func(t *testing.T) {
		asha.conn.Close()
		<-asha.closed
		time.Sleep(200 * time.Millisecond)
		r := terminal(alice, "sudo whoami", true)
		no(r, "no second person", "nobody in the group")
		if r.took > 15*time.Second {
			t.Error("took too long: ", r.took)
		}
		b := pairPhone(t, "Bob phone", nil, "--user", bob)
		b.set(say("approve", ""))
		if err := b.connect(); err != nil {
			t.Fatal(err)
		}
		yes(terminal(alice, "sudo whoami", false), "a local account in the group")
		stop()
		no(terminal(alice, "sudo whoami", true), "service stopped", "not running")
		if r := terminal(alice, "sudo id -un", true); !strings.Contains(r.out, "root") {
			t.Errorf("service stopped, other command, password: %q", r.out)
		}
		stop = startService(t)
		if err := a.connect(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("emergency", func(t *testing.T) {
		out := must(t, binPath, "team", "emergency")
		code := regexp.MustCompile(`[A-Z2-7]{4}(-[A-Z2-7]{4}){5}`).FindString(out)
		if code == "" {
			t.Fatal(out)
		}
		use := func(c string) string {
			x := exec.Command("runuser", "-u", alice, "--", binPath, "emergency")
			x.Stdin = strings.NewReader("site is down\n" + c + "\n")
			o, _ := x.CombinedOutput()
			return string(o)
		}
		if o := use("AAAA-" + code[5:]); !strings.Contains(o, "not valid") {
			t.Error("a wrong code: ", o)
		}
		a.set(say("deny", ""))
		no(terminal(alice, "sudo whoami", true), "after a wrong code", "denied")
		if o := use(strings.ToLower(code)); !strings.Contains(o, "Open for 15") {
			t.Error("the right code: ", o)
		}
		yes(terminal(alice, "sudo whoami", true), "own password during an emergency")
		if o := use(code); !strings.Contains(o, "not valid") {
			t.Error("the code worked twice: ", o)
		}
		a.mu.Lock()
		told := strings.Join(a.alerts, "\n")
		a.mu.Unlock()
		if !strings.Contains(told, "EMERGENCY ACCESS") {
			t.Error("nobody was told: ", told)
		}
		os.Remove(emergencyPath())
		no(terminal(alice, "sudo whoami", true), "after the emergency", "denied")
	})

	t.Run("access for a limited time", func(t *testing.T) {
		if r := terminal(bob, "sudo whoami", true); r.code == 0 {
			t.Error("bob had access before")
		}
		must(t, binPath, "access", "grant", bob, "10m", "--", "whoami")
		// Only our file: the machine may have others that visudo complains about.
		must(t, "visudo", "-cf", accessPath(bob))
		yes(terminal(bob, "sudo whoami", true), "granted command")
		if r := terminal(bob, "sudo id", true); r.code == 0 {
			t.Error("another command was allowed")
		}
		if !strings.Contains(must(t, binPath, "access", "list"), bob) {
			t.Error("not listed")
		}
		// sudo itself must enforce the end.
		p := accessPath(bob)
		s, _ := os.ReadFile(p)
		os.WriteFile(p, regexp.MustCompile(`NOTAFTER=\d+Z`).ReplaceAll(s, []byte("NOTAFTER=20200101000000Z")), 0o440)
		if r := terminal(bob, "sudo whoami", true); r.code == 0 {
			t.Error("access did not end")
		}
		must(t, binPath, "access", "revoke", bob)
		fails(t, "longest time", binPath, "access", "grant", bob, "20h")
	})

	t.Run("signed policy, log and offboarding", func(t *testing.T) {
		var mu sync.Mutex
		var served []byte
		var logs, chats []string
		down := true
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/policy":
				w.Write(served)
			case "/log":
				if down || r.Header.Get("Authorization") != "Bearer s3cret" {
					w.WriteHeader(503)
					return
				}
				logs = append(logs, strings.Split(strings.TrimSpace(string(b)), "\n")...)
			case "/chat":
				chats = append(chats, string(b))
			}
		}))
		defer srv.Close()
		dir := t.TempDir()
		pub := regexp.MustCompile(`trust (\S+)`).FindStringSubmatch(must(t, binPath, "team", "keygen", dir+"/k"))[1]
		sign := func(k string, version int, extra string) []byte {
			return []byte(must(t, binPath, "team", "sign", k, policyFile(t, version, extra)))
		}
		set := func(k, v string) {
			c := exec.Command(binPath, "team", "set", k)
			c.Stdin = strings.NewReader(v + "\n")
			if o, err := c.CombinedOutput(); err != nil {
				t.Fatal(k, string(o))
			}
		}
		mu.Lock()
		served = sign(dir+"/k", 5, fmt.Sprintf(`,"revoked":["%s"]`, bob))
		mu.Unlock()
		must(t, binPath, "team", "trust", pub)
		set("log_token", "s3cret")
		set("log_url", srv.URL+"/log")
		set("chat_webhook", srv.URL+"/chat")
		fails(t, "only signed", binPath, "team", "apply", policyFile(t, 9, ""))
		must(t, binPath, "team", "keygen", dir+"/other")
		os.WriteFile(dir+"/bad", sign(dir+"/other", 9, ""), 0o600)
		fails(t, "not valid", binPath, "team", "apply", dir+"/bad")
		set("policy_url", srv.URL+"/policy")
		time.Sleep(3 * time.Second)
		if s := must(t, binPath, "team", "status"); !strings.Contains(s, "version 5") {
			t.Error("the policy was not fetched: ", s)
		}
		if strings.Contains(must(t, binPath, "devices"), bob) {
			t.Error("the revoked person's phone is still paired")
		}
		os.WriteFile(dir+"/old", sign(dir+"/k", 4, ""), 0o600)
		fails(t, "already active", binPath, "team", "apply", dir+"/old")
		mu.Lock()
		down = false
		mu.Unlock()
		a.set(say("deny", ""))
		terminal(alice, "sudo whoami", true)
		time.Sleep(9 * time.Second)
		mu.Lock()
		got, talk := strings.Join(logs, "\n"), strings.Join(chats, "\n")
		mu.Unlock()
		if !strings.Contains(got, `"event":"policy"`) || !strings.Contains(got, "whoami") {
			t.Error("the central log is missing events: ", got)
		}
		if !strings.Contains(talk, "version 5") || strings.Contains(talk, "whoami") {
			t.Error("chat: ", talk)
		}
		if n := strings.Count(got, `"seq"`); n != len(uniq(logs)) {
			t.Error("events were sent twice")
		}
		must(t, binPath, "log", "verify")
	})

	t.Run("networks", func(t *testing.T) {
		must(t, binPath, "set", "addresses", "pc.vpn.example,10.99.0.1")
		time.Sleep(1200 * time.Millisecond)
		a.mu.Lock()
		addrs := strings.Join(a.state.Addrs, ",")
		a.mu.Unlock()
		if !strings.HasPrefix(addrs, "pc.vpn.example,10.99.0.1") {
			t.Error("the phone was not told about the addresses: ", addrs)
		}
		fails(t, "not a network", binPath, "set", "allow_from", "10.0.0.0/99")
		must(t, binPath, "set", "allow_from", "10.8.0.0/24")
		select {
		case <-a.closed:
		case <-time.After(3 * time.Second):
			t.Error("a phone from another network stayed connected")
		}
		if err := a.connect(); err == nil {
			t.Error("a phone from another network could connect")
		}
		must(t, binPath, "set", "allow_from", "any")
		time.Sleep(300 * time.Millisecond)
		if err := a.connect(); err != nil {
			t.Error(err)
		}
	})

	t.Run("leaving", func(t *testing.T) {
		must(t, binPath, "team", "leave")
		if b, _ := os.ReadFile("/etc/pam.d/sudo"); strings.Contains(string(b), " gate") {
			t.Error("the password gate is still there")
		}
		a.set(say("approve", ""))
		yes(terminal(alice, "sudo whoami", false), "one person again")
	})
}

type safeBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *safeBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func readFile(p string) string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }

func uniq(l []string) map[string]bool { return set(l...) }
