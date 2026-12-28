// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Everything IDBeam sends to other servers goes through a short-lived process
// without privileges, just like everything that comes in.

type outJob struct {
	Kind  string `json:"kind"` // get | post | syslog
	URL   string `json:"url"`
	Token string `json:"token,omitempty"`
	Type  string `json:"type,omitempty"`
	Body  []byte `json:"body,omitempty"`
}

const maxFetch = 256 * 1024

// checkURL insists on encryption. Plain HTTP is only for a program on this PC.
func checkURL(s string, syslog bool) error {
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("that is not a full address, such as https://example.com/path")
	}
	switch {
	case u.Scheme == "https", syslog && u.Scheme == "syslog+tls":
		return nil
	case u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"):
		return nil
	}
	if syslog {
		return errors.New("use an https:// or syslog+tls:// address")
	}
	return errors.New("use an https:// address")
}

func (d *Daemon) outbound(j outJob) ([]byte, error) {
	uid, gid, err := netAccount()
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
	defer stop()
	in, _ := json.Marshal(j)
	c := exec.CommandContext(ctx, self, "out")
	c.Dir, c.Env, c.Stdin = "/", []string{}, bytes.NewReader(in)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil {
		if t := strings.TrimSpace(bad.String()); t != "" {
			return nil, errors.New(shorten(plainText(strings.TrimPrefix(t, "idbeam: ")), 200))
		}
		return nil, err
	}
	return out.Bytes(), nil
}

// runOut does one job from standard input and exits.
func runOut() error {
	if os.Geteuid() == 0 {
		return errors.New("this must not run as root")
	}
	var j outJob
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 16<<20)).Decode(&j); err != nil {
		return err
	}
	if err := checkURL(j.URL, true); err != nil {
		return err
	}
	if j.Kind == "syslog" {
		return sendSyslog(j)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return errors.New("too many redirects")
		}
		return checkURL(r.URL.String(), false)
	}}
	method := http.MethodGet
	if j.Kind == "post" {
		method = http.MethodPost
	}
	r, err := http.NewRequest(method, j.URL, bytes.NewReader(j.Body))
	if err != nil {
		return errors.New("bad address")
	}
	r.Header.Set("User-Agent", "IDBeam/"+version)
	if j.Type != "" {
		r.Header.Set("Content-Type", j.Type)
	}
	if j.Token != "" {
		r.Header.Set("Authorization", "Bearer "+j.Token)
	}
	a, err := client.Do(r)
	if err != nil {
		var ue *url.Error // its text holds the address, which may be a secret
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer a.Body.Close()
	if a.StatusCode/100 != 2 {
		return fmt.Errorf("the server answered %d", a.StatusCode)
	}
	if j.Kind != "get" {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(a.Body, maxFetch+1))
	if err != nil {
		return err
	}
	if len(b) > maxFetch {
		return errors.New("the file is too large")
	}
	_, err = os.Stdout.Write(b)
	return err
}

// sendSyslog writes RFC 5424 messages over TLS, each with its length (RFC 5425).
func sendSyslog(j outJob) error {
	u, _ := url.Parse(j.URL)
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "6514")
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	for _, l := range bytes.Split(bytes.TrimSpace(j.Body), []byte("\n")) {
		var m map[string]string
		json.Unmarshal(l, &m)
		host := m["host"]
		if host == "" {
			host = "-"
		}
		// 86 is facility authpriv, severity informational.
		t := fmt.Sprintf("<86>1 %s %s idbeam - %s - %s", m["time"], host, printable(m["event"]), l)
		if _, err := fmt.Fprintf(c, "%d %s", len(t), t); err != nil {
			return err
		}
	}
	return c.CloseWrite()
}

/* ---------- the audit log ---------- */

// audit writes one line. Every line holds a hash of the one before, so a changed
// or missing line shows: sudo idbeam log verify. Someone with root could rewrite
// the whole file, which is what the central copy is for.
func (d *Daemon) audit(event string, kv map[string]string) {
	d.logMu.Lock()
	defer d.logMu.Unlock()
	if d.logPrev == "" {
		d.logSeq, d.logPrev = lastLogged(d.auditLog)
	}
	d.logSeq++
	kv["time"], kv["event"], kv["host"] = time.Now().Format(time.RFC3339), event, d.host
	kv["seq"], kv["prev"] = strconv.Itoa(d.logSeq), d.logPrev
	for _, k := range []string{"reason", "rule", "second", "second_device"} {
		if kv[k] == "" {
			delete(kv, k)
		}
	}
	b, _ := json.Marshal(kv)
	d.logPrev = lineHash(b)
	log.Println(string(b))
	if st, err := os.Stat(d.auditLog); err == nil && st.Size() > 5<<20 {
		os.Rename(d.auditLog, d.auditLog+".1")
	}
	if err := appendLine(d.auditLog, b); err != nil {
		log.Println("cannot write audit log:", err)
	}
	if d.logging.Load() {
		if err := appendLine(outboxPath(), b); err == nil {
			select {
			case d.flush <- struct{}{}:
			default:
			}
		}
	}
}

func lineHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

func appendLine(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(append([]byte{}, b...), '\n'))
	return err
}

func lastLogged(path string) (int, string) {
	for _, p := range []string{path, path + ".1"} {
		b, err := os.ReadFile(p)
		b = bytes.TrimRight(b, "\n")
		if err != nil || len(b) == 0 {
			continue
		}
		l := b[bytes.LastIndexByte(b, '\n')+1:]
		var m map[string]string
		json.Unmarshal(l, &m)
		n, _ := strconv.Atoi(m["seq"])
		return n, lineHash(l)
	}
	return 0, "start"
}

// verifyLog looks for lines that were changed, removed or added.
func verifyLog(path string) (lines int, err error) {
	prev, prevHadHash := "", false
	for _, p := range []string{path + ".1", path} {
		b, e := os.ReadFile(p)
		if e != nil {
			continue
		}
		for i, l := range bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n")) {
			if len(l) == 0 {
				continue
			}
			var m map[string]string
			if json.Unmarshal(l, &m) != nil {
				return lines, fmt.Errorf("%s line %d is damaged", p, i+1)
			}
			// Lines from before version 1.0 have no hash.
			if prev != "" && m["prev"] != "" && m["prev"] != prev {
				return lines, fmt.Errorf("%s: something was changed or removed just before line %d (%s)", p, i+1, m["time"])
			}
			if m["prev"] == "" && lines > 0 && prevHadHash {
				return lines, fmt.Errorf("%s line %d was added by something else", p, i+1)
			}
			prevHadHash = m["prev"] != ""
			prev = lineHash(l)
			lines++
		}
	}
	return lines, nil
}

/* ---------- central log ---------- */

const outboxMax = 20000

func outboxPath() string { return filepath.Join(stateDir, "outbox.jsonl") }

func (d *Daemon) outboxText() string {
	b, _ := os.ReadFile(outboxPath())
	n := bytes.Count(b, []byte("\n"))
	d.logMu.Lock()
	defer d.logMu.Unlock()
	t := fmt.Sprintf("%d event(s) waiting to be sent", n)
	if d.logProblem != "" {
		t += ". Last problem: " + d.logProblem
	}
	return t
}

// sendLogs delivers events in order and keeps them until the server accepts them.
func (d *Daemon) sendLogs() {
	wait := time.Minute
	for {
		select {
		case <-d.flush:
			time.Sleep(time.Second) // let a burst collect
		case <-time.After(wait):
		}
		for {
			more, err := d.sendSome()
			d.logMu.Lock()
			d.logProblem = ""
			if err != nil {
				d.logProblem = err.Error()
			}
			d.logMu.Unlock()
			if err != nil {
				wait = min(wait*2, 15*time.Minute)
				time.Sleep(5 * time.Second)
				break
			}
			wait = time.Minute
			if !more {
				break
			}
		}
	}
}

func (d *Daemon) sendSome() (more bool, err error) {
	t, err := readTeam()
	if err != nil || t.LogURL == "" {
		return false, err
	}
	d.logMu.Lock()
	b, err := os.ReadFile(outboxPath())
	d.logMu.Unlock()
	if err != nil || len(b) == 0 {
		return false, nil
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	batch := bytes.Join(lines[:min(200, len(lines))], nil)
	j := outJob{Kind: "post", URL: t.LogURL, Token: t.LogToken, Type: "application/x-ndjson", Body: batch}
	if strings.HasPrefix(t.LogURL, "syslog") {
		j.Kind = "syslog"
	}
	_, sendErr := d.outbound(j)
	d.logMu.Lock()
	defer d.logMu.Unlock()
	now, err := os.ReadFile(outboxPath())
	if err != nil {
		return false, err
	}
	if sendErr == nil {
		now = bytes.TrimPrefix(now, batch)
	} else if n := bytes.Count(now, []byte("\n")); n > outboxMax {
		// A server that stays away must not fill the disk. The gap shows in "seq".
		now = bytes.Join(bytes.SplitAfter(now, []byte("\n"))[n-outboxMax:], nil)
	} else {
		return false, sendErr
	}
	if err := writeAtomic(outboxPath(), now, 0o600); err != nil {
		return false, err
	}
	return len(now) > 0, sendErr
}

/* ---------- chat ---------- */

// chat posts to Slack, Teams or anything that takes the same message. It never
// includes the command, which may hold something private. Nothing can be approved
// from a chat.
func (d *Daemon) chat(text string) {
	t, err := readTeam()
	if err != nil || t.Chat == "" {
		return
	}
	go func() {
		if _, err := d.outbound(outJob{Kind: "post", URL: t.Chat, Type: "application/json", Body: chatBody(t.Chat, text)}); err != nil {
			log.Println("the chat message was not sent:", err)
		}
	}()
}

func chatBody(to, text string) []byte {
	text = "IDBeam: " + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
	u, _ := url.Parse(to)
	var v any = map[string]string{"text": text}
	if u != nil && (strings.HasSuffix(u.Hostname(), ".logic.azure.com") || strings.HasSuffix(u.Hostname(), ".powerplatform.com") ||
		strings.HasSuffix(u.Hostname(), ".webhook.office.com")) {
		v = map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"type": "AdaptiveCard", "version": "1.4",
				"body": []any{map[string]any{"type": "TextBlock", "wrap": true, "text": text}}}}}}
	}
	b, _ := json.Marshal(v)
	return b
}

// alertAll tells every connected phone and the chat.
func (d *Daemon) alertAll(text string) {
	for _, s := range d.connected() {
		s.send(Msg{T: "alert", Text: text})
	}
	d.chat(text)
}
