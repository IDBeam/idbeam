// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"errors"
	"log"
	"net"
	"strings"
	"time"
	"unicode"
)

// watchBus follows systemd-logind on the system bus, so that lock and sleep
// changes arrive at once and nothing has to be checked over and over. Without
// the bus, watchState falls back to looking every few seconds.
func (d *Daemon) watchBus() {
	for {
		err := d.followLogin()
		d.eventful.Store(false)
		if err != nil {
			log.Println("no live updates from the system bus:", err)
		}
		time.Sleep(15 * time.Second)
	}
}

const login1 = "org.freedesktop.login1"

func (d *Daemon) followLogin() error {
	b, err := dialBus(busPath)
	if err != nil {
		return err
	}
	defer b.close()
	for _, rule := range []string{
		"type='signal',sender='" + login1 + "',interface='org.freedesktop.login1.Manager'",
		"type='signal',sender='" + login1 + "',interface='org.freedesktop.DBus.Properties',path_namespace='/org/freedesktop/login1/session'",
	} {
		if _, err := b.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", rule); err != nil {
			return err
		}
	}
	release := holdSleep()
	defer func() { release() }()
	d.eventful.Store(true)
	d.lookAgain()
	for {
		m, err := b.next(time.Hour)
		if isTimeout(err) {
			continue
		}
		if err != nil {
			return err
		}
		m.closeFDs()
		if m.kind != 4 {
			continue
		}
		switch m.member {
		case "PrepareForSleep":
			// The match rule already limits this to logind itself.
			if on, ok := first[bool](m.body); ok && on {
				d.setPower("sleeping")
				time.Sleep(200 * time.Millisecond) // let the last bytes leave
				release()
			} else if ok {
				release = holdSleep()
				d.setPower("awake")
			}
		case "PropertiesChanged", "SessionNew", "SessionRemoved":
			d.lookAgain()
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func first[T any](l []any) (v T, ok bool) {
	if len(l) > 0 {
		v, ok = l[0].(T)
	}
	return
}

/* ---------- what a desktop password prompt is for ---------- */

// desktopPrompt is polkit's own description of a question it is asking.
type desktopPrompt struct {
	message, action, command string
	at                       time.Time
}

// watchPrompts listens to what polkit tells the desktop's password window. PAM
// never learns the reason for a prompt, but this conversation contains it.
func (d *Daemon) watchPrompts() {
	for {
		if err := d.followPrompts(); err != nil {
			log.Println("desktop prompts cannot be named:", err)
		}
		d.mu.Lock()
		d.prompts = map[string]desktopPrompt{}
		d.mu.Unlock()
		time.Sleep(30 * time.Second)
	}
}

const (
	polkitName  = "org.freedesktop.PolicyKit1"
	polkitAgent = "org.freedesktop.PolicyKit1.AuthenticationAgent"
)

func (d *Daemon) followPrompts() error {
	ask, err := dialBus(busPath) // a monitor may only listen, so questions need their own link
	if err != nil {
		return err
	}
	defer ask.close()
	b, err := dialBus(busPath)
	if err != nil {
		return err
	}
	defer b.close()
	if _, err := b.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.Monitoring", "BecomeMonitor", "asu",
		[]string{
			"type='method_call',interface='" + polkitAgent + "'",
			"type='method_call',interface='" + polkitName + ".Authority',member='AuthenticationAgentResponse2'",
		}, uint32(0)); err != nil {
		return err
	}
	for {
		m, err := b.next(time.Hour)
		if isTimeout(err) {
			// Keeps the other link from going stale unnoticed.
			if _, err := ask.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetId", ""); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		m.closeFDs()
		if m.kind != 1 {
			continue
		}
		if m.iface == polkitAgent {
			// Any program can send such a message. Only polkit's own counts.
			owner, err := ask.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", "s", polkitName)
			if err != nil {
				continue
			}
			if name, ok := first[string](owner.body); !ok || name != m.sender {
				continue
			}
		}
		d.notePrompt(m)
	}
}

func (d *Daemon) notePrompt(m *busMsg) {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case m.member == "BeginAuthentication" && strings.HasPrefix(m.sig, "sssa{ss}s"):
		p := desktopPrompt{at: time.Now()}
		action, _ := m.body[0].(string)
		message, _ := m.body[1].(string)
		cookie, _ := m.body[4].(string)
		details, _ := m.body[3].([]any)
		for _, e := range details {
			if kv, ok := e.([]any); ok && len(kv) == 2 {
				k, _ := kv[0].(string)
				v, _ := kv[1].(string)
				if k == "command_line" || k == "program" && p.command == "" {
					p.command = shorten(plainText(v), 300)
				}
			}
		}
		p.message, p.action = humanText(message, 300), shorten(plainText(action), 120)
		if len(d.prompts) > 50 {
			d.prompts = map[string]desktopPrompt{}
		}
		d.prompts[cookie] = p
	case m.member == "CancelAuthentication" && m.sig == "s":
		cookie, _ := m.body[0].(string)
		delete(d.prompts, cookie)
	case m.member == "AuthenticationAgentResponse2" && strings.HasPrefix(m.sig, "us"):
		cookie, _ := m.body[1].(string)
		delete(d.prompts, cookie)
	}
}

// currentPrompt returns the open prompt, but only if there is exactly one.
// With several open, nobody can tell which one PAM is asking for.
func (d *Daemon) currentPrompt() (desktopPrompt, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var found []desktopPrompt
	for k, p := range d.prompts {
		if time.Since(p.at) > 5*time.Minute {
			delete(d.prompts, k)
			continue
		}
		found = append(found, p)
	}
	if len(found) != 1 {
		return desktopPrompt{}, false
	}
	return found[0], true
}

// humanText keeps readable letters of any language, and drops control and
// direction characters that could disguise the rest.
func humanText(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' {
			r = ' '
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
		if b.Len() >= n {
			b.WriteString("...")
			break
		}
	}
	return strings.TrimSpace(b.String())
}

/* ---------- one request at a time ---------- */

const (
	maxQueue  = 4
	queueWait = 60 * time.Second
)

// takeTurn waits until the user's earlier requests are answered. A phone that
// shows two questions at once invites answering the wrong one.
func (d *Daemon) takeTurn(user string, cancel <-chan struct{}, onWait func()) (release func(), err error) {
	d.mu.Lock()
	t := d.turns[user]
	if t == nil {
		t = make(chan struct{}, 1)
		d.turns[user] = t
	}
	release = func() { <-t }
	select {
	case t <- struct{}{}:
		d.mu.Unlock()
		return release, nil
	default:
	}
	if d.queued[user] >= maxQueue {
		d.mu.Unlock()
		return nil, errBusy
	}
	d.queued[user]++
	d.mu.Unlock()
	defer func() { d.mu.Lock(); d.queued[user]--; d.mu.Unlock() }()
	if onWait != nil {
		onWait()
	}
	select {
	case t <- struct{}{}:
		return release, nil
	case <-time.After(queueWait):
		return nil, errBusy
	case <-cancel:
		return nil, errCanceled
	}
}
