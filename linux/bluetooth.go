// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"errors"
	"net"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Phones find the service by this ID, so it must match Bluetooth.kt.
const btUUID = "5f1d6a52-3c0e-4b7e-9d43-1db3a0c0de01"

var (
	busPath    = "/run/dbus/system_bus_socket"
	btPath     = "/com/touhidshaikh/idbeam/profile"
	macPattern = regexp.MustCompile(`^([0-9A-F]{2}:){5}[0-9A-F]{2}$`)
)

// btStatus goes from the network process to the daemon, for display and so that
// phones know where to connect.
type btStatus struct {
	Address string `json:"address"`
	Problem string `json:"problem"`
}

type btConn struct{ *os.File }

type btAddr string

func (a btAddr) Network() string     { return "bluetooth" }
func (a btAddr) String() string      { return string(a) }
func (c btConn) LocalAddr() net.Addr { return btAddr("local") }
func (c btConn) RemoteAddr() net.Addr {
	return btAddr(c.Name())
}

// serveBluetooth offers IDBeam over Bluetooth while want is true. BlueZ owns the
// radio and passes each connection here as an open file. Connections need no
// Bluetooth pairing: TLS and IDBeam's own keys decide who gets in, exactly as on
// the network.
func serveBluetooth(want *atomic.Bool, report func(btStatus), accept func(net.Conn)) {
	for {
		if !want.Load() {
			report(btStatus{})
			time.Sleep(time.Second)
			continue
		}
		err := offerBluetooth(want, report, accept)
		if err != nil {
			report(btStatus{Problem: btProblem(err)})
			for i := 0; i < 10 && want.Load(); i++ {
				time.Sleep(time.Second)
			}
		}
	}
}

func btProblem(err error) string {
	switch t := err.Error(); {
	case strings.Contains(t, "ServiceUnknown"), strings.Contains(t, "NameHasNoOwner"):
		return "the Bluetooth service is not running"
	case errors.Is(err, os.ErrNotExist):
		return "the system bus is not available"
	default:
		return t
	}
}

func offerBluetooth(want *atomic.Bool, report func(btStatus), accept func(net.Conn)) error {
	b, err := dialBus(busPath)
	if err != nil {
		return err
	}
	defer b.close() // BlueZ withdraws the profile when we disconnect
	if _, err := b.call("org.bluez", "/org/bluez", "org.bluez.ProfileManager1", "RegisterProfile", "osa{sv}",
		objectPath(btPath), btUUID, map[string]variant{
			"Name":                  {"s", "IDBeam"},
			"Role":                  {"s", "server"},
			"Channel":               {"q", uint16(0)}, // BlueZ picks a free one
			"RequireAuthentication": {"b", false},
			"RequireAuthorization":  {"b", false},
		}); err != nil {
		return err
	}
	checked := time.Time{}
	owner := ""
	for want.Load() {
		if time.Since(checked) > 10*time.Second {
			checked = time.Now()
			who, err := b.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", "s", "org.bluez")
			if err != nil || len(who.body) != 1 {
				return errors.New("NameHasNoOwner")
			}
			if name, _ := who.body[0].(string); owner != "" && name != owner {
				return errors.New("the Bluetooth service restarted")
			} else {
				owner = name
			}
			addr, err := adapterAddress(b)
			if err != nil {
				return err
			}
			if addr == "" {
				report(btStatus{Problem: "Bluetooth is switched off on this PC"})
			} else {
				report(btStatus{Address: addr})
			}
		}
		m, err := b.next(time.Second)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return err
		}
		if m.kind != 1 {
			m.closeFDs()
			continue
		}
		reply := &busMsg{kind: 2, dest: m.sender, replyTo: m.serial}
		// Only BlueZ itself may hand over connections.
		if m.sender != owner || m.path != btPath || m.iface != "org.bluez.Profile1" {
			m.closeFDs()
			reply.kind, reply.errName = 3, "org.freedesktop.DBus.Error.AccessDenied"
		} else if m.member == "NewConnection" && len(m.fds) == 1 && strings.HasPrefix(m.sig, "oh") {
			fd := m.fds[0]
			syscall.SetNonblock(fd, true)
			dev, _ := m.body[0].(objectPath)
			accept(btConn{os.NewFile(uintptr(fd), string(dev))})
		} else {
			m.closeFDs()
		}
		if err := b.send(reply); err != nil {
			return err
		}
	}
	return nil
}

// adapterAddress returns the address of the first adapter that is switched on.
func adapterAddress(b *bus) (string, error) {
	m, err := b.call("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects", "")
	if err != nil {
		return "", err
	}
	if m.sig != "a{oa{sa{sv}}}" {
		return "", errors.New("unexpected answer from the Bluetooth service")
	}
	for _, o := range m.body[0].([]any) {
		for _, i := range o.([]any)[1].([]any) {
			if i.([]any)[0].(string) != "org.bluez.Adapter1" {
				continue
			}
			addr, on := "", false
			for _, p := range i.([]any)[1].([]any) {
				v := p.([]any)[1].(variant).val
				switch p.([]any)[0].(string) {
				case "Address":
					addr, _ = v.(string)
				case "Powered":
					on, _ = v.(bool)
				}
			}
			if on && macPattern.MatchString(addr) {
				return addr, nil
			}
		}
	}
	return "", nil
}

/* ---------- walking away (in the daemon) ---------- */

const walkGrace = 12 * time.Second // a dropped link that comes straight back is not a walk away

// near reports whether one of the account's phones is within Bluetooth range.
// The caller holds d.mu.
func (d *Daemon) near(user, id string) bool {
	for _, s := range d.presence {
		if s.dev.User == user && (id == "" || s.dev.ID == id) {
			return true
		}
	}
	for _, s := range d.sessions {
		if s.bt && s.dev.User == user && (id == "" || s.dev.ID == id) {
			return true
		}
	}
	return false
}

// linkLost runs when a phone's Bluetooth link ends.
func (d *Daemon) linkLost(dev Device) {
	if !d.config().WalkLock {
		return
	}
	time.Sleep(walkGrace)
	d.mu.Lock()
	skip := !d.cfg.WalkLock || d.power != "awake" || d.near(dev.User, "") ||
		d.btAddress == "" // switched off on the PC, by someone who is at the PC
	d.mu.Unlock()
	if _, still := d.store.get(dev.ID); skip || !still {
		return
	}
	if st := d.readState(dev.User); !st.Desktop || st.Locked {
		return
	}
	d.dropGrants(dev.User)
	err := d.loginSession(dev.User, "lock-session")
	d.audit("walk_lock", map[string]string{"user": dev.User, "device": dev.Name, "result": errText(err)})
	d.lookAgain()
}

// setBluetooth stores what the network process reports. It is not trusted with
// more than a well-formed address and a short text.
func (d *Daemon) setBluetooth(s btStatus) {
	if s.Address != "" && !macPattern.MatchString(s.Address) {
		return
	}
	d.mu.Lock()
	changed := d.btAddress != s.Address
	d.btAddress, d.btProblem = s.Address, s.Problem
	if s.Problem != "" {
		d.btProblem = printable(s.Problem)
		if len(s.Problem) > 40 {
			d.btProblem = shorten(plainText(s.Problem), 120)
		}
	}
	d.mu.Unlock()
	if changed {
		d.lookAgain()
	}
}
