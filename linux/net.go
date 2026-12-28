// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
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

// The part that faces the network runs as a separate process with no
// privileges. It ends TLS and passes lines to the root daemon, which trusts
// none of them: every approval is a signature that the daemon checks itself
// against the request it wrote.

type netSetup struct {
	PEM       []byte `json:"pem"`
	Discovery []byte `json:"discovery"`
	netSwitch
}

// netSwitch may follow at any time, one line per change.
type netSwitch struct {
	Bluetooth bool     `json:"bluetooth"`
	AllowFrom []string `json:"allow_from"`
}

func netAccount() (uint32, uint32, error) {
	u, err := osuser.Lookup("idbeam")
	if err != nil {
		if u, err = osuser.Lookup("nobody"); err != nil {
			return 0, 0, err
		}
		log.Println("no idbeam account found, using nobody (install.sh creates one)")
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	return uint32(uid), uint32(gid), err
}

// portHolder names the program that listens on a TCP port, or returns "".
func portHolder(port int) string {
	inodes := map[string]bool{}
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, _ := os.ReadFile(p)
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) > 9 && f[3] == "0A" && strings.HasSuffix(f[1], fmt.Sprintf(":%04X", port)) {
				inodes["socket:["+f[9]+"]"] = true
			}
		}
	}
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if l, err := os.Readlink(fd); err == nil && inodes[l] {
			pid := strings.Split(fd, "/")[2]
			cmd, _ := os.ReadFile("/proc/" + pid + "/cmdline")
			argv := strings.Split(strings.TrimSuffix(string(cmd), "\x00"), "\x00")
			return fmt.Sprintf("%q (process %s)", shorten(display(argv), 120), pid)
		}
	}
	return ""
}

// startNet launches the network process and reports when it dies.
func (d *Daemon) startNet(port int) (<-chan error, error) {
	uid, gid, err := netAccount()
	if err != nil {
		return nil, err
	}
	listen := func(name string) (*net.UnixListener, error) {
		sock := filepath.Join(runDir, name)
		os.Remove(sock)
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			return nil, err
		}
		return l, os.Chmod(sock, 0o666) // the caller's uid is checked instead
	}
	l, err := listen("net.sock")
	if err != nil {
		return nil, err
	}
	bl, err := listen("bt.sock")
	if err != nil {
		return nil, err
	}
	sr, sw, err := os.Pipe() // the child reports the state of Bluetooth here
	if err != nil {
		return nil, err
	}
	tl, err := net.ListenTCP("tcp", &net.TCPAddr{Port: port})
	if errors.Is(err, syscall.EADDRINUSE) {
		if who := portHolder(port); who != "" {
			return nil, fmt.Errorf("port %d is already used by %s. Stop that program and IDBeam starts by itself", port, who)
		}
	}
	if err != nil {
		return nil, err
	}
	tf, err := tl.File()
	if err != nil {
		return nil, err
	}
	tl.Close()
	files := []*os.File{sw, tf}
	if uc, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port}); err == nil {
		if uf, err := uc.File(); err == nil {
			files = append(files, uf)
		}
		uc.Close()
	} else {
		log.Println("discovery is off:", err)
	}
	pem, err := os.ReadFile(filepath.Join(stateDir, "host.pem"))
	if err != nil {
		return nil, err
	}
	disc, _ := json.Marshal(map[string]any{"name": d.host, "fp": d.fp, "port": port})
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, "net")
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = files, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid}}
	in, err := cmd.StdinPipe() // stays open; the child exits when we do
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	for _, f := range files {
		f.Close()
	}
	from := d.allowFrom()
	d.mu.Lock()
	d.netIn = json.NewEncoder(in)
	err = d.netIn.Encode(netSetup{pem, disc, netSwitch{d.cfg.Bluetooth, from}})
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	go func() {
		lines := bufio.NewScanner(sr)
		for lines.Scan() {
			var s btStatus
			if json.Unmarshal(lines.Bytes(), &s) == nil {
				d.setBluetooth(s)
			}
		}
	}()
	errc := make(chan error, 3)
	go func() {
		cmd.Wait()
		errc <- errors.New("the network process stopped")
	}()
	serve := func(l *net.UnixListener, bt bool) {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				errc <- err
				return
			}
			if cred, err := peer(c); err != nil || cred.Uid != uid {
				c.Close()
				continue
			}
			select {
			case d.unauthed <- struct{}{}:
				go d.handleDevice(c, bt)
			default:
				c.Close()
			}
		}
	}
	go serve(l, false)
	go serve(bl, true)
	return errc, nil
}

func runNet() error {
	if os.Geteuid() == 0 {
		return errors.New("the network process must not run as root")
	}
	in := bufio.NewReader(os.Stdin)
	var s netSetup
	line, err := in.ReadBytes('\n')
	if err != nil {
		return err
	}
	if err := json.Unmarshal(line, &s); err != nil {
		return err
	}
	cert, err := tls.X509KeyPair(s.PEM, s.PEM)
	if err != nil {
		return err
	}
	l, err := net.FileListener(os.NewFile(4, "tcp"))
	if err != nil {
		return err
	}
	var doors doorkeeper
	if err := doors.set(s.AllowFrom); err != nil {
		return err
	}
	if pc, err := net.FilePacketConn(os.NewFile(5, "udp")); err == nil {
		go serveDiscovery(pc, s.Discovery, &doors)
	}
	var bluetooth atomic.Bool
	bluetooth.Store(s.Bluetooth)
	go func() {
		for {
			line, err := in.ReadBytes('\n')
			if err != nil { // the daemon is gone
				os.Exit(0)
			}
			var n netSwitch
			if json.Unmarshal(line, &n) == nil {
				bluetooth.Store(n.Bluetooth)
				if err := doors.set(n.AllowFrom); err != nil {
					os.Exit(1) // better closed than open to everyone
				}
			}
		}
	}()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	status := json.NewEncoder(os.NewFile(3, "status"))
	last := btStatus{Problem: "starting"}
	btSlots := make(chan struct{}, 8)
	go serveBluetooth(&bluetooth, func(s btStatus) {
		if s != last {
			last = s
			status.Encode(s)
		}
	}, func(c net.Conn) {
		select {
		case btSlots <- struct{}{}:
			go func() {
				defer func() { <-btSlots }()
				relay(tls.Server(c, cfg), "bt.sock")
			}()
		default:
			c.Close()
		}
	})
	slots := make(chan struct{}, 64)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		if !doors.enter(c) {
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots; doors.leave(c) }()
				relay(tls.Server(c, cfg), "net.sock")
			}()
		default:
			doors.leave(c)
			c.Close()
		}
	}
}

// doorkeeper lets phones in only from the allowed networks, and shows out those
// that are inside when the list changes.
type doorkeeper struct {
	mu     sync.Mutex
	from   []netip.Prefix
	inside map[net.Conn]bool
}

func (k *doorkeeper) set(l []string) error {
	p, err := parseNetworks(l)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.from = p
	for c := range k.inside {
		if !fromAllowed(p, c.RemoteAddr()) {
			c.Close()
		}
	}
	return nil
}

func (k *doorkeeper) enter(c net.Conn) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !fromAllowed(k.from, c.RemoteAddr()) {
		return false
	}
	if k.inside == nil {
		k.inside = map[net.Conn]bool{}
	}
	k.inside[c] = true
	return true
}

func (k *doorkeeper) leave(c net.Conn) {
	k.mu.Lock()
	delete(k.inside, c)
	k.mu.Unlock()
}

func (k *doorkeeper) allows(a net.Addr) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return fromAllowed(k.from, a)
}

func relay(c *tls.Conn, to string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if c.Handshake() != nil {
		return
	}
	c.SetDeadline(time.Time{})
	u, err := net.Dial("unix", filepath.Join(runDir, to))
	if err != nil {
		return
	}
	defer u.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(u, c); done <- struct{}{} }()
	go func() { io.Copy(c, u); done <- struct{}{} }()
	<-done
}

func serveDiscovery(pc net.PacketConn, reply []byte, doors *doorkeeper) {
	buf := make([]byte, 256)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if string(buf[:n]) == discoverMagic && doors.allows(addr) {
			pc.WriteTo(reply, addr)
		}
	}
}
