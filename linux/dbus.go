// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

// A small D-Bus client: just enough to register a Bluetooth profile and accept
// the connections BlueZ hands over. It runs in the unprivileged process.

type objectPath string
type variant struct {
	sig string
	val any
}

type busMsg struct {
	kind                         byte // 1 call, 2 return, 3 error, 4 signal
	serial, replyTo              uint32
	path, iface, member, errName string
	sender, dest, sig            string
	body                         []any
	fds                          []int
}

type bus struct {
	c      *net.UnixConn
	serial uint32
	buf    []byte
	fds    []int
	queue  []*busMsg // calls that arrived while waiting for a reply
}

func dialBus(path string) (*bus, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	b := &bus{c: c}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	line := func(send, want string) error {
		if _, err := io.WriteString(c, send); err != nil {
			return err
		}
		var got []byte
		for len(got) < 2 || string(got[len(got)-2:]) != "\r\n" {
			one := make([]byte, 1)
			if _, err := io.ReadFull(c, one); err != nil {
				return err
			}
			if got = append(got, one[0]); len(got) > 512 {
				return errors.New("the system bus sent something unexpected")
			}
		}
		if len(got) < len(want) || string(got[:len(want)]) != want {
			return errors.New("the system bus refused the connection")
		}
		return nil
	}
	uid := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if err = line("\x00AUTH EXTERNAL "+uid+"\r\n", "OK"); err == nil {
		if err = line("NEGOTIATE_UNIX_FD\r\n", "AGREE_UNIX_FD"); err == nil {
			if _, err = io.WriteString(c, "BEGIN\r\n"); err == nil {
				_, err = b.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "")
			}
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return b, nil
}

func (b *bus) close() {
	b.c.Close()
	for _, fd := range b.fds {
		syscall.Close(fd)
	}
	for _, m := range b.queue {
		m.closeFDs()
	}
}

func (m *busMsg) closeFDs() {
	for _, fd := range m.fds {
		syscall.Close(fd)
	}
	m.fds = nil
}

/* ---------- writing ---------- */

type encoder struct{ b []byte }

func (e *encoder) pad(n int) {
	for len(e.b)%n != 0 {
		e.b = append(e.b, 0)
	}
}
func (e *encoder) u32(v uint32) { e.pad(4); e.b = binary.LittleEndian.AppendUint32(e.b, v) }
func (e *encoder) str(s string) { e.u32(uint32(len(s))); e.b = append(append(e.b, s...), 0) }
func (e *encoder) sig(s string) { e.b = append(append(append(e.b, byte(len(s))), s...), 0) }

func (e *encoder) value(v any) {
	switch x := v.(type) {
	case string:
		e.str(x)
	case objectPath:
		e.str(string(x))
	case uint32:
		e.u32(x)
	case uint16:
		e.pad(2)
		e.b = binary.LittleEndian.AppendUint16(e.b, x)
	case bool:
		if x {
			e.u32(1)
		} else {
			e.u32(0)
		}
	case variant:
		e.sig(x.sig)
		e.value(x.val)
	case []string: // as
		e.u32(0)
		at := len(e.b) - 4
		start := len(e.b)
		for _, item := range x {
			e.str(item)
		}
		binary.LittleEndian.PutUint32(e.b[at:], uint32(len(e.b)-start))
	case map[string]variant: // a{sv}
		e.u32(0)
		at := len(e.b) - 4
		e.pad(8)
		start := len(e.b)
		for k, item := range x {
			e.pad(8)
			e.str(k)
			e.value(item)
		}
		binary.LittleEndian.PutUint32(e.b[at:], uint32(len(e.b)-start))
	default:
		panic(fmt.Sprintf("cannot send %T", v))
	}
}

func (b *bus) send(m *busMsg) error {
	b.serial++
	m.serial = b.serial
	body := &encoder{}
	for _, v := range m.body {
		body.value(v)
	}
	h := &encoder{b: []byte{'l', m.kind, 0, 1}}
	h.u32(uint32(len(body.b)))
	h.u32(m.serial)
	h.u32(0)
	field := func(code byte, sig string, v any) {
		h.pad(8)
		h.b = append(h.b, code)
		h.sig(sig)
		if sig == "g" {
			h.sig(v.(string))
		} else {
			h.value(v)
		}
	}
	if m.path != "" {
		field(1, "o", m.path)
	}
	if m.iface != "" {
		field(2, "s", m.iface)
	}
	if m.member != "" {
		field(3, "s", m.member)
	}
	if m.errName != "" {
		field(4, "s", m.errName)
	}
	if m.replyTo != 0 {
		field(5, "u", m.replyTo)
	}
	if m.dest != "" {
		field(6, "s", m.dest)
	}
	if m.sig != "" {
		field(8, "g", m.sig)
	}
	binary.LittleEndian.PutUint32(h.b[12:], uint32(len(h.b)-16))
	h.pad(8)
	_, err := b.c.Write(append(h.b, body.b...))
	return err
}

func (b *bus) call(dest, path, iface, member, sig string, args ...any) (*busMsg, error) {
	b.c.SetDeadline(time.Now().Add(10 * time.Second))
	defer b.c.SetDeadline(time.Time{})
	if err := b.send(&busMsg{kind: 1, dest: dest, path: path, iface: iface, member: member, sig: sig, body: args}); err != nil {
		return nil, err
	}
	want := b.serial
	for {
		m, err := b.read()
		if err != nil {
			return nil, err
		}
		if m.kind != 1 && m.replyTo == want {
			if m.kind == 3 {
				m.closeFDs()
				return nil, errors.New(m.errName)
			}
			return m, nil
		}
		b.queue = append(b.queue, m)
	}
}

// next returns a queued or new message, or a timeout error.
func (b *bus) next(wait time.Duration) (*busMsg, error) {
	if len(b.queue) > 0 {
		m := b.queue[0]
		b.queue = b.queue[1:]
		return m, nil
	}
	b.c.SetReadDeadline(time.Now().Add(wait))
	defer b.c.SetReadDeadline(time.Time{})
	return b.read()
}

/* ---------- reading ---------- */

const maxBusMsg = 4 << 20

func (b *bus) fill(n int) error {
	for len(b.buf) < n {
		data, oob := make([]byte, 8192), make([]byte, 256)
		k, ok, _, _, err := b.c.ReadMsgUnix(data, oob)
		if ok > 0 {
			if cs, e := syscall.ParseSocketControlMessage(oob[:ok]); e == nil {
				for _, c := range cs {
					if fds, e := syscall.ParseUnixRights(&c); e == nil {
						for _, fd := range fds {
							syscall.CloseOnExec(fd)
						}
						b.fds = append(b.fds, fds...)
					}
				}
			}
		}
		if err != nil {
			return err
		}
		if k == 0 {
			return io.EOF
		}
		b.buf = append(b.buf, data[:k]...)
	}
	return nil
}

func (b *bus) read() (m *busMsg, err error) {
	if err := b.fill(16); err != nil {
		return nil, err
	}
	if b.buf[0] != 'l' && b.buf[0] != 'B' {
		return nil, errors.New("bad message from the system bus")
	}
	d := &decoder{b: b.buf, order: binary.LittleEndian}
	if b.buf[0] == 'B' {
		d.order = binary.BigEndian
	}
	bodyLen, fieldLen := d.order.Uint32(b.buf[4:]), d.order.Uint32(b.buf[12:])
	if bodyLen > maxBusMsg || fieldLen > maxBusMsg {
		return nil, errors.New("message from the system bus is too long")
	}
	head := (16 + int(fieldLen) + 7) &^ 7
	total := head + int(bodyLen)
	if err := b.fill(total); err != nil {
		return nil, err
	}
	raw := b.buf[:total]
	b.buf = append([]byte(nil), b.buf[total:]...)
	defer func() { // the decoder panics on anything malformed
		if recover() != nil {
			m, err = nil, errors.New("malformed message from the system bus")
		}
	}()
	m = &busMsg{kind: raw[1], serial: d.order.Uint32(raw[8:])}
	d.b, d.at = raw[:16+int(fieldLen)], 12
	nfds := uint32(0)
	for _, f := range d.one("a(yv)").([]any) {
		s := f.([]any)
		v := s[1].(variant).val
		switch s[0].(byte) {
		case 1:
			m.path = string(v.(objectPath))
		case 2:
			m.iface = v.(string)
		case 3:
			m.member = v.(string)
		case 4:
			m.errName = v.(string)
		case 5:
			m.replyTo = v.(uint32)
		case 6:
			m.dest = v.(string)
		case 7:
			m.sender = v.(string)
		case 8:
			m.sig = v.(string)
		case 9:
			nfds = v.(uint32)
		}
	}
	if int(nfds) > len(b.fds) {
		return nil, errors.New("the system bus promised more files than it sent")
	}
	m.fds = append([]int(nil), b.fds[:nfds]...)
	b.fds = b.fds[nfds:]
	d.b, d.at = raw[head:], 0
	for sig := m.sig; sig != ""; {
		n := typeLen(sig)
		m.body = append(m.body, d.one(sig[:n]))
		sig = sig[n:]
	}
	return m, nil
}

type decoder struct {
	b     []byte
	at    int
	depth int
	order binary.ByteOrder
}

// typeLen returns the length of the first complete type in a signature.
func typeLen(s string) int {
	switch s[0] {
	case 'a':
		return 1 + typeLen(s[1:])
	case '(', '{':
		n := 1
		for s[n] != ')' && s[n] != '}' {
			n += typeLen(s[n:])
		}
		return n + 1
	}
	return 1
}

func (d *decoder) take(size, align int) []byte {
	d.at = (d.at + align - 1) / align * align
	v := d.b[d.at : d.at+size]
	d.at += size
	return v
}

func (d *decoder) one(sig string) any {
	if d.depth++; d.depth > 32 {
		panic("too deep")
	}
	defer func() { d.depth-- }()
	switch sig[0] {
	case 'y':
		return d.take(1, 1)[0]
	case 'b':
		return d.order.Uint32(d.take(4, 4)) != 0
	case 'n', 'q':
		return d.order.Uint16(d.take(2, 2))
	case 'i', 'u', 'h':
		return d.order.Uint32(d.take(4, 4))
	case 'x', 't':
		return d.order.Uint64(d.take(8, 8))
	case 'd':
		return math.Float64frombits(d.order.Uint64(d.take(8, 8)))
	case 's', 'o':
		n := int(d.order.Uint32(d.take(4, 4)))
		s := string(d.take(n+1, 1)[:n])
		if sig[0] == 'o' {
			return objectPath(s)
		}
		return s
	case 'g':
		n := int(d.take(1, 1)[0])
		return string(d.take(n+1, 1)[:n])
	case 'v':
		s := d.one("g").(string)
		if typeLen(s) != len(s) {
			panic("bad variant")
		}
		return variant{s, d.one(s)}
	case '(', '{':
		d.take(0, 8)
		var out []any
		for in := sig[1 : len(sig)-1]; in != ""; {
			n := typeLen(in)
			out = append(out, d.one(in[:n]))
			in = in[n:]
		}
		return out
	case 'a':
		n := int(d.order.Uint32(d.take(4, 4)))
		elem := sig[1:]
		switch elem[0] {
		case '(', '{', 'x', 't', 'd':
			d.take(0, 8)
		}
		end := d.at + n
		if end > len(d.b) {
			panic("array too long")
		}
		out := []any{}
		for d.at < end {
			out = append(out, d.one(elem))
		}
		return out
	}
	panic("unknown type")
}
