// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

func termios(fd uintptr, req uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

// watchTerminal calls skip when the user presses Enter or Ctrl-C while the
// phone is being asked. pam_exec starts us in a new session, so the terminal's
// own Ctrl-C signal never arrives and we have to read the key ourselves.
// Echo is off meanwhile, so a password typed out of habit is not shown.
func watchTerminal(path string, skip func()) (restore func()) {
	nop := func() {}
	if !strings.HasPrefix(path, "/dev/") || strings.Contains(path, "..") {
		return nop
	}
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nop
	}
	const (
		tcgets  = 0x5401
		tcsetsf = 0x5404 // also drops unread input
	)
	var old syscall.Termios
	if termios(f.Fd(), tcgets, &old) != nil { // not a terminal
		f.Close()
		return nop
	}
	raw := old
	raw.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG
	raw.Cc[syscall.VMIN], raw.Cc[syscall.VTIME] = 1, 0
	if termios(f.Fd(), tcsetsf, &raw) != nil {
		f.Close()
		return nop
	}
	go func() {
		b := make([]byte, 64)
		for {
			n, err := f.Read(b)
			if err != nil {
				return
			}
			for _, c := range b[:n] {
				if c == '\r' || c == '\n' || c == 3 {
					skip()
					return
				}
			}
		}
	}()
	return func() { termios(f.Fd(), tcsetsf, &old) }
}
