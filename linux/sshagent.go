// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"crypto/ecdsa"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// The SSH agent runs as the user and holds no keys. It turns ssh's requests
// into questions for the phone, where the private key lives.

const sshAlg = "ecdsa-sha2-nistp256"

func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func sshMpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshString(b)
}

func takeString(b []byte) (s, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("short SSH data")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("short SSH data")
	}
	return b[4 : 4+n], b[4+n:], nil
}

func sshBlob(k *ecdsa.PublicKey) ([]byte, error) {
	e, err := k.ECDH()
	if err != nil {
		return nil, err
	}
	point := e.Bytes()
	out := sshString([]byte(sshAlg))
	out = append(out, sshString([]byte("nistp256"))...)
	return append(out, sshString(point)...), nil
}

// describeSSH says what a signature would be used for, and refuses anything
// that is not an SSH login or an ssh-keygen signature (which Git uses).
func describeSSH(data []byte) (string, error) {
	bad := errors.New("this is not an SSH login or a file signature")
	if strings.HasPrefix(string(data), "SSHSIG") {
		ns, _, err := takeString(data[6:])
		if err != nil {
			return "", bad
		}
		if string(ns) == "git" {
			return "Sign a Git commit or tag", nil
		}
		return "Sign a file (" + printable(string(ns)) + ")", nil
	}
	_, rest, err := takeString(data)
	if err != nil || len(rest) < 1 || rest[0] != 50 { // SSH_MSG_USERAUTH_REQUEST
		return "", bad
	}
	user, rest, err := takeString(rest[1:])
	if err != nil {
		return "", bad
	}
	service, rest, err := takeString(rest)
	if err != nil || string(service) != "ssh-connection" {
		return "", bad
	}
	method, _, err := takeString(rest)
	if err != nil || !strings.HasPrefix(string(method), "publickey") {
		return "", bad
	}
	return "SSH login as " + printable(string(user)), nil
}

func agentSocket() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	return filepath.Join(dir, "idbeam-ssh.sock")
}

type phoneKey struct {
	name, spki string
	blob       []byte
}

func phoneKeys() ([]phoneKey, error) {
	k, err := dial(ctlReq{Cmd: "ssh-keys"})
	if err != nil {
		return nil, err
	}
	defer k.c.Close()
	m, err := k.next()
	if err != nil {
		return nil, err
	}
	var out []phoneKey
	for _, d := range m.Devices {
		pub, err := parseKey(d.SSHKey)
		if err != nil {
			continue
		}
		blob, err := sshBlob(pub)
		if err != nil {
			continue
		}
		out = append(out, phoneKey{d.Name, d.SSHKey, blob})
	}
	return out, nil
}

func (k phoneKey) line() string {
	return sshAlg + " " + base64.StdEncoding.EncodeToString(k.blob)
}

func (k phoneKey) comment() string {
	return "idbeam-" + strings.ReplaceAll(strings.ToLower(k.name), " ", "-")
}

func runAgent() error {
	if os.Getuid() == 0 {
		return errors.New("run the SSH agent as yourself, not as root")
	}
	path := agentSocket()
	os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	fmt.Println("SSH agent ready at", path)
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return err
		}
		go serveAgent(c)
	}
}

func serveAgent(c *net.UnixConn) {
	defer c.Close()
	cred, err := peer(c)
	if err != nil || int(cred.Uid) != os.Getuid() {
		return
	}
	caller := ""
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", cred.Pid)); err == nil {
		caller = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
	}
	for {
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(head[:])
		if n == 0 || n > 256*1024 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		reply := []byte{5} // SSH_AGENT_FAILURE
		switch msg[0] {
		case 11: // list keys
			if keys, err := phoneKeys(); err == nil {
				reply = binary.BigEndian.AppendUint32([]byte{12}, uint32(len(keys)))
				for _, k := range keys {
					reply = append(append(reply, sshString(k.blob)...), sshString([]byte(k.comment()))...)
				}
			}
		case 13: // sign
			if sig, err := agentSign(msg[1:], caller); err == nil {
				reply = append([]byte{14}, sshString(sig)...)
			} else {
				fmt.Fprintln(os.Stderr, "idbeam: SSH signature:", err)
			}
		}
		if _, err := c.Write(sshString(reply)); err != nil {
			return
		}
	}
}

func agentSign(b []byte, caller string) ([]byte, error) {
	blob, rest, err := takeString(b)
	if err != nil {
		return nil, err
	}
	data, _, err := takeString(rest)
	if err != nil {
		return nil, err
	}
	keys, err := phoneKeys()
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if string(key.blob) != string(blob) {
			continue
		}
		k, err := dial(ctlReq{Cmd: "ssh-sign", Key: key.spki, Data: base64.StdEncoding.EncodeToString(data), Text: caller})
		if err != nil {
			return nil, err
		}
		defer k.c.Close()
		m, err := k.next()
		if err != nil {
			return nil, err
		}
		if !m.OK {
			return nil, errors.New(m.Text)
		}
		return sshSignature(m.Sig)
	}
	return nil, errors.New("unknown key")
}

// sshSignature converts the phone's DER signature to SSH's format.
func sshSignature(b64 string) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	var v struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		return nil, err
	}
	return append(sshString([]byte(sshAlg)), sshString(append(sshMpint(v.R), sshMpint(v.S)...))...), nil
}

func printSSH(git bool) error {
	keys, err := phoneKeys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("no phone is paired")
	}
	if git {
		fmt.Printf("git config --global gpg.format ssh\n"+
			"git config --global gpg.ssh.program "+filepath.Join(filepath.Dir(binPath), "idbeam-ssh-keygen")+"\n"+
			"git config --global user.signingkey \"key::%s\"\n"+
			"git config --global commit.gpgsign true\n", keys[0].line())
		return nil
	}
	for _, k := range keys {
		fmt.Println(k.line(), k.comment())
	}
	return nil
}
