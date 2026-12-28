// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Every signature starts with a different label, so a signature made for one
// purpose can never be replayed for another.
const (
	labelApprove = "IDBEAM-APPROVE-v1\n"
	labelAuth    = "IDBEAM-AUTH-v1\n"
	labelTeam    = "IDBEAM-TEAM-v1\n"
	labelWatch   = "IDBEAM-WATCH-v1\n"
	labelSAS     = "IDBEAM-SAS-v1\n"
	labelCommit  = "IDBEAM-COMMIT-v1\n"

	protocolVersion = 1
	defaultPort     = 47800
	maxFrame        = 64 * 1024
	discoverMagic   = "IDBEAM-DISCOVER v1"
)

// Msg is one line of JSON on the TLS connection, in either direction.
type Msg struct {
	T         string   `json:"t"`
	V         int      `json:"v,omitempty"`
	ID        string   `json:"id,omitempty"`
	Host      string   `json:"host,omitempty"`
	FP        string   `json:"fp,omitempty"`
	Nonce     string   `json:"nonce,omitempty"`
	Commit    string   `json:"commit,omitempty"`
	Name      string   `json:"name,omitempty"`
	User      string   `json:"user,omitempty"`
	Approve   string   `json:"approve_key,omitempty"`
	Transport string   `json:"transport_key,omitempty"`
	SSH       string   `json:"ssh_key,omitempty"`
	Device    string   `json:"device,omitempty"`
	Payload   string   `json:"payload,omitempty"`
	Decision  string   `json:"decision,omitempty"`
	Match     string   `json:"match,omitempty"`
	Signer    string   `json:"signer,omitempty"`
	Sig       string   `json:"sig,omitempty"`
	Reason    string   `json:"reason,omitempty"` // for a second person to read; signed
	Kind      string   `json:"kind,omitempty"`
	Role      string   `json:"role,omitempty"` // "presence": only shows that the phone is near
	OK        bool     `json:"ok,omitempty"`
	Watch     bool     `json:"watch,omitempty"`
	Text      string   `json:"text,omitempty"`
	State     *PCState `json:"state,omitempty"`
}

// Request is what the user is asked to approve. The device signs these exact
// bytes, so what it displayed is what the daemon verifies.
type Request struct {
	V       int         `json:"v"`
	ID      string      `json:"id"`   // 128-bit random, single use
	Host    string      `json:"host"` // certificate fingerprint
	Name    string      `json:"name"`
	Kind    string      `json:"kind"` // sudo | second | desktop | unlock | ssh | ask | otp | test
	User    string      `json:"user"`
	Command string      `json:"command"`
	Cwd     string      `json:"cwd"`
	TTY     string      `json:"tty"`
	Tier    string      `json:"tier"`   // routine | normal | sensitive
	Match   bool        `json:"match"`  // user must enter the number from the terminal
	Watch   bool        `json:"watch"`  // a watch may approve this
	Timed   bool        `json:"timed"`  // may also be approved for ten minutes
	Script  string      `json:"script"` // the script it belongs to, if that may be approved as a whole
	skip    func() bool // true if it was allowed while waiting in the queue
	Note    string      `json:"note"`   // unverified, reported by the asking program
	Data    string      `json:"data"`   // for ssh: the exact bytes to sign, base64
	Rule    string      `json:"rule"`   // the team rule that asks for a second person
	First   string      `json:"first"`  // for the second person: the phone that approved first
	Reason  string      `json:"reason"` // for the second person: why, in the words of the first
	TTL     int         `json:"ttl"`
}

type WatchEnrollment struct {
	Host  string `json:"host"`
	Nonce string `json:"nonce"`
	Key   string `json:"key"`
	Name  string `json:"name"`
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// randomDigits returns a uniformly distributed number below max.
func randomDigits(max uint32, width int) string {
	limit := (^uint32(0) / max) * max
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		if v := binary.BigEndian.Uint32(b[:]); v < limit {
			return fmt.Sprintf("%0*d", width, v%max)
		}
	}
}

func parseKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("key must be ECDSA P-256")
	}
	return ec, nil
}

func verify(keyB64, message, sigB64 string) bool {
	k, err := parseKey(keyB64)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	h := sha256.Sum256([]byte(message))
	return ecdsa.VerifyASN1(k, h[:], sig)
}

func approveMessage(decision, match, payload string) string {
	return labelApprove + decision + "\n" + match + "\n" + payload
}

// teamMessage also covers the reason, encoded so that no text can imitate the rest.
func teamMessage(match, reason, payload string) string {
	return labelTeam + match + "\n" + base64.StdEncoding.EncodeToString([]byte(reason)) + "\n" + payload
}
func authMessage(fp, nonce string) string { return labelAuth + fp + "\n" + nonce }

func pairCommit(nonce, approve, transport, ssh, name string) string {
	h := sha256.Sum256([]byte(labelCommit + nonce + "\n" + approve + "\n" + transport + "\n" + ssh + "\n" + name))
	return hex.EncodeToString(h[:])
}

// pairCode is the six-digit code shown on the phone and typed into the PC. The
// phone commits to its nonce before seeing the PC's, so someone in the middle
// gets one blind guess in a million.
func pairCode(fp, approve, transport, ssh, phoneNonce, pcNonce, name string) string {
	h := sha256.Sum256([]byte(labelSAS + fp + "\n" + approve + "\n" + transport + "\n" + ssh + "\n" +
		phoneNonce + "\n" + pcNonce + "\n" + name))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(h[:4])%1000000)
}
