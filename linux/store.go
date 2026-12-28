// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Config struct {
	Port          int        `json:"port"`
	Timeout       int        `json:"timeout_seconds"`
	NumberMatch   string     `json:"number_match"`         // sensitive | always | never
	AutoLock      bool       `json:"auto_lock"`            // lock when the phone leaves the network
	Bluetooth     bool       `json:"bluetooth"`            // let phones connect without a network
	WalkLock      bool       `json:"walk_lock"`            // lock when the phone leaves Bluetooth range
	Addresses     []string   `json:"addresses,omitempty"`  // extra names or addresses phones should try, such as a VPN's
	AllowFrom     []string   `json:"allow_from,omitempty"` // networks phones may connect from; empty means any
	ScriptMinutes int        `json:"script_minutes"`       // how long an approved script stays approved; 0 never offers it
	Routine       [][]string `json:"watch_commands"`
}

func defaultConfig() Config {
	return Config{Port: defaultPort, Timeout: 30, NumberMatch: "sensitive", ScriptMinutes: 15,
		Routine: [][]string{{"apt", "update"}, {"apt-get", "update"}, {"dmesg"}}}
}

func loadConfig(path string) (Config, error) {
	c := defaultConfig()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	c.Routine = nil
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Timeout < 5 || c.Timeout > 120 {
		return c, errors.New("timeout_seconds must be between 5 and 120")
	}
	if c.ScriptMinutes < 0 || c.ScriptMinutes > 120 {
		return c, errors.New("script_minutes must be between 0 and 120")
	}
	if _, err := parseNetworks(c.AllowFrom); err != nil {
		return c, err
	}
	switch c.NumberMatch {
	case "sensitive", "always", "never":
	default:
		return c, errors.New("number_match must be sensitive, always or never")
	}
	return c, nil
}

type Device struct {
	ID           string    `json:"id"`
	User         string    `json:"user"`
	Name         string    `json:"name"`
	ApproveKey   string    `json:"approve_key"`
	TransportKey string    `json:"transport_key"`
	SSHKey       string    `json:"ssh_key"`
	WatchKey     string    `json:"watch_key,omitempty"`
	WatchName    string    `json:"watch_name,omitempty"`
	Added        time.Time `json:"added"`
}

type Store struct {
	mu   sync.Mutex
	path string
	devs []Device
}

func openStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "devices.json")}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.devs)
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".idbeam-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// forUser returns one account's devices.
func (s *Store) forUser(user string) []Device {
	var out []Device
	for _, d := range s.list() {
		if d.User == user {
			out = append(out, d)
		}
	}
	return out
}

func (s *Store) list() []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Device(nil), s.devs...)
}

func (s *Store) get(id string) (Device, bool) {
	for _, d := range s.list() {
		if d.ID == id {
			return d, true
		}
	}
	return Device{}, false
}

// change edits the list and keeps the edit only if it reached the disk.
func (s *Store) change(f func([]Device) ([]Device, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, err := f(append([]Device(nil), s.devs...))
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(s.path, b, 0o600); err != nil {
		return err
	}
	s.devs = next
	return nil
}

// add saves a device. The same phone pairing again replaces its old entry.
func (s *Store) add(d Device) error {
	return s.change(func(l []Device) ([]Device, error) {
		var keep []Device
		for _, v := range l {
			if v.User != d.User || v.TransportKey != d.TransportKey {
				keep = append(keep, v)
			}
		}
		return append(keep, d), nil
	})
}

func (s *Store) setWatch(id, key, name string) error {
	return s.change(func(l []Device) ([]Device, error) {
		for i := range l {
			if l[i].ID == id {
				l[i].WatchKey, l[i].WatchName = key, name
				return l, nil
			}
		}
		return nil, errors.New("no such device")
	})
}

func (s *Store) remove(id string) error {
	return s.change(func(l []Device) ([]Device, error) {
		for i := range l {
			if l[i].ID == id {
				return append(l[:i], l[i+1:]...), nil
			}
		}
		return nil, errors.New("no such device")
	})
}

// hostIdentity loads or creates the PC's certificate. Phones pin its hash.
func hostIdentity(dir string) (tls.Certificate, string, error) {
	path := filepath.Join(dir, "host.pem")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		t := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "IDBeam host"},
			NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().AddDate(30, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		kb, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		out := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})...)
		if err := writeAtomic(path, out, 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
	}
	cert, err := tls.LoadX509KeyPair(path, path)
	if err != nil {
		return cert, "", err
	}
	h := sha256.Sum256(cert.Certificate[0])
	return cert, hex.EncodeToString(h[:]), nil
}
