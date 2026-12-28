// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

package main

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// parseNetworks reads "10.8.0.0/24" or a single address.
func parseNetworks(l []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range l {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("%q is not a network such as 10.8.0.0/24", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// fromAllowed reports whether an address may connect. An empty list allows all.
func fromAllowed(l []netip.Prefix, a net.Addr) bool {
	if len(l) == 0 {
		return true
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap().WithZone("")
	for _, p := range l {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var sharedRange = netip.MustParsePrefix("100.64.0.0/10") // used by Tailscale and others

// ownAddresses lists where phones might reach this PC: Wi-Fi, cable and VPN,
// but not the bridges that containers and virtual machines use.
func ownAddresses() []string {
	var v4, v6 []string
	is, _ := net.Interfaces()
	for _, i := range is {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		skip := false
		for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "lxc", "lxd", "vmnet", "vboxnet", "podman"} {
			skip = skip || strings.HasPrefix(i.Name, p)
		}
		if skip {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := p.Addr().Unmap()
			switch {
			case ip.Is4() && (ip.IsPrivate() || sharedRange.Contains(ip)):
				v4 = append(v4, ip.String())
			case ip.Is6() && ip.IsPrivate():
				v6 = append(v6, ip.String())
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return append(v4, v6...)
}

// addresses is what phones are told, best guess first.
func (c Config) addresses() []string {
	seen, out := map[string]bool{}, []string{}
	for _, a := range append(append([]string{}, c.Addresses...), ownAddresses()...) {
		if !seen[a] && len(out) < 8 {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func validAddress(a string) bool {
	if _, err := netip.ParseAddr(a); err == nil {
		return true
	}
	if a == "" || len(a) > 253 {
		return false
	}
	for _, r := range a {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// allowFrom is the list in force: the team's, if it has one.
func (d *Daemon) allowFrom() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.policy != nil && len(d.policy.AllowFrom) > 0 {
		return d.policy.AllowFrom
	}
	return d.cfg.AllowFrom
}

// pushNetwork hands changed settings to the network process.
func (d *Daemon) pushNetwork() {
	from := d.allowFrom()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.netIn != nil {
		d.netIn.Encode(netSwitch{d.cfg.Bluetooth, from})
	}
}

func runNetwork() error {
	k, err := dial(ctlReq{Cmd: "overview"})
	if err != nil {
		return err
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	o := m.Overview
	fmt.Printf("Port: %d (TCP, and UDP to be found on the local network)\n", o.Config.Port)
	fmt.Println("Phones try these addresses:")
	for _, a := range o.Addresses {
		fmt.Println("  " + a)
	}
	if len(o.AllowFrom) == 0 {
		fmt.Println("Phones may connect from: anywhere that reaches this PC")
	} else {
		fmt.Println("Phones may connect only from: " + strings.Join(o.AllowFrom, ", "))
	}
	for _, v := range o.Devices {
		state := "not connected"
		if v.Online {
			state = "connected over " + v.Via
		}
		fmt.Printf("%s: %s\n", v.Name, state)
	}
	fmt.Println("\nAdd a VPN name or address:  sudo idbeam set addresses pc.example.com,10.8.0.5")
	fmt.Println("Limit who may connect:      sudo idbeam set allow_from 10.8.0.0/24")
	return nil
}
