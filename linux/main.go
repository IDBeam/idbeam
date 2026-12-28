// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Touhid Shaikh

// IDBeam: approve sudo and unlock your PC from your phone or watch.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	osuser "os/user"
	"path/filepath"
	"strings"
	"syscall"
)

const version = "1.0.0"

var (
	configPath = "/etc/idbeam/config.json"
	stateDir   = "/var/lib/idbeam"
	runDir     = "/run/idbeam"
	auditPath  = "/var/log/idbeam.log"
	pamDir     = "/etc/pam.d"
	sudoersDir = "/etc/sudoers.d"
	binPath    = "/usr/local/bin/idbeam"
	vendorPAM  = []string{"/usr/lib/pam.d/polkit-1", "/usr/share/pam.d/polkit-1"}
)

const usage = `IDBeam %s - approve sudo, SSH and more from your phone or watch

Phones
  sudo idbeam pair [--user NAME]     pair a phone
  sudo idbeam devices                list phones and watches
  sudo idbeam revoke ID              remove a phone and its watch
  sudo idbeam revoke-watch ID        remove only the watch

Approvals
  idbeam check                       find out why something is not working
  idbeam diagnostics                 details for a bug report, without secrets
  sudo idbeam enable [desktop]       use IDBeam for sudo, or for desktop prompts
  sudo idbeam disable [desktop]      stop, for desktop prompts or everywhere
  sudo idbeam unblock                resume after "I didn't run this"
  idbeam clear-timers                end all timed and script approvals
  sudo idbeam watch-allow -- CMD     let the watch approve one exact command
  sudo idbeam watch-deny -- CMD      take that back

SSH and Git
  idbeam ssh-agent                   run the agent (normally a user service)
  idbeam ssh-key                     print your phone's public key
  idbeam git-setup                   print the commands for signed commits

One-time codes
  idbeam otp [NAME]                  get a code from your phone

Scripts and AI agents
  idbeam run [--title T] -- CMD      ask, then run a command
  idbeam ask [--title T] -- TEXT     only ask; exit code 0 means yes
  idbeam claude-hook                 PreToolUse hook for Claude Code

Network and VPN
  idbeam network                     addresses phones use, and who may connect
  sudo idbeam set addresses LIST     extra names or addresses, such as a VPN's
  sudo idbeam set allow_from LIST    networks phones may connect from, or any

Teams
  idbeam team                        rules that need a second person
  sudo idbeam access grant USER 30m  let someone use sudo for a limited time
  idbeam emergency                   use a one-time emergency code
  sudo idbeam log verify             check that the log was not changed

Other
  idbeam-desktop                     open the desktop app
  idbeam status | history            is it running, and what happened
  sudo idbeam decoy add|remove NAME  a fake command that alerts you when run
  sudo idbeam set KEY VALUE          timeout_seconds, number_match,
                                     script_minutes (0-120),
                                     bluetooth (on|off),
                                     walk_away (off|bluetooth|network)
`

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "daemon":
		err = runDaemon()
	case "pam":
		os.Exit(runPAM())
	case "pair":
		err = runPair(os.Args[2:])
	case "devices":
		err = runDevices()
	case "revoke", "revoke-watch":
		if len(os.Args) != 3 {
			err = errors.New("give the ID shown by: sudo idbeam devices")
			break
		}
		err = simple(ctlReq{Cmd: cmd, ID: os.Args[2]}, "Removed.")
	case "unblock":
		err = simple(ctlReq{Cmd: cmd}, "Approvals are on again.")
	case "status":
		err = simple(ctlReq{Cmd: cmd}, "The daemon is running.")
	case "enable", "disable":
		what := ""
		if len(os.Args) > 2 {
			what = os.Args[2]
		}
		if what != "" && what != "sudo" && what != "desktop" {
			err = errors.New("use: sudo idbeam " + cmd + " [sudo|desktop]")
		} else if cmd == "enable" {
			err = enable(what)
		} else {
			err = disable(what)
		}
	case "diagnostics":
		err = runDiagnostics()
	case "check":
		err = runCheck()
	case "otp":
		err = runOTP(os.Args[2:])
	case "gate":
		os.Exit(runGate())
	case "out":
		err = runOut()
	case "team":
		err = runTeam(os.Args[2:])
	case "emergency":
		err = runEmergency()
	case "access":
		err = runAccess(os.Args[2:])
	case "network":
		err = runNetwork()
	case "log":
		err = runLog(os.Args[2:])
	case "net":
		err = runNet()
	case "clear-timers":
		err = simple(ctlReq{Cmd: "clear-grants"}, "Timed and script approvals ended.")
	case "watch-allow", "watch-deny":
		err = watchCommand(cmd == "watch-allow", os.Args[2:])
	case "ssh-agent":
		err = runAgent()
	case "ssh-key", "git-setup":
		err = printSSH(cmd == "git-setup")
	case "run", "ask":
		err = runAsk(os.Args[2:], cmd == "run")
	case "claude-hook":
		err = runClaudeHook()
	case "tripped":
		// Looks like a broken command, so whoever ran it learns nothing.
		name := strings.Join(os.Args[2:], " ")
		cwd, _ := os.Getwd()
		if k, e := dial(ctlReq{Cmd: "tripped", Text: name, Cwd: cwd}); e == nil {
			k.next()
		}
		fmt.Fprintln(os.Stderr, name+": connection timed out")
		os.Exit(1)
	case "decoy":
		if len(os.Args) != 4 || os.Args[2] != "add" && os.Args[2] != "remove" {
			err = errors.New("use: sudo idbeam decoy add NAME, or remove NAME")
		} else if os.Args[2] == "add" {
			err = addDecoy(os.Args[3])
		} else {
			err = removeDecoy(os.Args[3])
		}
	case "set":
		if len(os.Args) != 4 {
			err = errors.New("use: sudo idbeam set KEY VALUE")
		} else {
			err = setOption(os.Args[2], os.Args[3])
		}
	case "overview":
		err = passThrough("overview")
	case "history":
		err = showHistory()
	default:
		fmt.Printf(usage, version)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "idbeam:", err)
		os.Exit(1)
	}
}

func runDaemon() error {
	if os.Geteuid() != 0 {
		return errors.New("the daemon must run as root")
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		return fmt.Errorf("%s: %w", configPath, err)
	}
	d, err := newDaemon(cfg, stateDir, auditPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	sock := filepath.Join(runDir, "control.sock")
	os.Remove(sock)
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o666); err != nil { // callers are checked by uid
		return err
	}
	netErr, err := d.startNet(cfg.Port)
	if err != nil {
		return err
	}
	log.Printf("idbeam %s listening on port %d", version, cfg.Port)
	go d.watchState()
	go d.watchBus()
	go d.watchPrompts()
	d.loadTeam()
	d.enforceRevoked()
	go d.sendLogs()
	go d.followPolicy()
	errc := make(chan error, 1)
	go func() { errc <- d.serveControl(ul) }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	select {
	case err := <-errc:
		return err
	case err := <-netErr:
		return err
	case <-stop:
		d.goodbye()
		return nil
	}
}

type control struct {
	c  net.Conn
	in *bufio.Scanner
}

func dial(r ctlReq) (*control, error) {
	c, err := net.Dial("unix", filepath.Join(runDir, "control.sock"))
	if err != nil {
		return nil, errors.New("the daemon is not running (try: sudo systemctl start idbeam)")
	}
	k := &control{c, bufio.NewScanner(c)}
	k.in.Buffer(make([]byte, 4096), 1<<20)
	return k, k.send(r)
}

func (k *control) send(r ctlReq) error { return json.NewEncoder(k.c).Encode(r) }
func (k *control) next() (ctlResp, error) {
	var m ctlResp
	if !k.in.Scan() {
		return m, errors.New("the daemon closed the connection")
	}
	return m, json.Unmarshal(k.in.Bytes(), &m)
}

func simple(r ctlReq, okText string) error {
	k, err := dial(r)
	if err != nil {
		return err
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	if !m.OK {
		return errors.New(m.Text)
	}
	fmt.Println(okText)
	return nil
}

// runPAM is started by pam_exec. Exit code 0 means approved; anything else
// makes PAM carry on to the normal password prompt.
func runPAM() int {
	if os.Getenv("PAM_TYPE") != "auth" {
		return 1
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	res := make(chan int, 1)
	asked := make(chan string)
	go func() {
		k, err := dial(ctlReq{Cmd: "pam", Service: os.Getenv("PAM_SERVICE"),
			User: os.Getenv("PAM_USER"), TTY: os.Getenv("PAM_TTY")})
		if err != nil {
			res <- 1
			return
		}
		for {
			m, err := k.next()
			if err != nil {
				res <- 1
				return
			}
			switch m.Event {
			case "asking":
				if m.Rule != "" {
					asked <- fmt.Sprintf("This needs two people (rule %q). First approve on your phone. Number to enter: %s  (Enter to cancel)", m.Rule, m.Number)
					continue
				}
				text := "Approve on your phone or watch.  (Enter for password)"
				if os.Getenv("PAM_SERVICE") == "polkit-1" {
					text = "Approve on your phone. To use your password, tap Deny there."
				} else if m.Script {
					text = fmt.Sprintf("Approve on your phone. To allow this whole script there, enter %s  (Enter for password)", m.Number)
				} else if m.Number != "" {
					text = fmt.Sprintf("Approve on your phone. Number to enter: %s  (Enter for password)", m.Number)
				}
				asked <- text
			case "second":
				asked <- fmt.Sprintf("You approved. Waiting for a second person: %s.  (Enter to cancel)", m.Text)
			case "queued":
				asked <- "Waiting for an earlier request to be answered.  (Enter for password)"
			case "result":
				if m.OK {
					res <- 0
				} else if m.Rule != "" {
					fmt.Printf("IDBeam: refused, %s. A password cannot replace the second person.\n", m.Text)
					res <- 1
				} else {
					if m.Text != errUnpaired.Error() && m.Text != errPassword.Error() {
						fmt.Printf("IDBeam: %s. Using your password instead.\n", m.Text)
					}
					res <- 1
				}
				return
			default:
				res <- 1
				return
			}
		}
	}()
	skip := make(chan struct{})
	restore, listening := func() {}, false
	defer func() { restore() }()
	for {
		select {
		case text := <-asked:
			// Listen for keys before inviting them, or a quick one would be lost.
			if !listening {
				listening = true
				restore = watchTerminal(os.Getenv("PAM_TTY"), func() { close(skip) })
			}
			fmt.Println(text)
		case c := <-res:
			return c
		case <-stop:
			return 1
		case <-skip:
			return 1
		}
	}
}

func runPair(args []string) error {
	asJSON := len(args) > 0 && args[0] == "--json" // used by the desktop app
	if asJSON {
		args = args[1:]
	}
	user := os.Getenv("SUDO_USER")
	if id := os.Getenv("PKEXEC_UID"); id != "" {
		if u, err := osuser.LookupId(id); err == nil {
			user = u.Username
		}
	}
	if len(args) == 2 && args[0] == "--user" {
		user = args[1]
	}
	if len(args) == 2 && args[0] == "--approver" {
		if user = "@" + strings.ToLower(strings.TrimPrefix(args[1], "@")); !approverName.MatchString(user) {
			return errors.New("use a-z, 0-9, dots and dashes in the approver's name")
		}
	}
	if user == "" || user == "root" {
		return errors.New("say which account to pair: sudo idbeam pair --user NAME")
	}
	if _, err := osuser.Lookup(user); err != nil && !isApprover(user) {
		return err
	}
	k, err := dial(ctlReq{Cmd: "pair", User: user})
	if err != nil {
		return err
	}
	stdin := bufio.NewReader(os.Stdin)
	for {
		m, err := k.next()
		if err != nil {
			return err
		}
		if asJSON {
			if m.Event == "waiting" {
				m.Number = localAddrs()
			}
			json.NewEncoder(os.Stdout).Encode(m)
			if m.Event == "code" {
				line, _ := stdin.ReadString('\n')
				if err := k.send(ctlReq{Code: strings.TrimSpace(line)}); err != nil {
					return err
				}
			}
			if m.Event == "paired" || !m.OK {
				return nil
			}
			continue
		}
		switch m.Event {
		case "waiting":
			fmt.Printf("Pairing a phone for account %q.\n\n", user)
			fmt.Printf("Open IDBeam on the phone and choose %q.\n", m.Text)
			if a := localAddrs(); a != "" {
				fmt.Printf("If it is not listed, use the same Wi-Fi or enter this address: %s\n", a)
			}
		case "code":
			fmt.Printf("\n%s wants to pair.\nType the 6-digit code shown on the phone: ", m.Text)
			line, _ := stdin.ReadString('\n')
			if err := k.send(ctlReq{Code: strings.TrimSpace(line)}); err != nil {
				return err
			}
		case "paired":
			if isApprover(user) {
				fmt.Printf("Paired with %s. It may approve for others as %s, once a team rule names that approver.\n", m.Text, user)
				return nil
			}
			fmt.Printf("Paired with %s.\nTo use it for sudo, run: sudo idbeam enable\n", m.Text)
			return nil
		default:
			return errors.New(m.Text)
		}
	}
}

func localAddrs() string {
	c, err := loadConfig(configPath)
	if err != nil {
		c = defaultConfig()
	}
	return strings.Join(c.addresses(), " or ")
}

func runDevices() error {
	k, err := dial(ctlReq{Cmd: "devices"})
	if err != nil {
		return err
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	if !m.OK {
		return errors.New(m.Text)
	}
	if len(m.Devices) == 0 {
		fmt.Println("No phones paired. Run: sudo idbeam pair")
	}
	on := set(m.Online...)
	for _, d := range m.Devices {
		state := "offline"
		if on[d.ID] {
			state = "connected"
		}
		what := "account " + d.User
		if isApprover(d.User) {
			what = "approver " + d.User
		}
		fmt.Printf("%s  %s  %s  %s  added %s  key %s\n", d.ID, d.Name, what, state, d.Added.Local().Format("2 Jan 2006"), keyID(d))
		if d.WatchKey != "" {
			fmt.Printf("  watch: %s\n", d.WatchName)
		}
	}
	return nil
}

func passThrough(cmd string) error {
	k, err := dial(ctlReq{Cmd: cmd})
	if err != nil {
		return err
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(m)
}

func showHistory() error {
	k, err := dial(ctlReq{Cmd: "history"})
	if err != nil {
		return err
	}
	m, err := k.next()
	if err != nil {
		return err
	}
	for _, h := range m.History {
		fmt.Printf("%s  %-10s %s  [%s]\n", h["time"], h["event"], h["command"], h["result"])
	}
	return nil
}

/* ---------- switching sudo over ---------- */

const (
	markBegin = "# BEGIN idbeam"
	markEnd   = "# END idbeam"
)

func pamBlock() string {
	s := markBegin + "\nauth sufficient pam_exec.so quiet stdout " + binPath + " pam\n"
	if teamOn() {
		// Refuses the password for commands that need two people.
		s += "auth requisite pam_exec.so quiet stdout " + binPath + " gate\n"
	}
	return s + markEnd + "\n"
}

// teamOn reports whether this PC follows, or is set up to follow, team rules.
func teamOn() bool {
	if _, err := os.Stat(policyPath()); err == nil {
		return true
	}
	t, err := readTeam()
	return err != nil || t.PolicyURL != ""
}

// refreshPAM rewrites the PAM lines after team rules arrive or leave.
func refreshPAM() error {
	if !usesIDBeam("sudo") {
		return nil
	}
	for _, name := range []string{"sudo", "sudo-i"} {
		p := filepath.Join(pamDir, name)
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), markBegin) {
			continue
		}
		next, err := addBlock(string(b))
		if err != nil {
			return err
		}
		if next != string(b) {
			if err := writeAtomic(p, []byte(next), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

func runLog(args []string) error {
	if len(args) != 1 || args[0] != "verify" {
		return errors.New("use: sudo idbeam log verify")
	}
	n, err := verifyLog(auditPath)
	if err != nil {
		return err
	}
	fmt.Printf("The log is complete: %d events, none changed or missing.\n", n)
	return nil
}

func stripBlock(s string) string {
	for {
		i := strings.Index(s, markBegin)
		if i < 0 {
			return s
		}
		j := strings.Index(s[i:], markEnd+"\n")
		if j < 0 {
			return s
		}
		s = s[:i] + s[i+j+len(markEnd)+1:]
	}
}

func addBlock(s string) (string, error) {
	lines := strings.SplitAfter(stripBlock(s), "\n")
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) > 0 && (f[0] == "auth" || f[0] == "-auth" ||
			f[0] == "@include" && len(f) > 1 && strings.Contains(f[1], "auth")) {
			return strings.Join(lines[:i], "") + pamBlock() + strings.Join(lines[i:], ""), nil
		}
	}
	return "", errors.New("no auth line found")
}

func enable(what string) error {
	if os.Geteuid() != 0 {
		return errors.New("run this with sudo")
	}
	st, err := os.Stat(binPath)
	if err != nil {
		return fmt.Errorf("install the program at %s first", binPath)
	}
	if s := st.Sys().(*syscall.Stat_t); s.Uid != 0 || st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must be owned by root and writable only by root", binPath)
	}
	if what == "desktop" {
		return enableDesktop()
	}
	// Without this, one approval would silently cover every sudo for 15 minutes.
	sudoers := filepath.Join(sudoersDir, "idbeam")
	rule := "# Added by IDBeam: ask for every sudo, never reuse an earlier approval.\nDefaults timestamp_timeout=0\n"
	tmp := filepath.Join(stateDir, "sudoers.tmp")
	if err := os.WriteFile(tmp, []byte(rule), 0o440); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := exec.Command("visudo", "-cf", tmp).CombinedOutput(); err != nil {
		return fmt.Errorf("sudoers check failed: %s", out)
	}
	if err := writeAtomic(sudoers, []byte(rule), 0o440); err != nil {
		return err
	}
	done := 0
	for _, name := range []string{"sudo", "sudo-i"} {
		path := filepath.Join(pamDir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		next, err := addBlock(string(b))
		if err != nil {
			fmt.Printf("Skipped %s: %v\n", path, err)
			continue
		}
		if err := writeAtomic(path, []byte(next), 0o644); err != nil {
			return err
		}
		fmt.Println("Updated", path)
		done++
	}
	if done == 0 {
		os.Remove(sudoers)
		return errors.New("no PAM file for sudo was changed")
	}
	fmt.Println("On. Keep this terminal open and test in a new one: sudo true")
	fmt.Println("Your password still works. To undo: sudo idbeam disable")
	return nil
}

const vendorMark = "# Copied by IDBeam from "

// enableDesktop adds IDBeam to polkit, which handles password prompts on the
// desktop. Newer systems keep the original file under /usr/lib, and a copy in
// /etc takes priority over it.
func enableDesktop() error {
	path := filepath.Join(pamDir, "polkit-1")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		for _, from := range vendorPAM {
			if b, err = os.ReadFile(from); err == nil {
				b = append([]byte(vendorMark+from+"\n"), b...)
				break
			}
		}
	}
	if err != nil {
		return errors.New("polkit's PAM file was not found, so desktop prompts were not changed")
	}
	next, err := addBlock(string(b))
	if err != nil {
		return err
	}
	if err := writeAtomic(path, []byte(next), 0o644); err != nil {
		return err
	}
	fmt.Println("On. Desktop password prompts now ask your phone first.")
	return nil
}

func disableDesktop() error {
	path := filepath.Join(pamDir, "polkit-1")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	next := stripBlock(string(b))
	switch {
	case next == string(b):
		return nil
	case strings.HasPrefix(next, vendorMark):
		err = os.Remove(path)
	default:
		err = writeAtomic(path, []byte(next), 0o644)
	}
	if err == nil {
		fmt.Println("Restored", path)
	}
	return err
}

func disable(what string) error {
	if os.Geteuid() != 0 {
		return errors.New("run this with sudo")
	}
	if what != "sudo" {
		if err := disableDesktop(); err != nil || what == "desktop" {
			return err
		}
	}
	for _, name := range []string{"sudo", "sudo-i"} {
		path := filepath.Join(pamDir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if next := stripBlock(string(b)); next != string(b) {
			if err := writeAtomic(path, []byte(next), 0o644); err != nil {
				return err
			}
			fmt.Println("Restored", path)
		}
	}
	if err := os.Remove(filepath.Join(sudoersDir, "idbeam")); err != nil && !os.IsNotExist(err) {
		return err
	}
	fmt.Println("Off. sudo asks for your password again.")
	return nil
}
