<img src="branding/logo.png" width="280" alt="IDBeam">

# IDBeam

[www.idbeam.app](https://www.idbeam.app)

Approve `sudo`, SSH logins and Git commits on Linux with your phone's fingerprint. Approve
routine commands from your watch, and lock or unlock the PC from either. Teams can require
a second person for chosen commands.

<img src="branding/desktop.png" width="640" alt="The IDBeam desktop app">

> **Version 1.0 has not had an outside security review.** Try it on your own machine first,
> and keep a root terminal open while you set it up.

This repository holds everything that runs on the PC, and the protocol code the apps use:

| Folder | What | Licence |
|---|---|---|
| `linux/` | Service, command line, sudo hook, SSH agent (Go, no dependencies) | GPL-3.0 |
| `desktop/` | Desktop app (Python and Qt) | GPL-3.0 |
| `core/` | Protocol, pairing and parsing used by the phone and watch apps (Kotlin) | Apache-2.0 |
| `website/` | The public page | GPL-3.0 |
| `docs/` | [Teams and VPN](docs/TEAMS.md), [security model](docs/SECURITY-MODEL.md), [protocol](docs/PROTOCOL.md) | GPL-3.0 |

The phone and watch apps are not open source. The PC checks every signature itself, and
`core/` shows what the apps send, but you trust the app to show you each request honestly.

## 1. Install

Download the `.deb` for Kali, Debian or Ubuntu from [Releases](https://github.com/IDBeam/idbeam/releases), then:

    sudo apt install ./idbeam_*_amd64.deb

Or build it:

    sudo apt install golang-go python3-pyqt6
    cd linux && sudo ./install.sh        # add --server for no desktop app

This does not change `sudo` yet. It removes earlier versions named BioGate, DroidAuth or
Countersign. If you use a firewall, open port 47800 (TCP and UDP) for your local network or
VPN only. If the service does not start, `sudo idbeam check` says why.

## 2. Pair

Install the IDBeam app on an Android phone (11 or newer) with a fingerprint reader. Open
IDBeam on the PC and click Pair a phone, or run:

    sudo idbeam pair

Choose the PC on the phone, then type the phone's 6-digit code into the terminal. For a
Wear OS 3 watch, tap Add watch on the phone, then Add this watch on the watch.

## 3. Turn it on for sudo

**First open a second terminal and run `sudo -s` in it.** Keep it open until you have
tested, so that you can always undo the change.

    sudo idbeam enable
    sudo true              # in a new terminal
    sudo idbeam disable    # to undo

Your password always works, except for commands under a two-person rule: press Enter at the
prompt to skip the phone. If anything does not work, run `idbeam check`.

`enable` also sets sudo's `timestamp_timeout` to 0. Otherwise approving one harmless command
would allow any command in that terminal for the next 15 minutes. The cost is that password
users are asked every time as well.

## Desktop password prompts

    sudo idbeam enable desktop

lets your phone approve the password windows that programs open (polkit). The phone
shows polkit's own description, such as "Authentication is required to install
software", and the command when there is one. IDBeam reads this from the system bus
and ignores look-alikes from other programs. If several prompts are open at once it
does not guess, and asks you to read the window instead.

## PC status, lock, sleep and wake

The phone and watch show whether each PC is locked, unlocked, asleep, shut down or
not reachable. From the phone you can lock, unlock and put it to sleep. Wake up
appears only if a wired network card has Wake-on-LAN turned on.

- **Phone:** add the IDBeam tile to Quick Settings, or the widget to your home screen,
  for one-tap lock and unlock.
- **Watch:** add the IDBeam tile next to your watch face.

## Several PCs, and servers

One phone works with any number of PCs. To approve `sudo` on a server, install it
there and pair by address:

    sudo ./install.sh --server
    sudo idbeam pair --user NAME

The phone must be able to reach port 47800 on the server, over your network or a VPN.
See [Network and VPN](docs/TEAMS.md#network-and-vpn). Do not open that port to the internet.

## Bluetooth

Turn it on in the desktop app under Settings, or:

    sudo idbeam set bluetooth on

Then open the PC in the phone app and tap Allow Bluetooth. The phone uses it when no
shared network reaches the PC. To pair without any network, first pair the phone and
PC in the normal Bluetooth settings, then choose "No shared Wi-Fi? Use Bluetooth" in
the app.

The link is protected by the same encryption and keys as on Wi-Fi. It does not rely on
Bluetooth's own security, so other devices in range can knock, but not get in.

### Lock when you walk away

    sudo idbeam set walk_away bluetooth     # or: network, off

The phone then keeps a quiet Bluetooth link open. When it breaks and does not return
within about 12 seconds, the PC locks. Expect:

- **Range, not distance.** The link often holds for 10 metres or more, and walls shorten
  it. It cannot tell the next desk from the next room.
- **A delay.** Bluetooth itself takes up to about 20 seconds to notice.
- **Locks when the phone's Bluetooth or battery goes off**, but not when you switch off
  Bluetooth on the PC.
- **No automatic unlocking.** Being near is not proof that you are at the keyboard.
- **Some extra battery use** on the phone.

USB tethering also works without Wi-Fi: it puts the phone and PC on their own network.

## One-time codes

The phone app is also an authenticator. Under Codes, scan a website's QR code or type
its key. "Transfer accounts" codes from Google Authenticator work too.

    idbeam otp github        # prints the code after your fingerprint

Codes are encrypted on the phone. **Save a backup**: without one, losing the phone
means losing the codes. The backup file opens only with its password.

Keeping codes and approvals on one phone is convenient, but puts more behind one
device. For your most important accounts, keep the website's recovery codes on paper.

## SSH and Git

The phone holds an SSH key that never leaves it. In the desktop app, open SSH and
agents, turn the agent on, then copy the public key and the `~/.ssh/config` lines.
From a terminal:

    systemctl --user enable --now idbeam-ssh-agent
    idbeam ssh-key          # add this to servers, GitHub or GitLab
    idbeam git-setup        # prints the commands for signed commits

The phone reads the login name from the data it signs, so the PC cannot disguise
it. The program name and server address are only what the PC reports. A new
fingerprint on the phone destroys this key, so keep another way into your servers.

## Scripts and AI agents

    idbeam run --title "Deploy" -- ./deploy.sh

runs the command only if you approve. For Claude Code, merge the hook from the
desktop app into `~/.claude/settings.json`. Commands that look risky then ask your
phone or watch, and others follow Claude Code's normal rules. This is a
convenience, not a sandbox: a program already running as you can avoid it.

## Timed approvals, decoys and auto-lock

- **Allow this whole script** covers every sudo command in a script with one
  fingerprint and the number from the terminal. It ends when the script ends, or
  after 15 minutes (`sudo idbeam set script_minutes 30`, or 0 to never offer it).
  To stop it early, use the PC's page on the phone, "End now" in the desktop app,
  or `idbeam clear-timers`. Every command is
  recorded in /var/log/idbeam.log; the activity list shows only a summary.
  While it lasts the script can do anything as root, so use it only for scripts
  you trust. Root shells and commands that mention sudo rules, passwords, SSH
  settings or IDBeam still ask, but that is a safety net for honest scripts, not
  a barrier against hostile ones. It is offered only for a script started from a
  terminal with job control, and never inside an editor, tmux or an AI agent.
- **Approve for 10 minutes** lets one exact command run again from the same
  terminal session and folder. Shells, risky commands and programs outside the
  system folders cannot be timed. `idbeam clear-timers` ends them.
- **Decoys** are fake commands that alert your phone when run:
  `sudo idbeam decoy add show-passwords`.
- **Auto-lock** (off by default) locks the PC when you leave. See Bluetooth below.

## Who may approve what

| Request | Watch | Phone |
|---|---|---|
| Exact commands in `watch_commands` | tap | fingerprint |
| Unlock PC | tap | fingerprint |
| Desktop password prompt, one-time code | deny only | fingerprint |
| A script or AI agent asking | tap | fingerprint |
| SSH login, Git signature | deny only | fingerprint |
| Any other command | deny only | fingerprint |
| Shells, `rm`, `dd`, PAM or sudoers files and similar | deny only | fingerprint and the number from the terminal |

The PC enforces this, not the apps. Change the watch list in the
desktop app under Rules, or with `sudo idbeam watch-allow -- COMMAND`. Keep it
short, and never add a command that can start a shell or an editor.

## Teams

Two-person approval, approver phones, emergency codes, access for a limited time, one signed
policy for many PCs, a central log and chat messages: see [docs/TEAMS.md](docs/TEAMS.md).

## Security

[docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) says what IDBeam protects against and what it
does not. Report problems privately, as described in [SECURITY.md](SECURITY.md).

## Commands

Run `idbeam` for the full list. To remove everything: `sudo apt purge idbeam`, or
`sudo ./linux/uninstall.sh` if you used install.sh.

## Licence

Copyright (C) 2026 Touhid Shaikh. The PC side is licensed under [GPL-3.0](LICENSE) only, and
`core/` under [Apache-2.0](core/LICENSE). Companies that need other terms can ask for a
commercial licence: support@idbeam.app. The name and logo are not covered: see [TRADEMARKS.md](TRADEMARKS.md).
To contribute, see [CONTRIBUTING.md](CONTRIBUTING.md).
