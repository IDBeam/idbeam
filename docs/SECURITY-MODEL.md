# Security model

## What is trusted

| Part | Runs as | Trusted with |
|---|---|---|
| `idbeam daemon` | root, few capabilities | Reads sudo's command, writes requests, checks signatures |
| `idbeam net` | `idbeam`, no privileges | Ends TLS, passes lines on. Can drop or delay, not approve |
| `idbeam out` | `idbeam`, no privileges | One HTTPS or syslog delivery, then exits |
| `idbeam pam`, `idbeam gate` | root, from sudo | Ask the daemon; refuse the password under a team rule |
| Desktop app | the user | Nothing. Changes go through polkit |
| Phone | - | Keys in secure hardware. One fingerprint, one signature |

## What it protects against

- **Someone at the keyboard** who knows neither the password nor has the phone.
- **Someone on the network.** The phone pins the PC's certificate, and the PC knows the
  phone's keys. Pairing uses a commitment and a six-digit code, so an attacker in the
  middle gets one blind guess in a million.
- **A disguised command.** The daemon reads the command from the kernel's view of sudo. The
  phone signs the exact text it shows. Unusual characters are escaped.
- **Replay and mix-ups.** Every request has a random ID, works once, names the PC and
  expires. Each kind of signature has its own label.
- **One person acting alone**, for commands under a two-person rule, within the limits below.
- **A changed policy file**, once a signing key is trusted.

## What it does not protect against

- **Someone who is already root.** They can change IDBeam, PAM or the kernel. The central
  log and the phone's own record show what happened until then.
- **Malware running as you**, which can wait for you to run sudo and race it, or change
  what your shell runs. Read the command on the phone.
- **Other ways to root**: `NOPASSWD`, `su`, `pkexec`, SSH keys for root, `docker`.
- **A clever command.** The lists of risky commands and of ways around a rule are hints.
  Only `sudoers` is a hard limit.
- **An approved script.** While it runs, it can do anything as root.
- **Two people working together**, or one person who was paired twice with two phones.
- **The closed apps.** You cannot read them. `core/` shows what they sign and send, and the
  PC checks everything it receives, but you trust the app to show you the request honestly.
- **A dishonest phone.** The PC does not yet ask for proof that a key is in hardware.

## When something fails

| Failure | Result |
|---|---|
| Service stopped, phone away, request denied | sudo asks for the password |
| The same, under a two-person rule | sudo refuses |
| Policy file unreadable | sudo refuses |
| Allowed-network list unreadable | the network process stops |
| Log server away | events wait on disk, sudo goes on |
