# Protocol, version 1

`linux/protocol.go` and `core/` implement this. The phone connects to the PC on TCP port
47800, or over a Bluetooth serial connection (service
`5f1d6a52-3c0e-4b7e-9d43-1db3a0c0de01`). Both carry TLS 1.3, in which the PC shows a
self-signed certificate. Its SHA-256 hash, in hex, is the PC's **fingerprint**.

Inside TLS, each message is one line of JSON of at most 64 KiB, with its type in `t`.
Keys are ECDSA P-256, as base64 of the DER public key. Signatures are ECDSA with SHA-256,
as base64 of the DER form. Nonces are 32 random bytes in hex.

## Finding a PC

The phone sends `IDBEAM-DISCOVER v1` by UDP broadcast to port 47800. PCs answer
`{"name", "fp", "port"}`. Nothing in the answer is trusted.

## Greeting

    PC:    {"t":"hello","v":1,"host":NAME,"fp":FINGERPRINT,"nonce":N}

## Pairing

Only while `idbeam pair` runs, and once per run.

    Phone: {"t":"pair_commit","commit":C}
    PC:    {"t":"pair_nonce","nonce":NP}
    Phone: {"t":"pair_reveal","nonce":NH,"name":...,"approve_key":A,"transport_key":T,"ssh_key":S}
    PC:    {"t":"pair_ok","device":ID,"user":ACCOUNT}     or {"t":"error"}

`C` is the hex SHA-256 of `IDBEAM-COMMIT-v1\n`, then `NH`, `A`, `T`, `S` and the name, joined
by `\n`. Both sides compute the code from the SHA-256 of `IDBEAM-SAS-v1\n`, then the
fingerprint the phone saw, `A`, `T`, `S`, `NH`, `NP` and the name, joined by `\n`: the first
four bytes as a big-endian number, modulo 1,000,000. The phone shows it and the user types
it on the PC. An account that starts with `@` is an approver.

## Connecting

    Phone: {"t":"auth","device":ID,"sig":SIGN(T, "IDBEAM-AUTH-v1\n" FINGERPRINT "\n" N)}
    PC:    {"t":"ready","user":ACCOUNT,"watch":BOOL}      or {"t":"error","text":"not_paired"}

With `"role":"presence"` the connection only shows that the phone is near. The PC sends
`ping`, and the phone answers `pong`.

## Requests

    PC:    {"t":"request","id":ID,"payload":P}
    Phone: {"t":"seen","id":ID}
    Phone: {"t":"respond","id":ID,"decision":D,"match":M,"signer":"phone","sig":S,"reason":R}
    PC:    {"t":"result",...}  and  {"t":"cancel","id":ID}

`P` is a JSON object **as a string**. The phone shows what it reads from `P` and signs `P`
byte for byte. It must refuse a payload whose `host` is not the fingerprint it is
connected to.

| Field | Meaning |
|---|---|
| `kind` | `sudo`, `second`, `desktop`, `unlock`, `ssh`, `ask`, `otp`, `test` |
| `id`, `host`, `name`, `user` | One-time ID, fingerprint, PC name, account |
| `command`, `cwd`, `tty`, `tier` | What runs, where, and how risky it looks |
| `match` | The user must enter the number from the terminal |
| `watch`, `timed`, `script` | A watch may answer; ten minutes, or this whole script, may be allowed |
| `rule`, `first`, `reason` | Two-person rule; for `second`, whose phone was first, and why |
| `note`, `data`, `ttl` | Unverified text; bytes to sign for SSH; seconds to live |

| Decision | Signed text |
|---|---|
| `approve`, `approve-10m`, `approve-script` | `IDBEAM-APPROVE-v1\n` D `\n` M `\n` P |
| `approve-team` (first of two people) | `IDBEAM-TEAM-v1\n` M `\n` base64(R) `\n` P |
| `approve` for `ssh` | the bytes in `data`, with the SSH key |
| `deny`, `report` | nothing; refusing needs no proof |

`M` is the number if one is needed, the code for `otp`, and empty otherwise. The second
person answers a `second` request with a plain `approve`.

## Other messages

| Message | From | Meaning |
|---|---|---|
| `state` | PC | Power, lock, `bt`, `walk`, `sudo`, `script`, `addrs`, `port` |
| `alert` | PC | Text to show at once |
| `action` | phone | `lock`, `unlock`, `sleep`, `end-grants`. Ignored from approvers |
| `enroll_watch`, `remove_watch` | phone | Watch key, signed with label `IDBEAM-WATCH-v1\n` |
| `unpair` | phone | Forget this phone |

## Signed policies

`{"policy": base64(FILE), "sig": base64(SIG)}`, where `SIG` is Ed25519 over
`IDBEAM-POLICY-v1\n` followed by the exact bytes of the policy file.
