# Security

IDBeam decides who becomes root, so reports about it matter a lot.

**Please do not open a public issue for a security problem.** Use
[Report a vulnerability](https://github.com/IDBeam/idbeam/security/advisories/new) on GitHub. Only the
maintainers see it. Without a GitHub account, write to support@idbeam.app and ask for a
secure way to send the details.

Say what an attacker needs, what they gain, and how to repeat it. The aim is a
first answer within 7 days. Please allow 90 days for a fix before you publish. You will
be named in the release notes if you wish.

## What counts

- `sudo`, a desktop prompt, SSH login or unlock approved without a valid signature
- Getting past a rule that needs two people, or the password gate that enforces it
- Pairing or connecting without permission; reading or changing the traffic
- A signed policy accepted without a valid signature, or an older one brought back
- An ordinary account gaining root, or another account's data, through the service
- The closed phone and watch apps: the same kinds of problems, reported the same way

These are known limits and described in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md):
attacks by someone who is already root, and commands outside a two-person rule that
`sudoers` allows and that lead to root.

## Versions

Only the newest release gets fixes.

IDBeam has **not had an outside security review yet**.
