# Teams

For PCs and servers that several people look after. Everything here is optional.

## Two people for chosen commands

    idbeam team example > policy.json      # edit it
    idbeam team test policy.json rahul -- systemctl stop nginx
    sudo idbeam enable                     # if sudo does not use IDBeam yet
    sudo idbeam team apply policy.json

```json
{
  "version": 1,
  "name": "Example team",
  "groups": { "admins": ["@asha", "@ben", "carol"] },
  "rules": [
    {
      "name": "production",
      "hosts": ["web-*"],
      "users": ["*"],
      "commands": ["systemctl stop *", "rm *", "reboot"],
      "approvers": "admins"
    }
  ],
  "second_timeout_seconds": 120,
  "max_access_minutes": 480,
  "allow_from": ["10.8.0.0/24"],
  "revoked": []
}
```

| Key | Meaning |
|---|---|
| `version` | Must grow with every change. An older version is refused. |
| `groups` | `@name` is an approver's phone, `name` an account on the PC. |
| `hosts`, `users` | Where and to whom the rule applies. `*` stands for anything. |
| `commands` | See below. |
| `allow_from` | Networks phones may connect from. Replaces the PC's own setting. |
| `revoked` | `@name`, an account, or a phone's key from `sudo idbeam devices`. |

Someone runs the command, enters the number and a reason on their own phone, and signs.
Then every connected member of the group sees who asked, the command, the PC and the
reason. The first to answer decides. Nobody can be their own second person, neither
with a second pairing of the same phone nor with an approver entry of the same name.
Someone with two phones can still cheat, so check who you pair as approver.

**How commands match.** The program is compared by name, wherever it is. The other words
must appear in the same order, with anything in between. So `systemctl stop *` also
catches `systemctl --no-block stop nginx`. Leave options out of patterns: `rm *`, not
`rm -rf *`.

**Ways around a rule.** Shells, editors, interpreters, file-copying tools, programs in
unusual folders and anything that touches sudo, PAM or IDBeam would make a rule
meaningless. People under a rule therefore need a second person for those too. No such
list is complete. For a firm limit, let `sudoers` allow only the commands people need.
Also check that they have no other way to become root: `NOPASSWD` entries (sudo then asks
nobody), `su`, `pkexec`, SSH as root, or membership in groups such as `docker`.

**If the service is stopped**, commands under a rule are refused, and other commands ask
for the password. Keep a way in from the console, and an emergency code.

## Approvers

    sudo idbeam pair --approver asha

pairs a colleague's phone that can only answer second requests. It cannot lock the PC, put
it to sleep, or approve anything for itself. Someone with an account on the PC goes into
the group by account name instead, with the phone they already paired.

## Emergency code

    sudo idbeam team emergency             # print it, seal it, store it

If nobody can approve, run `idbeam emergency` without sudo, give a reason and type the
code. For 15 minutes that account needs only its own phone or password. The code works
once. All connected phones, the chat and the log are told.

## Access for a limited time

    sudo idbeam access grant rahul 30m
    sudo idbeam access grant rahul 2h -- systemctl restart nginx
    sudo idbeam access list
    sudo idbeam access revoke rahul

This writes a sudoers rule with an end date, so sudo itself ends it. A root shell opened
before the end stays open.

## One policy for many PCs

On an offline computer:

    idbeam team keygen team.key
    idbeam team sign team.key policy.json > policy.signed

On each PC:

    sudo idbeam team trust PUBLICKEY
    sudo idbeam team set policy_url        # where policy.signed is served, over HTTPS

PCs look every 15 minutes. From then on they accept only policies with this signature and
a higher version. To remove someone everywhere, add them to `revoked`, raise the version,
sign, and upload. A PC that is offline follows when it is back.

## Central log and chat

    sudo idbeam team set log_url           # https://... or syslog+tls://host:6514
    sudo idbeam team set log_token         # sent as "Authorization: Bearer"
    sudo idbeam team set chat_webhook      # Slack, Microsoft Teams, Mattermost and others

The commands ask for the value, so that it does not end up in logs. HTTPS receivers get
one JSON object per line (`application/x-ndjson`) and should answer 2xx. Events wait on
the PC until the server takes them, up to 20,000. Each has a number and a hash of the one
before, so a gap shows. `sudo idbeam log verify` checks the PC's own copy.

The log contains full commands. Chat messages never do, and nothing can be approved from
a chat.

## Network and VPN

    idbeam network
    sudo idbeam set addresses pc.vpn.example,10.8.0.5
    sudo idbeam set allow_from 10.8.0.0/24,192.168.1.0/24

Phones learn a PC's addresses when they connect and use whichever answers. In the app,
open the PC and tap Test connection to see what is wrong with each. The VPN must let
phones reach PCs; many company VPNs block traffic between clients. Do not open port 47800
to the internet.
