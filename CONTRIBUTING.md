# Contributing

Bug reports, ideas and code are welcome. For anything larger than a small fix, open an
issue first, so that no work is wasted.

## Building and testing

    cd linux
    go vet . && go test .
    CGO_ENABLED=0 go build -o idbeam .

The end-to-end tests change PAM and sudoers. Run them only in a throwaway virtual
machine or container:

    sudo IDBEAM_E2E=1 go test -tags e2e -run E2E -v .

## Rules for changes

- The Go code uses only the standard library. A tool that guards root should not depend
  on code nobody here has read.
- When something is unclear, refuse. A parser that meets an unknown option treats it as
  dangerous.
- Whatever faces the network runs without privileges. The root process trusts only
  signatures it checks itself.
- A change to approvals, pairing, policy or PAM needs an end-to-end test, including one
  that tries to cheat.
- The wire format in `linux/protocol.go`, `core/` and `docs/PROTOCOL.md` changes together.
- Text that users see is short and plain, and says what to do next.

## Licence of your contribution

The PC side is GPL-3.0-only and `core/` is Apache-2.0. The maintainer also offers IDBeam
under commercial terms and uses `core/` in closed apps. For that, contributions need the
short agreement in [CLA.md](CLA.md). You keep your copyright. Tick the box in the pull
request to agree.
