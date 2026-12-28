# IDBeam core

The part of the phone and watch apps that talks to the PC: protocol, pairing, TLS with
certificate pinning, request parsing, one-time codes and finding a PC on several
addresses. The apps themselves are not open source. This module is, so that anyone can
check what a phone shows, signs and sends.

It is plain Kotlin for the JVM and does not depend on Android. Licensed under
[Apache-2.0](LICENSE), unlike the rest of this repository.

    gradle -p core otpTest       # one-time code tests
    sudo IDBEAM_E2E=1 IDBEAM_CORE_CP="$(gradle -q -p core printTestClasspath)" \
        go test -C linux -tags e2e -run E2E .    # against the real service

The format is described in [docs/PROTOCOL.md](../docs/PROTOCOL.md).
