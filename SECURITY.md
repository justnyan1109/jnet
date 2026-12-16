# Security policy

jnet is experimental and has not passed an external security audit. Do not
use it where a failure can cost money, health, or freedom.

## Supported versions

Security fixes target the latest release and `main`. Older tags are not
maintained.

## Reporting a vulnerability

Do not open a public issue before a fix is available.

Send a private report to the maintainer with:

- affected version, tag, and commit;
- platform and build options;
- steps to reproduce;
- a minimal reproducer or packet capture if possible;
- impact assessment (confidentiality, integrity, availability);
- whether the issue is already public.

If a private channel is not available, open a GitHub security advisory for the
repository instead of a regular issue.

## What is in scope

- link and session handshakes;
- AEAD, replay, ratchet, and rekey logic;
- Ironwood and route parsers;
- TCP/UDP/QUIC transports;
- identity file and Argon2id handling;
- local HTTP/Unix API and token checks;
- config (Lua sandbox)/JSON API/wire parsers;
- rate limits and queue bound handling;
- release hardening and dependency packaging.

## What is out of scope

- the messenger application and its protocol;
- federations, blind storage, PoW, and anonymity guarantees;
- TUN/SOCKS and the host operating system;
- hardware key storage;
- denial of service that requires unlimited resources or a global network
  adversary.

## Disclosure

The maintainer will acknowledge a report, reproduce it, prepare a fix, and
coordinate disclosure. Please give reasonable time for a release before
publishing details.
