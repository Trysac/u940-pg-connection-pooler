# Use the RustCrypto crates for SCRAM-SHA-256

- Status: accepted
- Date: 2026-12-26

## Context

PostgreSQL has used `scram-sha-256` by default since version 14, and the pooler could not connect to such a server.
The library had no dependencies: it carries its own MD5, which PostgreSQL's old challenge needs. SCRAM needs SHA-256,
HMAC, PBKDF2, SASLprep, a comparison in constant time and random bytes from the operating system.

## Decision

Depend on `sha2`, `hmac`, `pbkdf2`, `subtle`, `getrandom`, `base64` and `stringprep`. The exchange itself, about 200
lines, stays in `src/scram.rs`, because the available crates implement only the client role.

## Consequences

- The library is no longer free of dependencies.
- The security of the login does not rest on cryptography written here.
- Channel binding is not implemented: it needs TLS, which the pooler does not speak.
