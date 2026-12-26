# Security Policy and Threat Model

## Threat Model

- **Oversized frame denial-of-service**: Every `read_startup` and `read_message` call validates the 4-byte wire length prefix against `Config::max_message_bytes` (default 16 MiB) before allocating the payload buffer, rejecting oversized frames with `PoolError` (`message_too_large`) and SQLSTATE `08P01`.
- **Connection and queue exhaustion**: Concurrent client sessions are bounded by `Config::max_clients` (rejecting excess clients with SQLSTATE `53300`), and backend connections are bounded by `Config::pool_size` with `Config::pool_timeout` wait limits.
- **Transaction state isolation**: A backend connection in state `'T'` or `'E'` is never returned to the idle pool; if the client disconnects mid-transaction, the backend connection is terminated and discarded.
- **Client authentication**: SCRAM-SHA-256 by default, with a random salt and nonce per login, so a captured login cannot be repeated. An unknown user costs the same work and gets the same error as a wrong password. With `ClientAuth::Md5` the 4-byte salt is random too; MD5 is weak against guessing the password from a captured login.
- **Server authentication**: with SCRAM the connection is used only after the server proves that it knows the password. The pooler also answers an MD5 or cleartext request, so an attacker who can replace the server can ask for the password itself: there is no TLS to prevent it.
- **Work and memory before login**: a client that has not logged in can send messages of up to 64 KiB, and a server can ask for at most 1,000,000 SCRAM iterations.
- **Credential redaction**: `PoolError`'s `Display` implementation never includes passwords or SQL query payloads.
