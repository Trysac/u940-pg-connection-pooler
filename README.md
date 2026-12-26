# trysac-pg-connection-pooler

PostgreSQL transaction-mode connection pooler speaking the v3.0 wire protocol, with SCRAM-SHA-256 authentication on both sides, bounded wait queues, and server reuse at idle `ReadyForQuery`.

## Usage

```rust
use pg_connection_pooler::{ClientAuth, Config, Pooler, TcpConnector};
use std::sync::Arc;

let connector = Arc::new(TcpConnector::new("127.0.0.1:5432", Some("server-password".to_string())));
let config = Config {
    users: vec![("bench".to_string(), "pw".to_string())],
    client_auth: ClientAuth::ScramSha256, // the default
    ..Config::default()
};
let pooler = Pooler::new(config, connector);
assert_eq!(pooler.stats().clients, 0);
```

## CLI

```text
trysac-pg-connection-pooler serve --listen 127.0.0.1:6432 --server 127.0.0.1:5432 --pool-size 10 --users users.txt
```

`users.txt` has one `user:password` per line. Without `--users` any client gets in. `--client-auth md5` is for drivers
that have no SCRAM. `--server-password` is the password for the PostgreSQL server; other users of the machine can see it
in the process list.

## Protocol and Pooling Notes

- **Authentication**: clients prove their password with SCRAM-SHA-256 (or MD5), and the pooler does the same with the
  server (SCRAM-SHA-256, MD5 or cleartext, whichever the server asks for). There is no TLS, so there is no channel
  binding (`SCRAM-SHA-256-PLUS`) and queries travel in the clear: keep both legs on a trusted network.

- **Transaction pooling**: A backend connection is checked out when a client sends a query or extended-query message and returned to the idle pool only when the server emits `ReadyForQuery` with status `'I'` (idle). While the server reports `'T'` (in transaction) or `'E'` (failed transaction), the backend stays bound to that client. If a client disconnects while bound in `'T'` or `'E'`, the backend connection is closed and discarded.
- **Prepared statements**: Unnamed prepared statements in the extended query protocol work across pooled connections. Named `Parse` (`'P'`) statements are rejected with SQLSTATE `0A000`.
- **Cancel requests**: `CancelRequest` packets are accepted and dropped.
- **Session state**: Session parameters changed via `SET` remain on the backend connection and are visible to subsequent clients in transaction mode, as in `PgBouncer`.
