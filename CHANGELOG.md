# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- The MD5 salt was the constant `1,2,3,4` unless the caller set `salt_source`, and the CLI never did: whoever saw one
  login could repeat it. It is random now.

### Fixed

- The pooler could not connect to a server with `scram-sha-256`, the default since PostgreSQL 14: it answered
  `unsupported authentication method 10`.
- The README and `--help` gave the wrong name for the program: it is `trysac-pg-connection-pooler`.

### Added

- SCRAM-SHA-256 on both sides, checked against PostgreSQL 14 and 17.12 with `psql` and `pgbench`. It is the default for
  clients; `ClientAuth::Md5` or `--client-auth md5` keeps the old challenge.
- Added PostgreSQL v3.0 transaction-mode connection pooler (`Pooler`, `TcpConnector`, `codec`, `md5_password`, and CLI `serve` command).
- Initial project structure from the factory utility template.
