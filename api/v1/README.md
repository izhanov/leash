# Leash API Contracts (`v1`)

This directory defines the public contracts of `leashd` for integrating with
custom collectors, SIEM pipelines, and monitoring/admin UIs.

```
leashd (host)
  ├── stdout (JSONL) ──────────────────────────► event.schema.json
  ├── --policy (YAML) ◄────────────────────────  policy.schema.json
  └── --cloud (gRPC) ──► Your Collector / UI ◄─  ingest.proto
```

## Contract Files

| File | Format | Purpose |
|---|---|---|
| [`ingest.proto`](ingest.proto) | Protobuf / gRPC | Contract between `leashd` and any collector/admin backend: batch event ingestion (`Push`) and policy distribution + status feedback (`GetPolicy`). |
| [`event.schema.json`](event.schema.json) | JSON Schema 2020-12 | Schema of each JSONL line printed by `leashd` to `stdout`. |
| [`policy.schema.json`](policy.schema.json) | JSON Schema 2020-12 | Schema of the local YAML policy file passed to `--policy` / `LEASH_POLICY`. |

## 1. Connecting Any Collector / Admin UI (`ingest.proto`)

`leashd` acts as a gRPC **client** when `--cloud` (`LEASH_CLOUD`) is set. To
build your own monitoring backend and admin UI in any language, implement the
two RPCs of `leash.v1.Ingest`:

- **Authentication**: Every RPC carries metadata `authorization: Bearer <key>`
  read from `--cloud-key-file` (default `/etc/leash/key`).
- **`Push(PushRequest) returns (PushResponse)`**:
  - Receives a batch of `Event` messages with `Host` metadata, `dropped` count,
    and `sent_classes`.
  - On error, `leashd` retries the same batch. Deduplicate using
    `(instance_id, seq)`.
- **`GetPolicy(PolicyRequest) returns (PolicyResponse)`**:
  - `leashd` polls roughly once per second with `have` (its current policy
    version), `enforcer` (`lsm` or `kill`), `capabilities` (e.g. `file`,
    `file.glob`, `file.globstar`), and `status` (`PolicyStatus`).
  - Return `unchanged: true` when `have` matches the latest version; otherwise
    return the new `version` and `rules`.
- **Capabilities**: Set `Rule.requires` to every capability needed by a rule
  (`file`, `file.glob`, `file.globstar`, `subject.agents`). An older `leashd`
  that lacks any listed capability skips the rule safely and reports
  `RULE_STATE_UNSUPPORTED`.

Generate server stubs in Go, TypeScript, Ruby, Python, or Rust directly from
`api/v1/ingest.proto` using `buf` or `protoc`.

## 2. Consuming JSONL Directly (`event.schema.json`)

Without a gRPC collector, `leashd` emits newline-delimited JSON to `stdout`
(captured by `journald` under systemd or pod logs in Kubernetes). Ship it to
Vector, Fluent Bit, Loki, ClickHouse, or any custom consumer and validate
against `api/v1/event.schema.json`.

## 3. Local Policy File (`policy.schema.json`)

When running with `--policy` (`LEASH_POLICY`) instead of a collector, validate
the YAML rules file against `api/v1/policy.schema.json`. `leashd` watches the
file and reloads rules automatically when it changes.
