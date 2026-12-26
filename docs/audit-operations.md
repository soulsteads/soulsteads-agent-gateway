# Audit export, retention and alerts

**[Agent Gateway](../README.md)**  /  [All guides](guide.md)

**Goal:** preserve verifiable audit evidence independently of the live gateway. Keep the sender checkpoint and receiver archive distinct, then practice reconciliation before relying on the archive.

**On this page:** [Archive receiver](#archive-receiver) · [Schedule the exporter](#schedule-the-exporter) · [Monitor](#monitor) · [Restore and reconcile](#restore-and-reconcile) · [Disposable drill](#disposable-drill)

Run an export job beside the managed gateway and create a separate append-only archive on an operator-controlled host. The job reads the existing owner audit cursor through the gateway's private Unix socket. It stores the last acknowledged event ID, event digest and acknowledgement time in the operator SQLite database. The archive stores canonical event JSON and its SHA-256 digest keyed by deployment stream and event ID. Neither job requires audit payloads beyond the gateway's existing audit record.

## Archive receiver

Install `scripts/audit-export.py` on the receiver under administrator ownership. Keep the archive and transient SQLite journal in a directory writable only by the dedicated receiver account. Use a separate SSH key for each deployment stream and constrain each authorized key to that stream and database. For example, the receiver's `authorized_keys` entry can use:

```text
restrict,command="/usr/bin/python3 /opt/soulsteads/audit-export.py receive --stream production-one --archive /var/lib/soulsteads-audit/events.sqlite" ssh-ed25519 REPLACE_WITH_SENDER_PUBLIC_KEY
```

Use the archive host's verified SSH public host key to populate a dedicated known-hosts file on the sender. The exporter enables strict host key checking and does not use local SSH client configuration. The forced command exposes one batch append and acknowledgement operation. It provides no archive deletion or shell access to the sender key. Keep independent backups or immutable snapshots under a separate archive administrator identity.

An acknowledgement follows the receiver's durable SQLite commit. The receiver verifies the prior event digest, compares overlapping events byte for byte, rejects conflicting content or gaps, and appends new events transactionally. The acknowledgement includes the stream, original and final cursors, the digest of the exact batch and the next event anchor. A network failure after commit can therefore be retried with the same event IDs. Only the same content is accepted on overlap.

## Schedule the exporter

Run as the operator database owner with access to `GATEWAY_ADMIN_SOCKET`. Use a dedicated local owner account and supply its password in a service-owned mode-`0600` file from the service credential mechanism. Protect the export service as part of the owner boundary. The exporter uses a temporary owner session, then requests sign-out. Login and logout have normal audit records. A run takes a finite journal snapshot, while sign-out and later events are picked up on the next run.

```bash
scripts/audit-export.py export \
  --stream production-one \
  --database /var/lib/soulsteads/operators.sqlite \
  --admin-socket /run/soulsteads/admin.sock \
  --owner audit-exporter \
  --password-file /run/credentials/audit-exporter/password \
  --receiver gateway-audit@archive.example.com \
  --known-hosts /etc/soulsteads/archive_known_hosts \
  --identity-file /run/credentials/audit-exporter/ssh-key \
  --retention-days 30
```

Schedule one instance at a time, for example every five minutes. The default processes up to 10 batches of 100 events per run. Increase `--batches` when needed to catch up and size the job timeout for the interval. Alert on any nonzero exit. Keep failed export attempts and their logs on the trusted host. Fix the underlying connection or identity issue before retrying an archive integrity rejection.

Omit `--retention-days` for export without local deletion. With retention enabled, the job deletes up to 1,000 expired acknowledged rows in a transaction only after a successful catch-up and archive heartbeat. It keeps the acknowledgement anchor and the newest journal event. The preserved maximum prevents SQLite from reusing an ID after retention. Deleted rows free SQLite pages for reuse. Schedule file compaction separately during maintenance if you need to shrink the file.

## Monitor

Run `scripts/audit-health.py /etc/soulsteads/audit-health.json` from a recurring job. Exit status 2 indicates an alert. Feed the JSON alert and metrics output into the deployment's monitoring or on-call system and alert on a missed job run. Monitor the independent archive's filesystem and process separately from the gateway.

```json
{
  "database": "/var/lib/soulsteads/operators.sqlite",
  "thresholds": {
    "disk_bytes": 1073741824,
    "lag_rows": 1000,
    "lag_seconds": 900,
    "ack_seconds": 1800,
    "expiry_seconds": 604800
  },
  "disk_paths": {"logs": "/var/log/soulsteads"},
  "unix_dependencies": {"admin": "/run/soulsteads/admin.sock"},
  "https_dependencies": {"openbao": "https://bao.example.com:8200/v1/sys/health"},
  "certificate_files": {"workload_listener": "/etc/soulsteads/tls/server.pem"},
  "credential_expiry": {"example_managed_credential": 1893456000}
}
```

Set lag and acknowledgement thresholds above the export schedule and below the deployment's recovery objectives. Monitor local disk free space, unexported event count and age, and time since the last archive acknowledgement. Unix probes verify listener connectivity. HTTPS probes require a successful response over verified TLS and do not follow redirects. Certificate expiry is read from PEM files with OpenSSL. Supply credential expiration timestamps from rotation metadata and update them at rotation. The monitor requires no access to provider credentials.

## Restore and reconcile

Hold workload admission while restoring the operator database. Before starting the restored gateway, compare the restored checkpoint and its retained witness with the same off-host stream. Use `verify-restore` with `--stream`, `--database`, `--receiver`, `--known-hosts` and `--identity-file` from the exporter command. It opens the restored database read-only, checks continuity of unexported local IDs, and requires the receiver to confirm the exact archived checkpoint. Resume only after verification and the rest of the gateway restore checks succeed.

An older restore can leave the archive ahead of the local checkpoint. Starting workloads or even logging in can allocate IDs already used in the archive. If verification rejects the restore, keep admission closed and recover a database with the matching checkpoint. If that copy is unavailable, retain the original archive and escalate for incident reconciliation and an explicitly new deployment stream. Preserve both histories and record the cutover before allowing requests. Never delete or rewrite archive events to make a restored stream fit.

## Disposable drill

Build the gateway with `cargo build --locked`, then run:

```bash
PYTHONDONTWRITEBYTECODE=1 scripts/audit-drill.py
```

The drill starts an isolated gateway with a temporary operator database and admin socket. It simulates a lost acknowledgement and a failing receiver, retries an overlapping batch, rejects divergent content, verifies post-ack retention and preserved ID allocation, rejects a stale restore, and exercises disk, lag, certificate, credential and dependency alarms. This drill uses a separate local archive and the same receiver protocol without SSH. Run the transport drill on a system with OpenSSH server installed to exercise a disposable localhost daemon and generated keys. It tests successful append and overlap through a forced command, then swaps the server key on the same port and verifies that the sender refuses it.

```bash
PYTHONDONTWRITEBYTECODE=1 scripts/audit-ssh-drill.py
```

Qualify production off-host storage and alert delivery separately on designated test infrastructure.
