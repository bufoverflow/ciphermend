# Encrypting controller state

Ciphermend can encrypt bbolt **values** on a new database. The setting is optional. An unset or empty `CIPHERMEND_STATE_KEY` keeps plaintext storage for a new or legacy plaintext database. An encrypted database requires the original key on every open, including `serve`, `reconcile` and `verify-backup`.

## New deployments

1. Have your secret manager generate 32 random bytes. Store them as standard padded base64, 44 characters with no newline. Inject the stored value as `CIPHERMEND_STATE_KEY` into the controller and approved offline recovery commands. Keep an independent recovery copy in the secret manager. Losing the key makes encrypted state unrecoverable.
2. Use a private, encrypted volume for the database. Give `serve -db` a new file path and check that the service environment has the secret before first launch. Never generate a new key at each restart. Keep the key separate from GitHub, model, webhook and operator credentials. Keep it out of worker environments, source control and backups.
3. After the first review, stop the service and take an offline backup. Verify it with the same key supplied through the environment.

```sh
ciphermend verify-backup -db /secure/backups/controller.db
```

Expect `encrypted` to be `true`, a positive record count and `page_check` to be `passed`. Verification opens the snapshot read-only, checks bbolt pages and validates records. Use operator-controlled snapshots. Before restoring, confirm the backup's provenance and freshness against independent operational records. Keep one active writer and reconcile pending provider charges, registry generations and GitHub deliveries before resuming automation.

## Existing plaintext installations

**Keep the existing database and its history.** Stop the controller, copy the database to an encrypted volume, and verify the offline copy with the state key unset. Apply equivalent protection to backups. Restrict and retire superseded plaintext copies under your retention policy. Resume with the same database on the protected volume and leave the key unset. This protects storage at the volume level.

Enabling value encryption on a previously written file fails, even after deleting its buckets. bbolt can retain earlier values in free pages. Ciphermend has no in-place migration or key rotation command. Changing the environment key cannot re-encrypt the database. Do not start an existing installation with a blank database to bypass this check. Doing so discards budget reservations, deduplication records and registry history.

## Protection and limits

The root key wraps a fresh 256-bit data key for each database using AES-GCM. Each value uses AES-256-GCM with a fresh random nonce and an authenticated format version, bucket name and complete bbolt key. Repository records include the numeric repository ID in that key. This prevents copying authenticated values across databases, repositories or record types. A restored copy of the same database shares its data key.

Startup checks the wrapped key and walks current values, so its cost grows with retained data. A missing key, invalid authentication tag or mixed encrypted and plaintext records stops startup. Each encrypted value adds a version prefix plus 28 bytes for the nonce and tag. The controller counts committed seals and stops before the [Go random-nonce GCM limit](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce) of 2³² messages per key. Plan capacity across the lifetime of the data key, including any restored copies. Rollback also rolls back that counter.

Bucket names, record keys, identifiers, sizes and storage metadata remain visible. Encryption does not detect deleted records, replay of an earlier valid value at the same key, or rollback of a whole database. Continue to protect the host, process environment, volume, backup history and access logs.
