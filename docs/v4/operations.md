# Identity management, migration and recovery

Use placeholders below only for newly created, protected test paths. No step
should overwrite a v3 installation. Keep binaries versioned. The server defaults
to loopback. The client needs an explicit address and CA at enrollment.

## 1. Establish a separate administration boundary

1. Create a non-login Bob account, or use a separate Linux host that agent users
   cannot administer. Run operator commands from a trusted administrative console.
   Put Bob and the service definition in administrator-owned directories. Check
   parent permissions, ACLs, executable replacement, environment, log access,
   debugger access, scheduled jobs and backup destinations. Do not give agents
   sudo, service control or access to the Docker daemon.
2. Prepare three independent locations. `OFFLINE` holds CA signing materials
   and a protected copy of the wrapped envelope for administrative authentication.
   `SERVICE` is owned by Bob, mode 0700. `SNAPSHOT` holds a read-only copy
   of the v3 Alice vault. None is inside an agent-controlled directory.
3. Inventory all names, epochs, encrypted backups, rules and client fingerprints.
   Freeze writes before the final snapshot. Record a digest and verify its origin
   using an independent record. A valid old ciphertext can still be stale.
   Rehearse on synthetic state before handling production data.

### Preserve v3 recovery

On the isolated v3 administrator host retain the exact v3 binaries and scripts. Use the [v3.7 backup instructions](https://github.com/kaka-milan-22/AnB/blob/v3.7.0/README.md) for both sides. Verify the encrypted archives against independent hashes and restore into disposable paths. Confirm every epoch unwraps and the source vault authenticates. Keep a protected copy of the old CA and recovery material separate. Freeze writes and repeat the verified snapshot before cutover. Never run the v4 codec on v3 archives.

## 2. Prepare service state

Use a **fresh** ML-DSA-65 CA. On the offline host, run
`bob ca init --dir "$OFFLINE"`. For migration, put a protected copy of the
existing `envelope.json` there and run
`bob init --dir "$OFFLINE" --server-cert-only --host localhost,127.0.0.1`.
Include the actual service DNS SAN when remote. For a blank installation use
`bob init --dir "$OFFLINE"` once instead and create an empty staging vault
containing `{"version":1,"secrets":{}}`. Never use `--force` to migrate.

Transfer only `ca.crt`, `server.crt`, `server.key` and `envelope.json`
to the protected service directory. Never place `ca.key` there. All service files
must be owned by the service account. Use mode 0600 for private files.
On the service console run the following with the service stopped.

```sh
bob migrate-v4 --dir "$SERVICE" "$SNAPSHOT"
# Only for a migration with a legacy rules file
bob review-rules "$SNAPSHOT/exec-allowlist.rules"
```

The first command verifies every canonical key and ciphertext with the existing
master keys and name AAD, then installs the original bytes without overwriting
a destination. The second inventories v3 rules when present. All are denied
until mapped manually. A v3 argv regex, arbitrary shell or HTTP client cannot
be safely converted into a capability. Only map reviewed GitHub repository
metadata checks to `github-read`. Retire other workflows until a reviewed
consumer exists. No bulk credential conversion or old-client enrollment occurs.

## 3. Enroll a shared Agent

On the client, distribute the public CA certificate over a verified channel.

```sh
alice --profile agent identity enroll --role agent --name agent-default \
  --bob 127.0.0.1:8443 --server-name localhost --ca ./ca.crt
```

This creates a new ML-DSA-65 key and CSR under
`~/.anb-v4/profiles/agent-default/`. Enrollment only stages files.
Send client.csr (called agent.csr on the administrator host), never the Agent private key, to the administrator. Verify the
fingerprint with the enrolling operator. At the offline console run

```sh
bob sign-csr --dir "$OFFLINE" --no-pair --out agent.crt agent.csr
bob inspect agent.crt
```

Here explicit offline review and server-side leaf registration replace v3
client pairing. Verify both fingerprints independently. Install the public
certificate as `client.crt` in that profile. A certificate does not grant any rights
until registered. For a dedicated identity repeat in a new profile, for example
`--profile ci` and `--name ci`, with a different key and independently reviewed scope.

## 4. Witness Human hardware registration

The following instructions use the default Keychain provider. For Apple Silicon with device-bound representations, see the [CryptoKit variant](cryptokit.md) before enrollment.

Use a trusted Mac, independently signed Alice and a dedicated Keychain access
group restricted to that build. Verify the application identity, hardened runtime,
entitlements and absence of debugger entitlements on the actual executable.
The administrator must see the authentic UI directly. Never rely on text
forwarded by an agent. A compromised enrollment host defeats this procedure.

```sh
alice --profile human identity enroll --role human --name operator \
  --provider secure-enclave --label operator-device-1 \
  --bob 127.0.0.1:8443 --server-name localhost --ca ./ca.crt
```

The native UI asks before generating independent TLS and approval keys.
Compare the CA digest, the TLS SPKI SHA-256 and the entire approval point on
the trusted display. Record the independent values on the administrator console.
Transfer the public client.csr as human.csr from `~/.anb-v4/profiles/human/`. Reject unexpected
prompts, a changed CA, a substituted CSR or a request without witnessed creation.

```sh
bob sign-human --dir "$OFFLINE" --spki "$WITNESSED_SPKI" --out human.crt human.csr
bob inspect human.crt
```

On the Mac the administrator installs **only** the reviewed `profile.json`,
`ca.crt` and `human.crt` renamed to `client.crt` under
`/Library/AnB/profiles/human/`. Check address, SAN, identity, label, CA and
leaf. Use root-owned directories 0755 and public files 0644. No symlinks,
non-root write ACLs or writable ancestors. The label selects two protected
Keychain references. Names beginning `human-` allow additional registrations.
Never copy an existing file key into this directory. Test both signatures before
relying on the enrollment. Partial provisioning may leave an unused hardware
key. Use a fresh label and staging profile after an interrupted ceremony.

## 5. Activate and validate

Populate the [policy template](configuration.md). Protect the candidate file.
On the service console run

```sh
bob policy-check candidate.json
bob policy-apply --dir "$SERVICE" candidate.json
bob serve --dir "$SERVICE" --agent-uid "$UNTRUSTED_UID" --addr 127.0.0.1:8443
```

The UID is the numeric interactive user ID, mandatory on macOS. The service
account must differ. Use a protected password prompt. Run the checks in
[acceptance](acceptance.md). Only after validation, invalidate all legacy
access paths, retire the old listener, rotate exposed upstream credentials
and move historical encrypted copies under protected retention. Plan the
production cutover so no v3 oracle with matching keys is available to agents.
A new CA excludes legacy certificates. Explicitly record retired leaf hashes
in the revocation list. Old certificates on a still-running v3 service remain
effective there. Never silently downgrade.

## Linux Docker

Use the [Docker CLI or Compose guide](docker.md) with a verified, populated volume. Never expose the Docker socket to agents.

## Revocation, backup and recovery

For emergency removal run `bob revoke --dir "$SERVICE" ID` on the protected
console. Verify the new revision and test denial. Rotate upstream tokens after a
suspected breach. A stopped service can be quarantined at the network boundary
if the administrator credential is unavailable. Already dispatched requests may
have completed. Reconcile unknown outcomes upstream before retrying.

For a normal renewal witness fresh keys and validate new pins. Register a second
name temporarily when continuity matters. Verify access before retiring the old
identity. Keep all previous revoked leaf digests. For a lost device or changed
fingerprints, revoke first if compromise is suspected. Recover on a clean signed
client with new labels and a new CSR. Hardware private keys are never restored.
Without Touch ID v4 denies Human operations. Neither provider offers an
emergency TTY fallback or automatic provider switching.

For a running v4 Bob on a supported local Docker volume, use the
[live backup procedure](backup.md) with `backup bob --container NAME`.
Stop writes for directory and offline volume backups. Encrypt and store service state, policy,
checkpoint, revocations, vault, envelope and all required key epochs under
independent custody. Keep the CA signing backup separate. Preserve independent
current digests and test recovery into a new directory. Never use the v3 backup
scripts to restore v4. Validate ownership, certificate expiry, policy revision,
revoked hashes and snapshot digests against current offline records before
starting the isolated restore. Reapply current policy before network access.
A mismatched checkpoint requires a known-good matching pair. Do not regenerate
it from an untrusted file. Keep offline administrative envelope copies current
after authorized rotation. Never finalize an old epoch until every retained
ciphertext using it has been accounted for.

**Rollback.** Stop v4 writes and retain the latest verified snapshots. Prefer
rolling back to a known-good v4 build. To abandon a rehearsal, discard its test
service and leave v3 unchanged. After production writes, reconcile new state and
retired keys offline before any rollback. A pre-cutover snapshot loses subsequent
writes. Returning to v3 restores its weaker authorization model. Never reconnect
untrusted clients or revive revoked credentials as part of recovery.
