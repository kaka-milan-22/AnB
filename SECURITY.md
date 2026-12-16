# AnB v4 security boundaries

## Deployment requirements

An agent can choose any CLI, profile, environment, PTY or mTLS implementation.
The trust boundary includes Bob, the OS providing process isolation, service
manager, policy administrators, CA, signed human client, its Keychain entitlements,
the upstream GitHub endpoint and the operator. See the [threat model](docs/v4/ADR-001.md).

Run Bob under a dedicated account inaccessible to agents, on the same Mac or
on a separate protected host. The account needs private storage and no login.
Administrators own the service binary, its parent directories, launch definition,
CA signing materials, enrollment workstation, backups and the policy installation
path. Keep agent accounts out of administrative groups with effective write
access. Do not delegate service control, debugger, Docker socket, passwordless
sudo, Keychain group or executable replacement rights to agent processes.
An agent-controlled VM or Docker daemon on the same laptop is not an isolation boundary.
Use a trusted service environment, including CA roots, DNS and proxy settings.

Bob checks state ownership, file types and mode, refuses an online CA key and
requires a distinct declared agent UID on macOS. This catches mistakes. These checks
cannot establish the integrity of ACLs, ancestors or deployment inputs. Never use
a same-UID Bob in this threat model. Agent-side local vault copies have no authority.
Bob's lock and checkpoint protect coordinated updates. An administrator restoring
both checkpoint and policy, or rolling back the entire device, can restore past
rights. Keep an independent latest revision, revoked hashes and snapshot digest.

## Cryptography and registration

TLS 1.3 uses X25519MLKEM768. CA, server and software agent keys remain ML-DSA-65.
Bob checks an exact two-certificate verified path, the CA algorithm, current
registration, CN, leaf DER SHA-256, SPKI SHA-256 and role-specific key algorithm.
The human P-256 leaf is signed by the ML-DSA-65 CA. **Human authentication and
approval do not provide post-quantum signature security.** Neither the hybrid key
exchange nor the CA signature changes this property.

Secure Enclave registration is a witnessed ceremony. Check the signed client and
independently compare the key identifiers on a trusted display. P-256, a CSR and
proof of possession cannot establish hardware provenance remotely. There is no
hardware attestation verifier in v4. A dishonest registrar can enroll software
keys. The two public keys must differ. Never authorize enrollment from agent logs.
A dedicated file certificate supports policy separation and revocation. Other
processes with the same UID may copy it, so logs cannot prove which application acted.

The native provider requests the current biometric set and private-key use,
disables fallback UI and creates a fresh context per signature. Biometric changes
require reenrollment. No file fallback exists. Test capabilities on the intended
signed build. See Apple's [Secure Enclave guide](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave),
[biometryCurrentSet](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset),
[LAContext](https://developer.apple.com/documentation/localauthentication/lacontext)
and [macOS Keychain requirements](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).

The [experimental CryptoKit provider](docs/v4/cryptokit.md) is limited to
isolated test environments. It stores two device-bound representations in a
private file whose SHA-256 is pinned by the administrator-installed profile.
A same-UID process can still copy the representations and solicit a Touch ID
prompt. Neither the file pin nor a valid signature authenticates the prompt
or its contents to the operator. Keep production identities separate.

## Transactions, revocation and executor

Session tickets are disabled. Go's [VerifyConnection](https://pkg.go.dev/crypto/tls#Config)
also runs on resumed handshakes. The service rereads protected policy at admission
and final commit. Each connection has one request and at most one signed proof.
The approval binds the TLS exporter, exact request and vault snapshot.
The final authorization check and consumption share the submission lock, following
[OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).
A revision change invalidates all pending approvals and tickets. The watcher checks
every 250 ms and closes connections on policy changes. Already submitted work may
have side effects. Cancellation cannot retract an upstream request. Treat missing
results and `OUTCOME_UNKNOWN` as requiring reconciliation. No automatic application retry.

Only a fixed repository metadata GET is implemented. It runs inside Bob's service
boundary. The service can see the credential. An unsafe consumer could exfiltrate
values even if output were filtered. Use narrow fine-grained upstream credentials
and restrict egress. Budget, host policy, network monitoring and backups remain
operator responsibilities. The Go runtime can retain plaintext copies.

## Human endpoints and remaining risks

Human display still exposes plaintext to the trusted client and the screen.
Screen capture, accessibility automation, debugging, compromised code signing or
operator approval of the wrong transaction remain risks. TTY checks are Defense
in Depth only. Never enable `isolated_console` on a shared workstation. It permits
approved plaintext output to files and programs, whose behavior Bob cannot verify.
Use an isolated endpoint with protected paths and binaries for those tasks.
Treat redaction as best effort. Secret metadata and audit timing reveal information.
Use encrypted storage and backups. Retire old credentials, local copies and
historical decryptors independently. An attacker holding an old envelope, matching
password and ciphertext can continue to decrypt that historical state.

## Release and recovery

The distributed macOS binaries have ad-hoc signatures. They have no Apple Developer ID signature, notarization or provisioned private Keychain access group. Validate your own hardened build and entitlements before deployment. macOS alone cannot identify the intent of a process running under the operator UID. Authenticate release checksums independently.

Protect the offline CA signing key and administrative envelope, master password and age recovery identity separately. A lost device requires new enrollment and revocation. A backup cannot restore Secure Enclave keys on a replacement device. Keep revision, checkpoint, revoked fingerprints, epoch inventory and vault digest in an independent record. Encrypted archives alone cannot detect rollback. See [disaster recovery](docs/v4/backup.md).
