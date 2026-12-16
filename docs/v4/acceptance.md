# Release acceptance checklist

Run only with test identities, an isolated Bob and synthetic values. Record
platform, binary hash, signing identity, UTC timestamp and result. Avoid
capturing any secret or reusable proof in screenshots or logs.

## Automated

Run the README checks. The v3 harness exercises regression paths. The v4
suite in `internal/access` tests the actual mixed chain, resumption on a
test-only listener, policy limits, scope, CLI PTY attempts, races, restart,
ticket consumption and cancellation. Software approval keys exist only in
tests. `cmd/bob/access_test.go` verifies ciphertext-preserving migration and
rejects a swapped key. Linux builds exercise the unavailable-provider stub.

## Manual hardware gate — required before rollout

1. On a supported Mac use an independently trusted, signed and hardened Alice
   with its own Data Protection Keychain access group. Verify the designated
   requirement, provisioning, code signature and entitlements. Do not grant
   other programs group membership. Test an unsigned build and an unavailable
   device for fail-closed behavior. Distributed Mac binaries are ad-hoc signed.
2. Follow [witnessed registration](operations.md). Verify the TLS and approval
   public points differ. Alter a staged CSR or a recorded SPKI in a disposable
   copy and verify refusal. Never export private keys to test non-exportability.
3. Run `alice --profile human status`, then `alice --profile human get dev.github-token --reveal`.
   Check hardware authentication and a new approval with the correct requester,
   keys, destination and expiry. Reject a prompt, wait past TTL and retry with
   a new transaction. No rejected operation may reveal a value.
4. Confirm authentication does not persist across operations. Test biometric
   failure and device lock. No login-password fallback may authorize signing.
   Test a changed biometric set on a disposable test device only, then recover
   with a new witnessed enrollment. Verify previous leaf denial.
5. Confirm the agent cannot write administrator paths, read service credentials,
   use the CA, attach to Bob, change the service or access its container control
   plane. A PTY and the human profile must never be sufficient. Test file,
   shell and process exports only on a separate isolated operator endpoint.
6. Exercise a minimal read-only test repository with a narrow token. Confirm
   only status returns. Interrupt a request and reconcile results. Review the
   log for one authorization and zero credentials. The automated transport
   tests never contact GitHub with a user token.
7. Rehearse encrypted backup, full restore, revocation during approval and loss
   of a device. Compare independent latest state digests. Keep production v3
   binaries and data unchanged until the operator accepts the cutover.
