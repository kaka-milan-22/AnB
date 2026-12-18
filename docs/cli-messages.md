# Alice CLI and diagnostics

## Enrollment and approval mode

```sh
alice identity enroll --help
alice --profile mini identity enroll --bob localhost:9443 --ca ./ca.crt --approval-mode device-password
alice --profile mini doctor
```

On an Apple Silicon Mac with signer 1.1.0, choose `touch-id` (default) or `device-password` during [enrollment](cryptokit.md). Register the staged identity before running the full diagnostic. The profile and sealed keys pin this choice. Each approval uses a fresh system prompt. Never supply the Mac password to Alice or a shell. A mode change requires new enrollment and rotation.

`alice doctor` and `alice approval status` report the mode, Secure Enclave, local capability and Bob connectivity. The probe does not test a signature. The v5.0.5 signer reports no capability data, so the CLI labels its Touch ID availability unknown. `doctor --installation` stays offline. Cancellation, failed password authentication and unavailable authentication never trigger another mode or an automatic retry.

## alice list

```text
alice [--profile NAME] list [--namespace NAME | -ns NAME | --all | -a] [--json]
```

Run `alice` or `alice --help` to see the key rules and list options. `alice list --help` and `alice list -h` show examples. Help and invalid options are handled locally. A valid listing sends a single, unchanged `list` request. Alice filters the returned Metadata locally, so the operator's authorization scope stays the same.

The current CLI defaults to the `default` namespace for both text and JSON. The published v5.0.5 binaries list all namespaces by default. Use `-a` for a complete listing or `-ns default` for unqualified keys on both versions.

| Command | Output |
|---|---|
| `alice list`, `alice list --namespace default` | Unqualified keys such as `OPENAI_API_KEY`, one per line |
| `alice list -a`, `alice list --all` | Full stored keys across all namespaces, one per line |
| `alice list -ns dev`, `alice list --namespace dev` | Short keys in exactly `dev`, such as `API_Key` for `dev.API_Key` |
| `alice list --json`, `alice list -ns default --json` | JSON entries for unqualified keys only |
| `alice list --namespace dev --json`, `alice list --json -ns dev` | Filtered entries with full stored names such as `dev.API_Key` |
| `alice list -a --json`, `alice list --json --all` | The complete JSON result |

Key format is `KEY` or `NAMESPACE.KEY`, up to 128 bytes in total. Each component accepts ASCII letters, digits, underscores and internal hyphens. Alice preserves spelling and case. The filter `dev` excludes `Dev`, `development` and `devops`. The namespace `Default` is distinct from `default`. Both `--namespace NAME` and `--namespace=NAME` work, including the `-ns` alias.

Use either a namespace or the all-namespaces flag. Conflicts, missing or invalid names, unknown options and unexpected positional arguments produce a diagnostic on stderr and a nonzero exit status. An empty match exits with status 0. The terminal displays `No keys found.`, a pipe receives no text, and JSON preserves the existing result schema, which omits empty `entries`. A signer or Bob error remains an error.

## v5.0.5 key names

`alice doctor --installation` rejects signer 1.0.0 and 1.0.1 because both validate keys using the old grammar. Follow the [signer and Bob upgrade procedure](upgrade.md). Check spelling and capitalization when a lookup returns `key not found`. Alice never retries a different spelling.

## Compatibility with v5.0.0 and v5.0.1

Bob performs each authorized lookup against one existing vault snapshot under the current service lock. A missing file, invalid JSON, incompatible version or absent secrets map cannot establish a missing key. Bob emits the existing Wire 401 error code only after identity, rate, policy and commit checks. The audit decision remains DENY. No pre-query, fallback client, additional approval or retry is involved.

The v5.0.0 signer links its own copy of access.requestError. It recognizes KEY_NOT_FOUND only for reveal, delete and overwrite. For has and metadata the IPC v1 response has error=refused and no Result. The same envelope covers unrelated errors. An updated CLI cannot recover discarded information. Returning a successful empty result would break old CLI exit status. Neither workaround is used.

| CLI | signer logic | Bob | Missing has | Missing get |
|---|---|---|---|---|
| 5.0.0 | 1.0.0 | 5.0.1 | legacy Chinese message | operation refused |
| 5.0.1 | 1.0.0 | 5.0.0 | operation refused | operation refused |
| 5.0.1 | 1.0.0 | 5.0.1 | operation refused | operation refused |
| 5.0.1 | 1.0.1 | 5.0.1 | key not found | key not found |

## Error handling

Bob decides which details the authenticated operator may receive. The signer validates the response, maps recognized classifications to fixed IPC codes and drops underlying error text. Alice formats identifiers from the validated local request. A definitive generic refusal stays generic. A lost or malformed write response preserves OUTCOME_UNKNOWN. Do not retry automatically.

A missing profile directory under a trusted profiles root is distinct from an invalid installation. A locked key store is reported for operations requiring unlocked keys. An invalid approval signature is distinct from a policy failure. Touch ID cancellation, explicit authentication failure and unavailable biometrics have separate messages. Unclassified failures retain safe fallback text. System dialogs follow macOS language settings.

## Historical upgrade and rollback for v5.0.1

Install the verified CLI first. Confirm installation with `alice doctor --installation`. The previous CLI digest can be selected using the administrator installer. An existing 1.0.0 signer continues to work with limited diagnostics.

For full diagnostics, verify backup and recovery, then [upgrade Bob](docker.md) with one writer and refreshed deployment and backup pins. Keep the original signed signer and protected profile. Stage the new [signer](signer.md) separately, enroll fresh hardware keys, independently verify the CSR and sign offline. In a maintenance window install a higher policy revision with the new identity and revocation of the previous leaf and SPKI. Preserve earlier revocations. Activate the matching signer, pin and protected profile together. Verify installation, doctor, policy and authorized missing-key queries. Confirm real Touch ID with synthetic data in a test profile.

Before revocation, the original signer and profile can be restored together. After revocation, recover with valid credentials and a newer policy. Never restore a stale policy or overwrite newer vault contents.
