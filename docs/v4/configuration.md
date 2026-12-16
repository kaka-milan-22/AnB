# Configuration and wire reference

## Policy

Use this template only after replacing the uppercase pin placeholders with
independently verified public values. The placeholder policy intentionally fails validation.

```json
{
  "version": 4, "revision": 1, "default": "deny",
  "ttl_seconds": 30, "log_keys": false, "revoked": [],
  "identities": {
    "operator": {
      "role": "human", "sha256": "HUMAN_CERT_HASH",
      "spki_sha256": "HUMAN_TLS_SPKI_HASH",
      "approval_key": "HUMAN_APPROVAL_POINT", "rate_limit": 60
    },
    "agent-default": {
      "role": "agent", "sha256": "AGENT_CERT_HASH",
      "spki_sha256": "AGENT_SPKI_HASH",
      "policy": "development", "rate_limit": 20
    }
  },
  "policies": {
    "development": {
      "namespaces": ["dev"], "key_prefixes": ["github-", "scratch-"],
      "operations": ["metadata", "create", "exec"],
      "executors": ["github-read"]
    }
  },
  "executors": {
    "github-read": {
      "kind": "github-read", "repo": "owner/repository",
      "key": "dev.github-token", "require_approval": true
    }
  }
}
```

`bob policy-check FILE` validates syntax, pins and references offline.
`bob policy-apply --dir SERVICE FILE` requires a separate administrator console
and password. Review the exact revision and both human keys on that console.
The initial revision must be positive. Increment it even for a key-only change.
Never edit the installed pair directly. A failed checkpoint update blocks use.
`bob revoke --dir SERVICE NAME` removes the registration and retains the exact
leaf hash. Renewal requires listing the old leaf hash under `revoked`. Keep all
previous revocations. The last identity can be removed. Recovery uses the offline administrator.

Names are lowercase alphanumeric with interior hyphens. Use at most 64 characters
for an identity. Certificate and SPKI pins are lowercase SHA-256 hex of DER.
Approval keys are 65-byte uncompressed SEC1 P-256 points in hex. Rates are
1–10000 requests per fixed minute per identity, reset at restart. TTL defaults
to 30 seconds and is capped at 120. Unknown fields, nulls, duplicate members,
missing roles, unrecognized operations and empty grant scopes fail closed.

**Scope** requires a match in each dimension. A key must have a listed namespace
AND its short name must begin with a listed literal prefix AND the operation must
be granted. Bare names use `default`. Canonical wire form omits `default.`.
Multiple namespaces and prefixes form a cross product. Use separate policies for
different combinations. Metadata covers list, has, get and audit. Create cannot
replace an entry or populate a reserved executor key. Grant create only in a key
space where new names cannot be mistaken for trusted credentials.
An exec grant additionally requires the exact executor ID and a matching key scope.
Use empty executor lists for metadata-only policies. The boolean
`require_approval` is mandatory. Set false only after explicit review.
Use `isolated_console: true` only on a human identity enrolled on an independent
trusted endpoint for file export, arbitrary commands and redaction.

## Protocol

Newline-delimited UTF-8 JSON over mutually verified TLS. One logical request
per connection. Request frame at most 1 MiB including newline, response below
8 MiB. No v3 upgrade negotiation or automatic retries. The explicit version
must be 4. A v3 request fails the version/operation checks even with a currently
authorized client. Unknown certificates fail before application dispatch.
Examples omit the newline.

```json
{"version":4,"op":"metadata","key":"dev.github-token"}
```

```json
{"version":4,"op":"exec","executor":"github-read"}
```

Bob issues a connection-bound challenge for sensitive human requests.
The transcript uses RFC 8785 canonical JSON, SHA-256 and ECDSA ASN.1 DER.
The signature input is `AnB/v4/operation-approval` followed by a NUL byte
and the canonical Challenge object. `Parameters` hashes the typed request,
`Snapshot` hashes the exact vault bytes, and `Channel` hashes the 32-byte
TLS exporter with label `EXPORTER-AnB-v4-approval`. Times use Unix milliseconds.
Bob also binds the random 256-bit nonce, instance, ID, requester, approver,
certificate fingerprint, operation, target, keys, namespaces and revision.
See [wire types](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/internal/access/protocol.go) and [proof handling](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/internal/access/approval.go).
Only the signature and matching ID go back with version 4. A declined prompt
closes the connection. A change to the vault while the operator reviews fails
the comparison. Start a new request after reviewing the changes.

For a brokered operation the agent receives an opaque ticket valid for two
minutes. The human runs `alice --profile human approve TICKET` on an independent
connection. Bob resolves the original identity and fixed operation, rechecks
both identities and consumes the ticket once. The human receives only the
controlled result. The requester receives no human session or secret.

The compiled executor only requests [GET /repos/{owner}/{repo}](https://docs.github.com/en/rest/repos/repos#get-a-repository)
on api.github.com. It returns `accessible` on 200. No child, argument list,
user URL, proxy, redirect, response body, log of headers or temporary file.
The timeout is eight seconds. The service limits live sessions to 64 and
in-progress handshakes to 16. Provision external CPU and memory limits.

Structured audit events go to stderr in UTC. Successful and rejected operations
include the request ID, identity, role, leaf fingerprint, operation, policy,
revision, executor, approval outcome and cause. Invalid frames omit untrusted
payloads. TLS failures can lack an identity. Key names are disabled by default.
Do not log challenge bodies, values, proofs, environment or credentials.
