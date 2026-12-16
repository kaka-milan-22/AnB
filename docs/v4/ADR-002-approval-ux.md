# ADR 002 · Independent authentication and approval

Accepted for v4. Each connection carries one request. A Touch ID signature with the TLS key authenticates the operator. Queries end there. Sensitive operations require another biometric signature with the independent approval key after reviewing the verified challenge. The Cocoa window, localized reason and signed digest derive from the same challenge. Return never approves. Expiration is checked around signing and again at Bob. Each signature gets a fresh LAContext, current biometric set, private-key usage and zero reuse interval. There is no password or software-key fallback.

| Alternative | Decision |
|---|---|
| Restricted mTLS without a touch | Deferred. Current authenticated Human sessions can read metadata. Removing the TLS biometric gate would expose those rights to processes with the same device-bound state. A separate restricted protocol would be needed. |
| Short-lived session reuse | Deferred. Tickets are disabled. Cross-process sharing introduces another privileged service, IPC authentication, revocation and lock-screen boundaries. |
| Reuse LAContext across keys | Rejected for this release. Device unlock reuse cannot establish an independent decision after the user reviews the operation. No cross-key hardware behavior is assumed. |

A second process may still request its own prompt. Reject unsolicited prompts. The UI cannot establish code identity or remote hardware attestation. Keep values out of visible key names, destinations and program arguments. See [Apple authentication reuse](https://developer.apple.com/documentation/localauthentication/lacontext/touchidauthenticationallowablereuseduration) and [operator checks](approval-acceptance.md).
