# Experimental CryptoKit provider on Apple Silicon

Use only with disposable identities and synthetic data. The default provider
remains the signed Keychain client. The optional build links Swift directly
into Alice and uses the existing Bob protocol, certificate format and policy.
No signing subprocess, plaintext private key or network signer is added.

## Build and test

Use macOS arm64 with Touch ID, Command Line Tools including Swift, CGO and
the Go version in go.mod. From the repository root run

```sh
mkdir -p bin
scripts/cryptokit.sh build -o bin/alice-cryptokit ./cmd/alice
scripts/cryptokit.sh test -race ./...
scripts/cryptokit.sh build -o bin/cryptokit-smoke ./scripts/cryptokit-smoke
bin/cryptokit-smoke
```

Only the final command is interactive. In a logged-in GUI session, verify
the test label `anb-local-test`. The test generates two temporary keys and
signs a CSR, restores both keys in memory, authenticates to a loopback TLS 1.3
server with an ephemeral CA, then asks to create `dev.cryptokit-test` in a
temporary vault. Expect a separate Touch ID prompt for each of the three
signatures. The approval deadline in this test is 90 seconds. A denial should
end the run without committing. No installed profile or service is needed.

## Witnessed registration for a separate test service

The operator must verify the executable, CA and destination independently.
Use a new staging name and label. Here the example port is 18443. Run as the
logged-in operator, without sudo.

```sh
bin/alice-cryptokit --profile human-ck-test identity enroll \
  --role human --provider cryptokit --name operator-ck-test --label mac-ck-test \
  --bob 127.0.0.1:18443 --server-name localhost --ca /path/to/test-ca.crt
```

Follow the [registration procedure](operations.md#4-witness-human-hardware-registration)
with this profile name. Compare the CA digest, TLS SPKI and full approval point
on the operator display. Also record and independently verify the digest of
`cryptokit.sealed` against the displayed digest and the protected profile's
`sealed_sha256`. Review the exact identity, address, server name, label and
`provider` value before installing the profile. Do not accept a forwarded
fingerprint from an agent. Submit only the public CSR for signing.
Do not copy a CA signing key into a container.

Keep `cryptokit.sealed` in the operator's staging directory
`~/.anb-v4/profiles/human-ck-test/` with mode 0600 inside a 0700 directory.
Install only the verified profile JSON, CA certificate and signed public leaf
in the protected directory `/Library/AnB/profiles/human-ck-test/`. An administrator
must separately authorize the identity at Bob. Never replace a live policy
with a sample. Verify status in an interactive session before sensitive use.

## Boundaries and recovery

Each [CryptoKit representation](https://developer.apple.com/documentation/cryptokit/storing-cryptokit-keys-in-the-keychain)
is a device-bound encrypted block. The application requests privateKeyUsage
and biometryCurrentSet, a fresh authentication context and no reuse. An absent
or substituted file, invalid pin, unsupported build, or rejected hardware
operation fails closed. There is no automatic provider switch.

The pin protects against substituting sealed state after trusted registration.
Other processes with the same UID can copy the block and request a biometric
prompt. The prompt alone cannot authenticate an application or prove that
the displayed transaction matches the signed bytes. This build does not
provide trusted UI, remote attestation or protection against a compromised
operator or Docker administrator. Do not rely on it for production.
If the Mac, biometric set or sealed state changes, revoke the old identity
and repeat witnessed enrollment with new keys. A backup of the sealed file
does not support migration to a different device.

## Approval UX rc2

The macOS arm64 CryptoKit build embeds the SwiftUI review window. See
[ADR 002](ADR-002-approval-ux.md) and the [operator checklist](approval-acceptance.md).
Use macOS 13 or later for the UI. Plain Go builds retain their existing
Keychain dialog. The preview command runs offline with synthetic data.

```sh
mkdir -p bin/preview
xcrun swiftc internal/hardware/swift/*.swift scripts/approval-preview/main.swift -o bin/approval-preview
bin/approval-preview bin/preview
```
