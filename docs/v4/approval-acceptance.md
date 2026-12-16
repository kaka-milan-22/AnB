# Operator approval checks

Use a disposable test account and synthetic data. From a source checkout on Apple Silicon build the isolated smoke tool.

```sh
mkdir -p bin
scripts/cryptokit.sh build -trimpath -o bin/cryptokit-smoke ./scripts/cryptokit-smoke
bin/cryptokit-smoke --ux
```

Verify the temporary label anb-local-test. Certificate request signing is a separate step. Review dev.cryptokit-test on loopback. Expect two independent signatures for create, overwrite, reveal and delete. Expect one each for status, list and metadata. The smoke tool compares the revealed fixture in memory only.

Repeat `bin/cryptokit-smoke` separately for Cancel, Escape, close, duplicate clicks, cancellation at each biometric prompt and expiry after 90 seconds. A refused create must leave the fixture absent. Check Return, VoiceOver, keyboard focus, both appearances and English and Simplified Chinese. Lock during review and wait past expiry. Unlock must never authorize a pending operation.

The smoke identity is temporary. For persistence, separately enroll a disposable persistent profile and record both public pins. Reboot during planned maintenance, compare the status fingerprint and approve a new synthetic create without changing the registry. Test enrollment changes and loss recovery only on disposable hardware. Follow [acceptance](acceptance.md).
