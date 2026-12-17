# Architecture

Alice parses arguments and starts one signer per request. Anonymous pipes carry IPC 1. The signer owns the trusted profile, mTLS key, approval key and terminal delivery. Bob checks Wire 401 requests against the active Policy and Vault state before committing changes.

See [signer IPC](signer.md), [authorization](ADR-001.md), [approval UI](ADR-002-approval-ux.md) and [terminal delivery](terminal-reveal.md).
