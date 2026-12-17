# Security boundaries

Read the [threat model](../SECURITY.md). Processes sharing the operator UID share metadata and insert permissions. Only approve actions you initiated. A controlled PTY can capture a reveal. Access to the Docker socket can compromise Bob.

Hold the offline CA separately from the service. Keep independent records of the latest checkpoint and backup digest. Never restore an older revocation list. See [recovery](disaster-recovery.md).
