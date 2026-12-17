---
name: anb-secrets
description: Use the shared AnB wire 401 Alice CLI for authorized operations.
---

Use the installed Alice CLI for the selected environment. The default is prod.
Use `alice --profile test status` only for an explicitly selected test environment.
Check `alice policy check` for version 401 and the expected registration.
Use `alice get dev.example` for metadata and `alice exec --operation github-api`
only for an explicitly authorized registered operation. Never read private state,
submit dynamic commands, automate confirmations or retry an unknown outcome.
Stop on denial, version mismatch or OUTCOME_UNKNOWN. No alternate identity or legacy fallback.
