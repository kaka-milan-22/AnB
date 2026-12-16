---
name: anb-secrets
description: Check an authorized AnB v4 agent profile and request only explicitly delegated capabilities.
---

# AnB agent access

Use the operator-provided v4 executable and profile. Stop on version mismatch, unexpected identity, inaccessible service, denial or unknown outcome. Never switch to v3, another credential, a Human profile or a direct vault path.

```sh
alice version
alice --profile agent policy check
```

Confirm the expected identity, role agent, policy, revision and scope. Use the exact dedicated profile instead of agent when assigned. The shared alias maps to agent-default. A grant is an upper bound. Also enforce the user's narrower instructions.

Query only requested metadata within scope. Never enumerate secrets to resolve a failed has. Create only with explicit permission and a create grant. Prefer `alice --profile agent set dev.scratch-test --generate`. Never pass values in argv. A create refusal does not authorize replacement.

Only request reviewed named executors, such as `alice --profile agent exec --operation github-read`. Pass a returned ticket to the operator. Never approve, simulate a terminal, decrypt, reveal, render, export, enroll, modify policy or access service state. Never retry OUTCOME_UNKNOWN automatically.
