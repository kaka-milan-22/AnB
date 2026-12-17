# CLI

Use `alice list` for one key per line and `alice list --json` for automation authorized to enumerate keys. Use `alice has KEY` and `alice get KEY` for targeted queries. A nonzero exit can indicate a service error. Only an explicit key-not-found diagnostic confirms absence.

`alice set KEY --generate` creates a new value. Overwrite with --force, removal and [terminal reveal](terminal-reveal.md) require fresh approval. `alice exec --operation ID` accepts only registered operations. See [diagnostics](cli-messages.md).
