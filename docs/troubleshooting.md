# Troubleshooting

Start with `alice doctor --installation` for IPC and signature checks. Use `alice doctor` for hardware and connectivity. If profile protection fails, check administrator ownership and ACLs on the entire profile path. Keep signer pins intact.

For a stopped Bob use `scripts/anb-start.command` interactively. If a write outcome is unknown, check state before retrying. For a mismatched checkpoint, missing identity or interrupted recovery, stop and follow [recovery failure handling](disaster-recovery.md).
