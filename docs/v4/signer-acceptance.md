# Signer acceptance · IPC 1

Use an isolated CA, disposable Bob volume and separate test Profile. Never point fixture code at production. Set ANB_TEST_IMAGE to an independently verified local image ID for the synthetic Docker harness. Test builds are not installable release signers.

For final acceptance use the exact installed signer. Record SHA-256 and CDHash for signer S and CLI A. Enroll once. Record certificate fingerprint and policy revision. Verify status and metadata, create a synthetic key, cancel overwrite and confirm unchanged metadata. Approve overwrite, both reveal argument orders and deletion manually. Expect one native confirmation and one fresh Touch ID per approved operation. Reject pipes, redirects and unknown executors. Never record the terminal secret.

Install CLI B with a different hash and CDHash through the administrator installer. Recheck connectivity and metadata. Roll back to A and repeat. Confirm the same signer, certificate, revision and Bob instance throughout, with no new enrollment, ACL edits or Keychain items. Treat any extra authentication as a failure. An automated fixture cannot certify real Touch ID.
