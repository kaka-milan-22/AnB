"""Synthetic recovery selection and staging. Never start a signer or Docker."""

import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

dr = runpy.run_path(str(Path(__file__).with_name("anb_restore.py")))


class RecoveryMode(unittest.TestCase):
    def test_selection(self):
        choose = dr["recovery_mode"]
        self.assertEqual(choose({}, None), "touch-id")
        self.assertEqual(choose({}, "device-password"), "device-password")
        for mode in dr["APPROVAL_MODES"]:
            self.assertEqual(choose({"approval_mode": mode}, None), mode)
            for invalid in ("", None, "password", "automatic", False):
                with self.assertRaises(ValueError):
                    choose({"approval_mode": invalid}, mode)
        with self.assertRaises(ValueError):
            choose({}, "fallback")

    def test_reject_different_staged_mode_before_sudo(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            label = "recover-fixture"
            src = root / ".anb-v4" / "profiles" / label
            src.mkdir(parents=True)
            sealed = "1" * 64
            profile = dict(
                version=401, identity="operator", label=label,
                provider="cryptokit-local-acl", approval_mode="touch-id",
                address="127.0.0.1:8443", server="localhost", sealed_sha256=sealed,
            )
            (src / "profile.json").write_text(json.dumps(profile))
            calls = []
            def stop(*args):
                self.fail("reached privileged operation")

            enroll = dr["enroll"]
            with (
                patch.dict(enroll.__globals__, BASE=root, run=lambda *a: calls.append(a),
                           cert=lambda _: "test", sudo=stop),
                patch.object(Path, "home", return_value=root),
                patch("secrets.token_hex", return_value="fixture"),
                patch("builtins.input", side_effect=["2"*64, "04"+"3"*128, sealed]),
            ):
                with self.assertRaisesRegex(ValueError, "Enrollment mismatch"):
                    enroll({}, b"test", "device-password")
            self.assertEqual(len(calls), 2)
            args = calls[-1]
            self.assertEqual(args[args.index("--approval-mode") + 1], "device-password")


if __name__ == "__main__":
    unittest.main()
