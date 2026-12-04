"""Controls for the bounded, account-only console readback."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

from qualification import nom_console_accounts as check


class ConsoleAccountTests(unittest.TestCase):
    def test_wrong_fixture_identity_stops_before_verification(self):
        backend = Mock()
        for raw in (b"{}", b" " * check.FIXTURE_BYTES):
            with self.assertRaisesRegex(check.CompatibilityError, "FIXTURE_DIGEST_OR_SIZE"):
                check.inspect_accounts(raw, backend)
        backend.assert_not_called()

    def test_bech32_preserves_all_words_and_checks_hrp_and_checksum(self):
        sample = "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw"
        self.assertEqual(check.address_bytes(sample, "abcdef", 20).hex(),
                         "00443214c74254b635cf84653a56d7c675be77df")
        for bad in (sample[:-1] + "a", sample.upper(), sample.replace("abcdef", "zbcdef", 1)):
            with self.assertRaises(check.CompatibilityError):
                check.address_bytes(bad, "abcdef", 20)

    def test_base64_refuses_noncanonical_padding(self):
        self.assertEqual(check.wire_bytes("AA=="), b"\0")
        for bad in ("AB==", "AA", "AA==\n"):
            with self.assertRaisesRegex(check.CompatibilityError, "INVALID_BASE64"):
                check.wire_bytes(bad)

    def test_openssl_checks_existing_synthetic_signature_and_changed_message(self):
        executable = shutil.which("openssl")
        available = executable is not None
        if available:
            result = subprocess.run([executable, "list", "-signature-algorithms"], capture_output=True, timeout=10)
            available = result.returncode == 0 and b"ED25519" in result.stdout.upper()
        if not available:
            if os.environ.get("REQUIRE_OPENSSL") == "1":
                self.fail("required OpenSSL Ed25519 backend unavailable")
            self.skipTest("OpenSSL Ed25519 backend unavailable")
        root = Path(__file__).resolve().parents[1]
        source = root / "compatibility/fixtures/nom_account_authorization_v1.json"
        record = json.loads(source.read_bytes())["records"]["long-funding-changed-base-plasma"]
        key, digest, signature = (bytes.fromhex(record[name])
                                  for name in ("public_key_hex", "hash_hex", "signature_hex"))
        changed_digest = bytes([digest[0] ^ 1]) + digest[1:]
        with tempfile.TemporaryDirectory(prefix="ptlc-console-verifier-test-") as temporary:
            verify = check.openssl_verifier(executable, Path(temporary))
            self.assertTrue(verify(key, digest, signature))
            self.assertFalse(verify(key, changed_digest, signature))
