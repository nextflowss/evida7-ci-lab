#!/usr/bin/env python3
import hashlib
import os
import tempfile
import unittest

import verify_evidence


def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


class VerifyEvidenceTests(unittest.TestCase):
    def _make_good_tree(self):
        td = tempfile.TemporaryDirectory()
        root = td.name
        _write(os.path.join(root, "code", "broker.mjs"), b"broker-contents\n")
        _write(os.path.join(root, "code", "github.mjs"), b"github-contents\n")
        d1 = hashlib.sha256(b"broker-contents\n").hexdigest()
        d2 = hashlib.sha256(b"github-contents\n").hexdigest()
        manifest = os.path.join(root, "SHA256SUMS")
        with open(manifest, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"{d1}  code/broker.mjs\n")
            f.write(f"{d2}  code/github.mjs\n")
        self.addCleanup(td.cleanup)
        return td, root

    def test_good_manifest(self):
        _, root = self._make_good_tree()
        verify_evidence.verify_evidence(root, "SHA256SUMS")

    def test_cli_success(self):
        _, root = self._make_good_tree()
        self.assertEqual(verify_evidence.main(["--root", root, "--manifest", "SHA256SUMS"]), 0)

    def test_empty_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_blank_line_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            _write(os.path.join(td, "f"), b"x")
            d = hashlib.sha256(b"x").hexdigest()
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write(f"{d}  f\n\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_malformed_hash_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("abc  f\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_unsafe_path_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  ../x\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_absolute_path_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  /etc/passwd\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_backslash_path_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  code\\broker.mjs\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            _write(os.path.join(td, "a"), b"x")
            d = hashlib.sha256(b"x").hexdigest()
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write(f"{d}  a\n{d}  a\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_missing_file_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  missing\n")
            with self.assertRaises((verify_evidence.VerificationError, OSError)):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_digest_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            _write(os.path.join(td, "a"), b"x")
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  a\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_symlink_target_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "real")
            _write(target, b"x")
            os.symlink("real", os.path.join(td, "link"))
            d = hashlib.sha256(b"x").hexdigest()
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write(f"{d}  link\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_symlink_manifest_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            _write(os.path.join(td, "m"), b"")
            os.symlink("m", os.path.join(td, "SHA256SUMS"))
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")

    def test_fifos_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            fifo = os.path.join(td, "pipe")
            os.mkfifo(fifo)
            with open(os.path.join(td, "SHA256SUMS"), "w", encoding="utf-8") as f:
                f.write("0" * 64 + "  pipe\n")
            with self.assertRaises(verify_evidence.VerificationError):
                verify_evidence.verify_evidence(td, "SHA256SUMS")


if __name__ == "__main__":
    unittest.main()
