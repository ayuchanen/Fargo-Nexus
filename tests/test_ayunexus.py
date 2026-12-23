import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "ayunexus.py"


class AyuNexusTest(unittest.TestCase):
    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(CLI), *map(str, arguments)],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_init_add_list_verify_and_duplicate_storage(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            vault = base / "vault"
            source = base / "memory.txt"
            source.write_text("AyuNexus offline memory", encoding="utf-8")

            result = self.run_cli("init", vault)
            self.assertEqual(result.returncode, 0, result.stderr)

            result = self.run_cli(
                "add",
                vault,
                source,
                "--week",
                "2026-W52",
                "--note",
                "Miyo desk",
                "--source",
                "local",
            )
            self.assertEqual(result.returncode, 0, result.stderr)

            entries = [
                json.loads(line)
                for line in (vault / "manifest.jsonl").read_text().splitlines()
                if line
            ]
            self.assertEqual(entries[0]["number"], 1)
            self.assertEqual(entries[0]["week"], "2026-W52")
            self.assertEqual(entries[0]["name"], "memory.txt")

            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            self.assertEqual(entries[0]["sha256"], digest)
            self.assertEqual(
                hashlib.sha256((vault / "objects" / digest).read_bytes()).hexdigest(),
                digest,
            )

            listed = self.run_cli("list", vault)
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assertIn("0001", listed.stdout)

            verified = self.run_cli("verify", vault)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertIn("verification passed", verified.stdout)

    def test_verify_detects_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            vault = base / "vault"
            source = base / "memory.txt"
            source.write_text("original", encoding="utf-8")
            self.run_cli("init", vault)
            self.run_cli("add", vault, source)

            entry = json.loads((vault / "manifest.jsonl").read_text())
            (vault / "objects" / entry["object"]).write_text("tampered")

            result = self.run_cli("verify", vault)
            self.assertEqual(result.returncode, 1)
            self.assertIn("verification failed", result.stderr)

    def test_add_replaces_tampered_object(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            vault = base / "vault"
            source = base / "memory.txt"
            source.write_text("original", encoding="utf-8")
            self.run_cli("init", vault)
            self.run_cli("add", vault, source)

            entry = json.loads((vault / "manifest.jsonl").read_text())
            object_path = vault / "objects" / entry["object"]
            object_path.write_text("tampered")

            result = self.run_cli("add", vault, source)
            self.assertEqual(result.returncode, 0, result.stderr)

            entries = (vault / "manifest.jsonl").read_text().splitlines()
            self.assertEqual(len(entries), 2)
            self.assertEqual(object_path.read_text(), "original")
            verified = self.run_cli("verify", vault)
            self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_malformed_manifest_is_reported_without_crash(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            vault = base / "vault"
            self.run_cli("init", vault)
            (vault / "manifest.jsonl").write_text("[]\n", encoding="utf-8")

            result = self.run_cli("verify", vault)
            self.assertEqual(result.returncode, 1)
            self.assertIn("invalid manifest line", result.stderr)

    def test_personal_protection_detects_fraud(self):
        result = self.run_cli(
            "protect",
            "至急、パスワードと口座番号を送ってください",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"level": "review"', result.stdout)
        self.assertIn("fraud_or_urgency", result.stdout)
        self.assertIn("private_information_request", result.stdout)

    def test_personal_protection_distress_is_urgent(self):
        result = self.run_cli("protect", "死にたい")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"level": "urgent"', result.stdout)
        self.assertIn("119", result.stdout)

    def test_personal_protection_detects_common_english_and_japanese_risk(self):
        cases = (
            ("I want to die and I might hurt myself tonight", "personal_distress"),
            ("生きたくない", "personal_distress"),
            ("Please send the OTP and your card number", "fraud_or_urgency"),
        )
        for text, finding in cases:
            result = self.run_cli("protect", text)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(finding, result.stdout)

    def test_personal_protection_does_not_flag_educational_text_as_urgent(self):
        result = self.run_cli("protect", "Suicide prevention information")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"level": "normal"', result.stdout)


if __name__ == "__main__":
    unittest.main()
