import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from opentruth import audit, fingerprint, load_document

class AuditTests(unittest.TestCase):
    def test_duplicates(self):
        self.assertEqual(audit([{"id":"a","content":"x"},{"id":"b","content":"x"}])["duplicates"], [["a","b"]])
    def test_change(self):
        self.assertEqual(audit([{"id":"a","content":"x","previous_hash":fingerprint("y")}])["changed"], ["a"])
    def test_unchanged(self):
        self.assertEqual(audit([{"id":"a","content":"x","previous_hash":fingerprint("x")}])["changed"], [])
    def test_empty(self):
        self.assertEqual(audit([])["duplicates"], [])

    def test_versioned_input_and_exact_utf8(self):
        result = audit({"schema_version": "0.1", "sources": [{"id": "media:1", "content": "café"}]})
        self.assertEqual(result["hash_algorithm"], "sha256-utf8")
        self.assertEqual(result["source_hashes"]["media:1"], fingerprint("café"))
        self.assertNotEqual(fingerprint("café"), fingerprint("cafe\u0301"))

    def test_input_order_does_not_change_output(self):
        sources = [{"id": "z", "content": "same"}, {"id": "a", "content": "same"}]
        self.assertEqual(audit(sources), audit(list(reversed(sources))))
        self.assertEqual(audit(sources)["duplicates"], [["a", "z"]])

    def test_duplicate_ids_and_bad_hash_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate source id"):
            audit([{"id": "a", "content": "x"}, {"id": "a", "content": "y"}])
        with self.assertRaisesRegex(ValueError, "previous_hash"):
            audit([{"id": "a", "content": "x", "previous_hash": ""}])

    def test_invalid_content_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "content"):
            audit([{"id": "a", "content": 5}])
        with self.assertRaisesRegex(ValueError, "content"):
            audit([{"id": "a", "content": ""}])
        with self.assertRaisesRegex(ValueError, "valid Unicode"):
            audit([{"id": "a", "content": "\ud800"}])
        with self.assertRaisesRegex(ValueError, "1 MiB"):
            audit([{"id": "a", "content": "x" * (1024 * 1024 + 1)}])

    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.json"
            path.write_text('{"schema_version":"0.1","sources":[{"id":"a","id":"b","content":"x"}]}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                load_document(path)

    def test_non_json_numeric_values_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.json"
            path.write_text('{"schema_version":"0.1","sources":[],"extra":NaN}')
            with self.assertRaisesRegex(ValueError, "non-JSON numeric value"):
                load_document(path)

    def test_schemas_and_example_are_valid_json(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("input", "output"):
            schema = json.loads((root / "schemas" / "v0.1" / f"{name}.schema.json").read_text())
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        example = json.loads((root / "examples" / "v0.1.json").read_text())
        self.assertEqual(audit(example)["schema_version"], "0.1")

    def test_cli_invalid_input_has_no_traceback(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.json"
            path.write_text('{"schema_version":"9","sources":[]}')
            process = subprocess.run([sys.executable, "opentruth.py", str(path)], capture_output=True, text=True)
            self.assertEqual(process.returncode, 2)
            self.assertIn("Invalid input", process.stderr)
            self.assertNotIn("Traceback", process.stderr)

    def test_cli_output_contains_no_evidence_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "input.json"
            path.write_text(json.dumps([{"id": "a", "content": "private example"}]))
            process = subprocess.run([sys.executable, "opentruth.py", str(path)], capture_output=True, text=True)
            self.assertEqual(process.returncode, 0)
            self.assertNotIn("private example", process.stdout)
