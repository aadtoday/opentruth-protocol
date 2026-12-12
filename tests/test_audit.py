import unittest
from opentruth import audit, fingerprint

class AuditTests(unittest.TestCase):
    def test_duplicates(self):
        self.assertEqual(audit([{"id":"a","content":"x"},{"id":"b","content":"x"}])["duplicates"], [["a","b"]])
    def test_change(self):
        self.assertEqual(audit([{"id":"a","content":"x","previous_hash":fingerprint("y")}])["changed"], ["a"])
    def test_unchanged(self):
        self.assertEqual(audit([{"id":"a","content":"x","previous_hash":fingerprint("x")}])["changed"], [])
    def test_empty(self):
        self.assertEqual(audit([])["duplicates"], [])
