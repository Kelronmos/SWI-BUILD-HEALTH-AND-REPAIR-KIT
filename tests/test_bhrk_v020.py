import json
import tempfile
import unittest

from pathlib import Path

from engine.swi_bhrk import (
    digest, inspect_bytes, group_findings,
    correlate_commonsense, evaluate_requirements,
    verify_batch, validate_policy, paths_overlap
)

class GroupedRepairTests(unittest.TestCase):

    def test_python_syntax_error_collected(self):
        findings, sha = inspect_bytes("bad.py", b"def broken(:\n")
        self.assertTrue(sha)
        self.assertTrue(any(x["type"] == "PYTHON_SYNTAX" for x in findings))

    def test_json_error_collected(self):
        findings, _ = inspect_bytes("bad.json", b"{bad}")
        self.assertTrue(any(x["type"] == "JSON_SYNTAX" for x in findings))

    def test_findings_grouped_by_root_cause(self):
        a = {"type":"X","detail":"same cause","finding_id":"1","path":"a.py"}
        b = {"type":"X","detail":"same cause","finding_id":"2","path":"b.py"}
        groups = group_findings([a,b])
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["affected_files"]), 2)

    def test_different_causes_remain_separate(self):
        a = {"type":"X","detail":"cause one","finding_id":"1","path":"a.py"}
        b = {"type":"X","detail":"cause two","finding_id":"2","path":"b.py"}
        self.assertEqual(len(group_findings([a,b])), 2)

    def test_commonsense_does_not_authorize(self):
        group = {"finding_type":"PYTHON_SYNTAX"}
        registry = {"lessons":[{
            "id":"CS1",
            "finding_types":["PYTHON_SYNTAX"],
            "root_cause_hypothesis":"hypothesis",
            "investigation":"investigate",
            "verification":"verify"
        }]}
        result = correlate_commonsense([group], registry)[0]
        self.assertFalse(result["commonsense_grants_authority"])
        self.assertFalse(result["commonsense_is_proof"])

    def test_policy_rejects_target_execution(self):
        policy = {
            "allowed_extensions":[".py"],
            "excluded_directories":[],
            "excluded_filename_fragments":[],
            "max_file_bytes":100,
            "max_files":10,
            "max_total_bytes":1000,
            "max_reports":10,
            "never_execute_target":False
        }
        with self.assertRaises(ValueError):
            validate_policy(policy)

    def test_paths_overlap_both_directions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertTrue(paths_overlap(root, root / "output"))
            self.assertTrue(paths_overlap(root / "output", root))

    def test_sandbox_hash_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sandbox = root / "sandbox"
            sandbox.mkdir()
            original = b"value = 1\n"
            (sandbox / "originals").mkdir()
            (sandbox / "originals" / "a.py").write_bytes(original)
            group = {
                "batch_id":"BATCH-1",
                "finding_ids":["1"],
                "root_cause_hypothesis":"test",
                "affected_files":["a.py"],
                "commonsense_matches":[],
                "commonsense_grants_authority":False
            }
            inventory = {"a.py":{"sha256":digest(original)}}
            result = verify_batch(group, inventory, sandbox)
            self.assertEqual(result["batch_test"], "PASS")
            self.assertFalse(result["target_tests_executed"])
            self.assertFalse(result["repair_applied"])

    def test_sandbox_detects_changed_copy(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sandbox = root / "sandbox"
            sandbox.mkdir()
            (sandbox / "originals").mkdir()
            (sandbox / "originals" / "a.py").write_bytes(b"changed")
            group = {
                "batch_id":"BATCH-1",
                "finding_ids":["1"],
                "root_cause_hypothesis":"test",
                "affected_files":["a.py"],
                "commonsense_matches":[],
                "commonsense_grants_authority":False
            }
            inventory = {"a.py":{"sha256":digest(b"original")}}
            result = verify_batch(group, inventory, sandbox)
            self.assertEqual(result["batch_test"], "FAIL")

    def test_target_execution_never_claimed(self):
        findings, _ = inspect_bytes("a.py", b"value=1\n")
        self.assertEqual(findings, [])

if __name__ == "__main__":
    unittest.main()
