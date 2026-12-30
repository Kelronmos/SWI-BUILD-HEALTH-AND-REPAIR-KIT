import json, tempfile, unittest
from pathlib import Path
from engine.swi_sdr import snapshot, estimate_inertia, validate_references, pathway

class SDRTests(unittest.TestCase):
    def test_before_after_detects_changed_and_added_files(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/"a.py").write_text("x=1\n")
            before=snapshot(root,{"max_files":20,"max_file_bytes":10000,"max_total_bytes":100000})
            (root/"a.py").write_text("x=2\n"); (root/"b.json").write_text('{"ok":true}')
            after=snapshot(root,{"max_files":20,"max_file_bytes":10000,"max_total_bytes":100000})
            est=estimate_inertia(before,after,set(),[])
            self.assertEqual(set(est["changed_paths"]),{"a.py","b.json"})
    def test_protected_change_raises_inertia_and_is_flagged(self):
        before={"inventory":{"joe/policy.json":{"sha256":"a"}},"imports":{},"assumptions":[]}
        after={"inventory":{"joe/policy.json":{"sha256":"b"}},"imports":{},"assumptions":[]}
        est=estimate_inertia(before,after,set(),[])
        self.assertIn("joe/policy.json",est["protected_paths"])
        self.assertGreaterEqual(est["score"],15)
    def test_assumption_marker_is_recorded_not_proven(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/"x.py").write_text("# TODO verify assumption\nx=1\n")
            snap=snapshot(root,{"max_files":20,"max_file_bytes":10000,"max_total_bytes":100000})
            self.assertTrue(snap["assumptions"])
            self.assertEqual(snap["assumptions"][0]["verification"],"UNVERIFIED")
    def test_reference_registry_requires_provenance_metadata(self):
        issues=validate_references({"references":[{"id":"LAW-1","kind":"LAW"}]})
        self.assertTrue(any(x["type"]=="REFERENCE_METADATA_MISSING" for x in issues))
    def test_no_findings_does_not_grant_authority(self):
        actions=pathway([],[],{"protected_paths":[]},[])
        self.assertTrue(any("human approval" in x.lower() for x in actions))
if __name__=="__main__": unittest.main()
