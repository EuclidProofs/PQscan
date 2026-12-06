"""Smoke tests through the public command-line entry point."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GATE_FILES = ("examples/baseline.json", "examples/candidate.json", "examples/policy.json")


class CliTests(unittest.TestCase):
    def run_guard(self, *args, exit_code=0):
        response = subprocess.run(
            [sys.executable, "-B", "guard.py", *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(response.returncode, exit_code, (response.stdout, response.stderr))
        if exit_code == 1:
            self.assertEqual(response.stdout, "")
            document = json.loads(response.stderr)
            self.assertEqual(document["status"], "ERROR")
            self.assertTrue(document["error"])
        else:
            self.assertEqual(response.stderr, "")
            document = json.loads(response.stdout)
        return document

    def test_inventory(self):
        report = self.run_guard("inventory", "examples/pqscan.json")
        self.assertEqual(report["summary"]["programs"], 1)
        self.assertEqual(report["summary"]["human_review_required"], 1)
        self.assertEqual(report["programs"][0]["program_id"], "DEMO_PROGRAM")
        self.assertEqual(report["programs"][0]["signals"][0]["signal"], "manual-review")

    def test_gate_pass_without_observation(self):
        report = self.run_guard("gate", *GATE_FILES)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["post_deploy"]["status"], "not_requested")

    def test_gate_observed_match_and_mismatch(self):
        # Candidate file here is only a synthetic stand-in for a separately
        # acquired observation; it demonstrates comparison, not provenance.
        report = self.run_guard("gate", *GATE_FILES, "--observed", GATE_FILES[1])
        self.assertEqual(report["post_deploy"]["status"], "pass")
        report = self.run_guard(
            "gate", *GATE_FILES, "--observed", "examples/observed_mismatch.json", exit_code=2
        )
        self.assertIs(report["ok"], False)
        self.assertEqual(report["preflight"]["status"], "pass")
        self.assertEqual(report["post_deploy"]["status"], "blocked")

    def test_rehearsal_accepts_complete_evidence(self):
        report = self.run_guard("rehearse", "examples/plan.json", "examples/observations.json")
        self.assertEqual(report["status"], "ALLOW")
        self.assertEqual(report["scope"], "offline_declared_evidence")
        self.assertIs(report["ready"], True)

    def test_rehearsal_blocks_numeric_overage_even_if_declared_ok(self):
        report = self.run_guard(
            "migration", "examples/plan.json", "examples/observations_over_budget.json", exit_code=2
        )
        self.assertEqual(report["status"], "DENY")
        self.assertIs(report["ready"], False)

    def test_rehearsal_blocks_missing_evidence(self):
        source = ROOT / "examples/observations.json"
        for variant in ("missing_result", "missing_evidence_ref"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as work:
                observations = json.loads(source.read_text(encoding="utf-8"))
                if variant == "missing_result":
                    observations["test_results"].pop()
                else:
                    del observations["test_results"][0]["evidence_ref"]
                path = Path(work) / f"{variant}.json"
                path.write_text(json.dumps(observations), encoding="utf-8")
                report = self.run_guard("rehearse", "examples/plan.json", str(path), exit_code=2)
                self.assertEqual(report["status"], "DENY")
                self.assertIs(report["ready"], False)
                expected = "missing_test_result" if variant == "missing_result" else variant
                self.assertIn(expected, [finding["code"] for finding in report["findings"]])

    def test_invalid_args_and_inputs_exit_one_with_json_error(self):
        self.run_guard("missing-command", exit_code=1)
        self.run_guard("inventory", "examples/does-not-exist.json", exit_code=1)
        cases = {
            "invalid.json": "{",
            "duplicate.json": '{"programs":[],"programs":[]}',
            "infinite.json": '{"programs":[],"meta":1e9999}',
            "not-object.json": "[]",
            "wrong-schema.json": '{"programs":43}',
        }
        with tempfile.TemporaryDirectory() as work:
            for name, content in cases.items():
                with self.subTest(name=name):
                    path = Path(work) / name
                    path.write_text(content, encoding="utf-8")
                    self.run_guard("inventory", str(path), exit_code=1)

    def test_gate_and_rehearsal_malformed_shape_exit_one(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "missing-fields.json"
            path.write_text("{}", encoding="utf-8")
            self.run_guard("gate", GATE_FILES[0], GATE_FILES[1], str(path), exit_code=1)
            self.run_guard("rehearse", "examples/plan.json", str(path), exit_code=1)
            path.write_text("null", encoding="utf-8")
            self.run_guard("gate", *GATE_FILES, "--observed", str(path), exit_code=1)
            self.run_guard("gate", *GATE_FILES, "--observed", "", exit_code=1)


if __name__ == "__main__":
    unittest.main()
