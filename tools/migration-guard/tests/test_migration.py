import copy
import unittest
from migration import evaluate_migration


def synthetic_inputs():
    candidate = {"program": "synthetic-program", "artifact_sha256": "a" * 64}
    specs = [("new", "new_path", "allowed"), ("old", "legacy_after_cutover", "denied"),
             ("recovery", "recovery", "available"), ("cap", "resource_limits", "within_limits")]
    limits = {"compute_units": 1000, "transaction_bytes": 100}
    cases = [dict(case_id=i, scenario=s, expected_outcome=o) for i, s, o in specs]
    results = [dict(case_id=i, outcome=o, evidence_ref="synthetic:case/" + i) for i, _, o in specs]
    results[-1].update(limits)
    return ({"candidate": dict(candidate), "limits": limits, "test_cases": cases},
            {"candidate": dict(candidate), "test_results": results})


class MigrationTests(unittest.TestCase):
    def assert_denied(self, plan, observations, code):
        result = evaluate_migration(plan, observations)
        self.assertEqual(result["status"], "DENY")
        self.assertFalse(result["ready"])
        self.assertIn(code, {finding["code"] for finding in result["findings"]})
        return result

    def test_synthetic_allow(self):
        plan, obs = synthetic_inputs()
        obs["candidate"]["artifact_sha256"] = "A" * 64
        before = copy.deepcopy((plan, obs))
        result = evaluate_migration(plan, obs)
        self.assertEqual(result["scope"], "offline_declared_evidence")
        self.assertEqual(result["status"], "ALLOW")
        self.assertTrue(result["ready"])
        self.assertEqual(len(result["checks"]), 4)
        self.assertTrue(all(check["passed"] for check in result["checks"]))
        self.assertEqual((plan, obs), before)

    def test_binding_fails_closed(self):
        for key, value, code in (("program", "other", "candidate_mismatch"),
                                 ("artifact_sha256", "b" * 64, "candidate_mismatch"),
                                 ("artifact_sha256", "z" * 64, "invalid_observed_candidate"),
                                 ("program", " ", "invalid_observed_candidate")):
            with self.subTest(key=key, value=value):
                plan, obs = synthetic_inputs()
                obs["candidate"][key] = value
                self.assertFalse(any(c["passed"] for c in self.assert_denied(plan, obs, code)["checks"]))

    def test_each_required_declaration_result_and_reference(self):
        for i in range(4):
            for field, where, code in (("test_cases", 0, "missing_required_scenario"),
                                       ("test_results", 1, "missing_test_result")):
                with self.subTest(i=i, field=field):
                    inputs = synthetic_inputs()
                    inputs[where][field].pop(i)
                    self.assert_denied(*inputs, code)
            plan, obs = synthetic_inputs()
            obs["test_results"][i]["evidence_ref"] = " "
            self.assert_denied(plan, obs, "missing_evidence_ref")
            plan, obs = synthetic_inputs()
            obs["test_results"][i]["outcome"] = "failed"
            self.assert_denied(plan, obs, "outcome_mismatch")

    def test_legacy_allowed_cannot_be_redefined_as_pass(self):
        plan, obs = synthetic_inputs()
        plan["test_cases"][1]["expected_outcome"] = "allowed"
        obs["test_results"][1]["outcome"] = "allowed"
        self.assert_denied(plan, obs, "incorrect_expected_outcome")

    def test_resource_caps(self):
        for metric, cap in (("compute_units", 1000), ("transaction_bytes", 100)):
            with self.subTest(metric=metric):
                plan, obs = synthetic_inputs()
                plan["limits"].pop(metric)
                self.assert_denied(plan, obs, "invalid_resource_limit")
                plan, obs = synthetic_inputs()
                obs["test_results"][-1].pop(metric)
                self.assert_denied(plan, obs, "invalid_measurement")
                for invalid in (True, "1", 1.0, 0, -1):
                    plan, obs = synthetic_inputs()
                    obs["test_results"][-1][metric] = invalid
                    self.assert_denied(plan, obs, "invalid_measurement")
                for index in (-1, 0):
                    plan, obs = synthetic_inputs()
                    obs["test_results"][index][metric] = cap + 1
                    self.assert_denied(plan, obs, "resource_limit_exceeded")

    def test_duplicate_unplanned_and_malformed_inputs(self):
        for field, where in (("test_cases", 0), ("test_results", 1)):
            inputs = synthetic_inputs()
            inputs[where][field].append(dict(inputs[where][field][0]))
            self.assert_denied(*inputs, "duplicate_case_id")
        plan, obs = synthetic_inputs()
        obs["test_results"].append({"case_id": "unplanned"})
        self.assert_denied(plan, obs, "unplanned_test_result")
        plan, obs = synthetic_inputs()
        plan["test_cases"][0]["scenario"] = []
        self.assert_denied(plan, obs, "unknown_scenario")
        self.assert_denied([], {}, "invalid_plan")
        self.assert_denied({}, [], "invalid_observations")
