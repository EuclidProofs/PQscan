"""Synthetic tests for the offline release gate."""

import unittest

from gate import evaluate_release


def snapshot(digest, *, program_id="synthetic-program", authority="authority-a", signals=()):
    return {
        "program_id": program_id,
        "artifact_sha256": digest * 64,
        "upgrade_authority": authority,
        "signals": list(signals),
    }


def policy(*, authority="authority-a", **options):
    return {
        "program_id": "synthetic-program",
        "approved_candidate_sha256": "b" * 64,
        "expected_upgrade_authority": authority,
        **options,
    }


def codes(result, stage):
    return [blocker["code"] for blocker in result[stage]["blockers"]]


class ReleaseGateTest(unittest.TestCase):
    def test_preflight_has_no_observation_claim(self):
        result = evaluate_release(snapshot("a"), snapshot("B"), policy())
        self.assertTrue(result["ok"])
        self.assertEqual(result["preflight"]["status"], "pass")
        self.assertEqual(result["post_deploy"], {"status": "not_requested", "blockers": []})

    def test_program_hash_and_candidate_authority_mismatches(self):
        result = evaluate_release(
            snapshot("a", program_id="old-elsewhere"),
            snapshot("c", program_id="new-elsewhere", authority="wrong-authority"),
            policy(),
        )
        self.assertFalse(result["ok"])
        self.assertCountEqual(
            codes(result, "preflight"),
            ["baseline_program_id_mismatch", "candidate_program_id_mismatch",
             "candidate_hash_mismatch", "candidate_authority_mismatch"],
        )

    def test_explicit_null_authority(self):
        self.assertTrue(evaluate_release(snapshot("a"), snapshot("b", authority=None), policy(authority=None))["ok"])
        self.assertIn("candidate_authority_mismatch", codes(
            evaluate_release(snapshot("a"), snapshot("b"), policy(authority=None)), "preflight",
        ))

    def test_new_signals_deny_by_default_and_allow_with_exact_approval(self):
        before = snapshot("a", signals=("read", "remove"))
        after = snapshot("b", signals=("write", "read", "admin"))
        result = evaluate_release(before, after, policy(approved_new_signals=["write"]))
        self.assertFalse(result["ok"])
        self.assertEqual(result["preflight"]["added_signals"], ["admin", "write"])
        self.assertEqual(result["preflight"]["removed_signals"], ["remove"])
        self.assertIn("unapproved_new_signals", codes(result, "preflight"))
        self.assertFalse(evaluate_release(before, after, policy())["ok"])
        self.assertTrue(evaluate_release(before, after, policy(approved_new_signals=["admin", "write"]))["ok"])

    def test_malformed_and_unknown_snapshot_data_block(self):
        good = snapshot("b")
        malformed = [
            None, {"signals": []}, {**good, "extra_field": "x"},
            {**good, "artifact_sha256": "not-a-digest"},
            {**good, "program_id": "synthetic-program "},
            {**good, "upgrade_authority": False}, {**good, "signals": ("read",)},
            {**good, "signals": ["read", "read"]}, {**good, "signals": [" "]},
            {**good, "signals": [0]}, {**good, "signals": ["line\nbreak"]},
            {k: v for k, v in good.items() if k != "upgrade_authority"},
        ]
        for item in malformed:
            with self.subTest(candidate=item):
                result = evaluate_release(snapshot("a"), item, policy())
                self.assertFalse(result["ok"])
                self.assertIn("invalid_candidate", codes(result, "preflight"))

    def test_malformed_policy_and_baseline_block(self):
        result = evaluate_release(
            {**snapshot("a"), "extra": 1}, snapshot("b"),
            {**policy(approved_new_signals="write"), "unrecognized": True},
            snapshot("b"),
        )
        self.assertFalse(result["ok"])
        self.assertIn("invalid_baseline", codes(result, "preflight"))
        self.assertIn("invalid_policy", codes(result, "preflight"))
        self.assertEqual(codes(result, "post_deploy"), ["invalid_policy"])

    def test_observed_post_deploy_pass_is_supplied_snapshot_parity_only(self):
        result = evaluate_release(snapshot("a"), snapshot("b"), policy(), snapshot("B", signals=["not compared"]))
        self.assertTrue(result["ok"])
        self.assertEqual(result["post_deploy"], {"status": "pass", "blockers": []})

    def test_observed_mismatches_block_independently_of_clean_preflight(self):
        result = evaluate_release(
            snapshot("a"), snapshot("b"), policy(),
            snapshot("c", program_id="other", authority=None),
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["preflight"]["status"], "pass")
        self.assertEqual(result["post_deploy"]["status"], "blocked")
        self.assertCountEqual(
            codes(result, "post_deploy"),
            ["observed_program_id_mismatch", "observed_hash_mismatch", "observed_authority_mismatch"],
        )

    def test_observed_schema_is_required_even_without_signal_comparison(self):
        result = evaluate_release(snapshot("a"), snapshot("b"), policy(),
                                  {**snapshot("b"), "signals": ["read", "read"]})
        self.assertFalse(result["ok"])
        self.assertEqual(codes(result, "post_deploy"), ["invalid_observed"])

    def test_observation_cannot_override_failed_preflight(self):
        result = evaluate_release(snapshot("a"), snapshot("c"), policy(), snapshot("b"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["preflight"]["status"], "blocked")
        self.assertEqual(result["post_deploy"]["status"], "pass")


if __name__ == "__main__":
    unittest.main()
