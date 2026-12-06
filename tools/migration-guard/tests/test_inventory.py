import json
import unittest

from inventory import build_inventory


class InventoryTests(unittest.TestCase):
    def test_preserves_static_evidence_and_calls_for_review(self):
        source = {
            "meta": "synthetic PQscan v0.3.3 fixture",
            "programs": [{
                "name": "example",
                "program_id": "sample-local-id",
                "rating": "exposed",
                "findings": [
                    {"signal": "sample", "severity": "review", "label": "needs review",
                     "detail": "synthetic observation", "count": 2, "reach": "direct", "depth": 0},
                    {"signal": "sample-note", "severity": "info", "label": "info",
                     "detail": "synthetic context", "count": 1},
                ],
                "embedded_keys": [
                    {"address": "synthetic", "on_curve": False, "usage": "stored"}
                ],
                "references": [{"program_id": "other-id", "name": "other"}],
                "depends_on_exposed": ["other"],
                "loader": "upgradeable loader", "upgradeable": False,
                "authority_kind": "none", "last_deploy_slot": 0,
                "elf_size": 1024, "graph": {"functions": 2, "direct": 1},
                "notes": ["synthetic note"],
            }],
        }
        original = json.loads(json.dumps(source))
        result = build_inventory(source)
        self.assertEqual(source, original)
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(result["source"]["meta"], source["meta"])
        self.assertEqual(result["summary"]["ratings"]["exposed"], 1)
        p = result["programs"][0]
        self.assertEqual(p["source_rating"], "exposed")
        self.assertEqual(p["signals"][0]["depth"], 0)
        self.assertEqual(p["signals"][0]["reach"], "direct")
        self.assertIn("Confirm what", p["signals"][0]["review_instruction"])
        self.assertIsNone(p["signals"][1]["reach"])
        self.assertFalse(p["signals"][1]["human_review_required"])
        self.assertIs(p["embedded_keys"][0]["on_curve"], False)
        self.assertEqual(p["references"][0]["status"], "unconfirmed_reference")
        self.assertEqual(p["reported_exposed_references"], ["other"])
        self.assertIs(p["upgrade_control"]["upgradeable"], False)
        self.assertEqual(p["upgrade_control"]["last_deploy_slot"], 0)
        self.assertEqual(p["upgrade_control"]["status"], "reported_no_upgrade_key")
        self.assertTrue(p["human_review_required"])
        p["graph"]["functions"] = 100
        self.assertEqual(source, original)

    def test_error_unknown_none_remain_distinct(self):
        rows = [
            {"name": "failed", "rating": "error", "error": "could not read", "findings": []},
            {"name": "new-version", "rating": "future value", "findings": []},
            {"name": "missing-fields"},
            {"name": "none", "rating": "none detected", "findings": []},
        ]
        result = build_inventory({"programs": rows})
        failed, unknown, missing, none = result["programs"]
        self.assertEqual(failed["error"], "could not read")
        self.assertEqual(failed["signals_status"], "unavailable")
        self.assertEqual(failed["rating"], "error")
        self.assertEqual(unknown["rating"], "unknown")
        self.assertEqual(unknown["source_rating"], "future value")
        self.assertEqual(missing["signals_status"], "unknown")
        self.assertIsNone(missing["upgrade_control"]["upgradeable"])
        self.assertEqual(none["rating"], "none detected")
        self.assertFalse(none["human_review_required"])
        self.assertEqual(result["summary"]["human_review_required"], 3)
        self.assertIn("does not mean safe", result["limitations"][0])

    def test_missing_reachability_does_not_clear_a_signal(self):
        result = build_inventory({"programs": [{
            "name": "case", "rating": "review",
            "findings": [{"signal": "sample", "severity": "review", "label": "needs review"}],
        }]})
        signal = result["programs"][0]["signals"][0]
        self.assertIsNone(signal["reach"])
        self.assertTrue(signal["human_review_required"])
        self.assertIn("not proof", signal["review_instruction"])

    def test_malformed_structure_rejected(self):
        for scan in ({}, {"programs": {}}, {"programs": [None]},
                     {"programs": [{"findings": [42]}]},
                     {"programs": [{"upgradeable": "false"}]}):
            with self.subTest(scan=scan), self.assertRaises(ValueError):
                build_inventory(scan)


if __name__ == "__main__":
    unittest.main()
