"""Offline regression tests for the private analyses. No prediction cache is required."""

import difflib
import json
import unittest
from copy import deepcopy

from analyze_test160_overlap_sensitivity import EXCLUDED
from audit_confirm_40_v2 import compare_prompts
from cached_predictions import REPORTS, load_locked
from rescore_confirm_40_errata import CBOM_IDS, FORBIDDEN, VIEWS, build_clusters, diagnostic_item


class PhaseDTests(unittest.TestCase):
    def test_exhaustive_similarity(self):
        # The first target is too short for the old length gate, the second fails its quick bound.
        for target in ("abcd", "abcdefzzzz"):
            prompt = "abcdefghij"
            result = compare_prompts([{"id": "c", "prompt": prompt}], [("t", target)], "train")
            self.assertEqual(result["max_prompt_seq_ratio"]["val"], difflib.SequenceMatcher(None, prompt, target).ratio())

    def test_diagnostics_are_scoped_and_leave_frozen_rubrics_intact(self):
        items, _ = load_locked("confirm_40")
        frozen = deepcopy(items)
        for view in VIEWS:
            changed = {k: diagnostic_item(v, view) for k, v in items.items()}
            expected = set()
            if view != "frozen_locked":
                expected.update((*CBOM_IDS, "confirm_da_04"))
                for key in CBOM_IDS:
                    self.assertTrue(set(FORBIDDEN) <= set(changed[key]["rubric"]["hndl_priority_forbidden"]))
                self.assertEqual(changed["confirm_da_04"]["rubric"]["expected_kex_status"], ["migrated_pure_pqc"])
            if view == "diagnostic_3rule":
                expected.add("confirm_at_05")
                self.assertEqual(changed["confirm_at_05"]["rubric"]["expected_failure_reason"], ["symmetric_not_shor_broken"])
            self.assertEqual({key for key in items if changed[key] != frozen[key]}, expected)
            self.assertEqual(items, frozen)

    def test_confirmation_denominators(self):
        items, digest = load_locked("confirm_40")
        pairs, clusters = build_clusters(items)
        report = json.loads((REPORTS / "confirm_40_strict_errata.json").read_text())
        self.assertEqual(report["confirm_40_sha256"], digest)
        self.assertEqual(report["triage_flip_pairs"], pairs)
        self.assertEqual(len(set(clusters.values())), 35)
        for view in report["views"].values():
            for model, result in view["models"].items():
                seeds = [42] if model == "nosys_final_dpo_ep1" else [42, 43, 44]
                self.assertEqual(result["seeds"], seeds)
                self.assertEqual(result["triage_flip_pairs"]["n_runs"], len(pairs) * len(seeds))
                for field in ("by_axis", "by_split_tag"):
                    for metric in ("passed", "n_runs"):
                        self.assertEqual(sum(x[metric] for x in result[field].values()), result["overall"][metric])

    def test_overlap_exclusion(self):
        items, digest = load_locked("test_160")
        report = json.loads((REPORTS / "test_160_overlap_sensitivity.json").read_text())
        self.assertEqual(report["test_160_sha256"], digest)
        self.assertEqual(set(report["excluded_ids"]), set(EXCLUDED))
        self.assertTrue(all(items[k]["axis"] == "migration_code" for k in EXCLUDED))
        for result in report["models"].values():
            self.assertEqual(result["overall"]["n_runs"], 447)
            for metric in ("passed", "n_runs"):
                retained = result["overall"][metric]
                self.assertEqual(retained + result["excluded_11"][metric], result["full_test_160"][metric])
                self.assertEqual(retained - result["by_axis"]["migration_code"][metric], result["migration_excluded_120"][metric])


if __name__ == "__main__":
    unittest.main()
