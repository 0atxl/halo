#!/usr/bin/env python3
"""Measure overlap sensitivity on cached test_160 predictions without changing the locked evaluation."""

import json

from cached_predictions import MODELS, REPORTS, SEEDS, by_axis, load_locked, load_predictions, summarize

EXCLUDED = tuple(f"test_mc_{i:02d}" for i in (7, 9, 21, 22, 23, 24, 25, 26, 29, 30, 31))


def main():
    items, digest = load_locked("test_160")
    migration = {k for k, item in items.items() if item["axis"] == "migration_code"}
    if len(migration) != 40 or not migration.issuperset(EXCLUDED):
        raise ValueError("The exclusions must all be migration_code items")
    report = {
        "test_160_sha256": digest,
        "seeds": SEEDS,
        "method": (
            "Post-hoc exclusion of 11 migration gold answers matching a normalized SFT assistant or "
            "DPO chosen code block under audit_confirm_40.normalize_code_tokens. All seeds removed together. "
            "This sensitivity check does not establish independence of the remaining items."
        ),
        "excluded_ids": EXCLUDED,
        "verbatim_match": "test_mc_30 is a verbatim C snippet match with train_0609.",
        "models": {},
    }
    for model in MODELS:
        rows = load_predictions("final_test160_eval", model, items)
        retained = [r for r in rows if r["id"] not in EXCLUDED]
        result = {
            "full_test_160": summarize(rows),
            "overall": summarize(retained),
            "by_axis": by_axis(retained),
            "migration_excluded_120": summarize([r for r in rows if r["id"] not in migration]),
            "excluded_11": summarize([r for r in rows if r["id"] in EXCLUDED]),
        }
        report["models"][model] = result
        print(model, result)
    (REPORTS / "test_160_overlap_sensitivity.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
