#!/usr/bin/env python3
"""Regrade cached confirm_40 answers with the locked and two post-hoc rubrics."""

import json
from collections import defaultdict

import eval_pqc
from analyze_test_160 import _boot_ci, _cluster_means
from cached_predictions import MODELS, REPORTS, SEEDS, by_axis, count_passes, load_locked, load_predictions, summarize

VIEWS = ("frozen_locked", "diagnostic_2rule", "diagnostic_3rule")
CBOM_IDS = tuple(f"confirm_cbom_{i:02d}" for i in (1, 2, 3, 4, 7, 8))
FORBIDDEN = ("none_kex_migrated", "low_no_public_key_kex")
N_BOOT = 10_000
BOOT_SEED = 42


def diagnostic_item(item, view):
    rubric = item["rubric"].copy()
    if view != "frozen_locked":
        if item["id"] in CBOM_IDS:
            rubric["hndl_priority_forbidden"] = [*rubric.get("hndl_priority_forbidden", []), *FORBIDDEN]
        if item["id"] == "confirm_da_04":
            rubric["expected_kex_status"] = ["migrated_pure_pqc"]
    if view == "diagnostic_3rule" and item["id"] == "confirm_at_05":
        rubric["expected_failure_reason"] = [x for x in rubric["expected_failure_reason"] if x != "kem_cannot_sign"]
    return {**item, "rubric": rubric}


def build_clusters(items):
    pairs = {}
    for k in range(1, 6):
        pair = [f"confirm_at_{i:02d}" for i in (2 * k - 1, 2 * k)]
        if any(items[i]["split_tag"] != "confirm_flip_pair" for i in pair) or [
            items[i]["rubric"]["expected_premise_valid"] for i in pair
        ] != [False, True]:
            raise ValueError(f"Unexpected flip pair {pair}")
        pairs[f"at_pair_{k:02d}"] = pair
    clusters = {i: name for name, pair in pairs.items() for i in pair}
    clusters.update({i: f"solo_{i}" for i in items if i not in clusters})
    if len(set(clusters.values())) != 35:
        raise ValueError("Expected 30 singletons and 5 flip pairs")
    return pairs, clusters


def paired_delta(reference, final):
    result = {"n_clusters": len(final[0])}
    for metric, before, after in zip(("score", "pass_rate"), reference, final, strict=True):
        delta = [after[c] - before[c] for c in sorted(after)]
        mean, lo, hi = _boot_ci(delta, n_boot=N_BOOT, seed=BOOT_SEED)
        result[f"delta_{metric}_cluster"] = mean
        result[f"delta_{metric}_cluster_ci95"] = [lo or 0.0, hi or 0.0]
    return result


def analyze(rows, pairs, original):
    passed = {(r["id"], r["seed"]): r["passed"] for r in rows}
    seeds = sorted({r["seed"] for r in rows})
    joint = [[passed[a, seed] and passed[b, seed] for a, b in pairs.values()] for seed in seeds]
    lost = defaultdict(list)
    for r in original:
        if r["passed"] and not passed[r["id"], r["seed"]]:
            lost[r["id"]].append(r["seed"])
    return {
        "seeds": seeds,
        "overall": summarize(rows),
        "by_axis": by_axis(rows),
        "by_split_tag": {
            tag: summarize([r for r in rows if r["split_tag"] == tag])
            for tag in ("confirm_core", "confirm_unseen_format", "confirm_flip_pair")
        },
        "triage_flip_pairs": {"n_pairs": len(pairs), **count_passes(joint)},
        "passes_lost_vs_frozen_by_item": dict(lost),
    }


def main():
    items, digest = load_locked("confirm_40")
    pairs, clusters = build_clusters(items)
    cached = {m: load_predictions("confirm_40_eval", m, items) for m in MODELS}
    cached["nosys_final_dpo_ep1"] = load_predictions("confirm_40_eval", "nosys_final_dpo_ep1", items, seeds=(42,))
    report = {
        "confirm_40_sha256": digest,
        "paired_seeds": SEEDS,
        "rules": {
            "frozen_locked": "Original eval_pqc.grade_pqc_item, checked against every cached score and pass.",
            "diagnostic_2rule": {
                "cbom_ids": CBOM_IDS,
                "highest_hndl_priority_forbidden_substrings": FORBIDDEN,
                "confirm_da_04_expected_kex_status": ["migrated_pure_pqc"],
            },
            "diagnostic_3rule": "Also remove kem_cannot_sign from confirm_at_05 expected_failure_reason.",
        },
        "taxonomy_ambiguity_note": (
            "Prompted Base accurately explained in prose that ML-KEM cannot directly encrypt bulk payloads "
            "on all three confirm_at_05 runs despite choosing kem_cannot_sign. The taxonomy lacks a precise "
            "bulk-encryption label. Both stricter views are post-hoc diagnostics."
        ),
        "triage_flip_pairs": pairs,
        "bootstrap": {
            "n_clusters": len(set(clusters.values())),
            "n_boot": N_BOOT,
            "seed": BOOT_SEED,
            "method": (
                "Paired percentile 95% intervals as in analyze_test_160. Average all three seeds and both "
                "members of each flip pair within cluster. Resample 35 equally weighted sorted clusters "
                "with replacement. Overall rates weight items equally. Joint flips require both passes at one seed."
            ),
        },
        "views": {},
    }
    for view in VIEWS:
        rubrics = {k: diagnostic_item(v, view) for k, v in items.items()}
        models, means = {}, {}
        for model, original in cached.items():
            rows = [
                {**eval_pqc.grade_pqc_item(r["output"], rubrics[r["id"]]), "seed": r["seed"]}
                for r in original
            ]
            models[model] = analyze(rows, pairs, original)
            if model in MODELS:
                means[model] = _cluster_means(rows, clusters)
        comparisons = {
            f"final_dpo_ep1 vs {m}": paired_delta(means[m], means["final_dpo_ep1"]) for m in MODELS[:-1]
        }
        report["views"][view] = {"models": models, "paired_cluster_comparisons": comparisons}
        print(view, {m: data["overall"]["pass_rate"] for m, data in models.items()})
        print(comparisons)
    (REPORTS / "confirm_40_strict_errata.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
