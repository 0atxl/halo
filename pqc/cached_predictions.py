"""Validate locked evaluation inputs and summarize complete, paired prediction grids."""

import hashlib
import json
from pathlib import Path

import eval_pqc

PQC = Path(__file__).resolve().parent
REPORTS = PQC / "reports"
MODELS = ("base", "prompted_base", "sft_ep2", "final_dpo_ep1")
SEEDS = (42, 43, 44)


def load_locked(dataset):
    path = PQC / "data" / f"{dataset}.jsonl"
    lock = json.loads((REPORTS / f"{dataset}_lock.json").read_text())
    if hashlib.sha256(path.read_bytes()).hexdigest() != lock["sha256"]:
        raise ValueError(f"Lock mismatch for {dataset}")
    items = {item["id"]: item for item in eval_pqc.load_jsonl(path)}
    if len(items) != sum(lock["axis_counts"].values()):
        raise ValueError(f"Unexpected item IDs in {dataset}")
    return items, lock["sha256"]


def load_predictions(directory, model, items, seeds=SEEDS):
    path = PQC / ".cache" / directory / f"preds_pqc_{model}.jsonl"
    rows = eval_pqc.load_jsonl(path)
    expected = {(key, seed) for key in items for seed in seeds}
    if len(rows) != len(expected) or {(r["id"], r["seed"]) for r in rows} != expected:
        raise ValueError(f"Incomplete or duplicate item/seed coverage in {path.name}")
    for r in rows:
        item = items[r["id"]]
        if any(r[k] != item[k] for k in ("axis", "scenario_family", "split_tag")):
            raise ValueError(f"Wrong prediction metadata for {model} {r['id']}")
        result = eval_pqc.grade_pqc_item(r["output"], item)
        if any(result[k] != r[k] for k in ("score", "passed")):
            raise ValueError(f"Frozen grade mismatch for {model} {r['id']} seed {r['seed']}")
    return rows


def count_passes(outcomes):
    counts = [sum(results) for results in outcomes]
    n_runs = sum(map(len, outcomes))
    return {
        "n_runs": n_runs,
        "passed": sum(counts),
        "passed_per_seed": counts,
        "pass_rate": round(sum(counts) / n_runs, 4),
    }


def summarize(rows):
    outcomes = [[r["passed"] for r in rows if r["seed"] == s] for s in sorted({r["seed"] for r in rows})]
    return {
        "n_items": len(outcomes[0]),
        **count_passes(outcomes),
        "score_mean": round(sum(r["score"] for r in rows) / len(rows), 4),
    }


def by_axis(rows):
    return {axis: summarize([r for r in rows if r["axis"] == axis]) for axis in sorted({r["axis"] for r in rows})}
