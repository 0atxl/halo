#!/usr/bin/env python3
"""Filter self-distilled Base Ministral-3-8B replay responses locally:
- math: keep only if eval_pqc.grade_general_item matches exact ground truth
- python_code: execute extracted fenced python + unit assertions in isolated temp dir
- cs_mcq: keep only if eval_pqc.grade_general_item matches expected MCQ choice

Target ~260-300 verified replay rows saved to pqc/.cache/sft_raw/general_replay_verified.jsonl.
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def run_python_unit_tests(raw_output: str, tests: str) -> tuple[bool, str]:
    code, mode = eval_pqc.extract_code_block(raw_output)
    if not code:
        return False, f"no_code:{mode}"
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "sol_test.py"
        p.write_text(f"{code}\n\n{tests}\nprint('OK')\n", encoding="utf-8")
        try:
            proc = subprocess.run([sys.executable, str(p)], cwd=td, capture_output=True, text=True, timeout=5)
            if proc.returncode == 0 and "OK" in proc.stdout:
                return True, "ok"
            return False, (proc.stderr or proc.stdout).strip()[:160]
        except subprocess.TimeoutExpired:
            return False, "timeout"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", default="pqc/.cache/replay_raw_preds.jsonl")
    parser.add_argument("--out", default="pqc/.cache/sft_raw/general_replay_verified.jsonl")
    parser.add_argument("--max_keep", type=int, default=290)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    raw_rows = eval_pqc.load_jsonl(REPO / args.raw)
    passed_by_cat: dict[str, list[dict[str, Any]]] = {
        "general_math_replay": [],
        "python_code_replay": [],
        "general_cs_mcq_replay": [],
    }
    stats = Counter()

    for row in raw_rows:
        cat = row["category"]
        stats[f"total_{cat}"] += 1
        out = (row.get("output") or "").strip()
        if len(out) < 15:
            stats[f"fail_short_{cat}"] += 1
            continue

        ver = row["verify"]
        vtype = ver["type"]
        if vtype in ("numeric", "mcq"):
            res = eval_pqc.grade_general_item(out, ver)
            ok = bool(res["passed"])
        elif vtype == "python_test":
            ok, _ = run_python_unit_tests(out, ver["tests"])
        else:
            ok = False

        if ok:
            stats[f"pass_{cat}"] += 1
            passed_by_cat[cat].append({
                "id": row["id"],
                "axis": cat,
                "category": cat,
                "prompt": row["prompt"],
                "answer": out,
                "verified_by": vtype,
            })
        else:
            stats[f"fail_check_{cat}"] += 1

    # Stratified cap if total verified exceeds max_keep (preserve proportions cleanly)
    all_passed = sum(passed_by_cat.values(), [])
    kept: list[dict[str, Any]] = []
    if len(all_passed) <= args.max_keep:
        kept = all_passed
    else:
        rng = random.Random(args.seed)
        quotas = {"general_math_replay": 125, "python_code_replay": 95, "general_cs_mcq_replay": 70}
        used_ids = set()
        for cat, q in quotas.items():
            pool = list(passed_by_cat[cat])
            rng.shuffle(pool)
            take = pool[:q]
            kept.extend(take)
            used_ids.update(x["id"] for x in take)
        leftover = [x for x in all_passed if x["id"] not in used_ids]
        rng.shuffle(leftover)
        kept.extend(leftover[: max(0, args.max_keep - len(kept))])

    out_path = REPO / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in kept:
            f.write(json.dumps(row) + "\n")

    print(json.dumps({
        "raw_total": len(raw_rows),
        "verified_total": len(all_passed),
        "kept_total": len(kept),
        "counts_passed": {k: len(v) for k, v in passed_by_cat.items()},
        "counts_kept": dict(Counter(x["category"] for x in kept)),
        "stats": dict(stats),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
