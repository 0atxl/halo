#!/usr/bin/env python3
"""Multi-seed local toolchain execution verifier for migration_code predictions.

Evaluates every seed inside eval_pqc prediction JSONLs against local Go, OpenSSL CLI,
OpenSSL C (gcc -lssl -lcrypto), TLS group, and OpenSSH checks, reporting per-seed and
3-seed mean executable pass rates, static-vs-exec confusion counts, and failure details.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import verify_code_exec  # noqa: E402


def mean_std(vals: list[float]) -> tuple[float, float]:
    if not vals:
        return 0.0, 0.0
    m = sum(vals) / len(vals)
    if len(vals) < 2:
        return m, 0.0
    var = sum((x - m) ** 2 for x in vals) / (len(vals) - 1)
    return m, math.sqrt(var)


def evaluate_model_exec(items_by_id: dict[str, dict[str, Any]], preds_path: Path) -> dict[str, Any]:
    rows = eval_pqc.load_jsonl(preds_path)
    mc_ids = set(items_by_id.keys())
    by_seed: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        if r["id"] in mc_ids:
            by_seed[int(r.get("seed", 42))].append(r)

    confusion = Counter({"sp_ep": 0, "sp_ef": 0, "sf_ep": 0, "sf_ef": 0})
    per_seed: dict[str, Any] = {}
    seed_rates: list[float] = []
    by_item_fail_reasons: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for seed in sorted(by_seed.keys()):
        recs = {r["id"]: r for r in by_seed[seed]}
        ep_cnt = 0
        sp_cnt = 0
        for item_id, item in sorted(items_by_id.items()):
            rec = recs.get(item_id, {"output": "", "passed": False, "score": 0.0})
            raw = rec.get("output", "")
            st_ok = bool(rec.get("passed"))
            ex_ok, ex_msg = verify_code_exec.run_exec_check(item, raw)
            if st_ok:
                sp_cnt += 1
            if ex_ok:
                ep_cnt += 1
            else:
                by_item_fail_reasons[item_id].append({
                    "seed": seed,
                    "exec_kind": item.get("exec_spec", {}).get("kind", "unknown"),
                    "static_passed": st_ok,
                    "exec_msg": ex_msg,
                })
            confusion[("sp_" if st_ok else "sf_") + ("ep" if ex_ok else "ef")] += 1

        n = len(items_by_id)
        rate = ep_cnt / max(n, 1)
        seed_rates.append(rate)
        per_seed[str(seed)] = {
            "n": n,
            "static_pass": sp_cnt,
            "exec_pass": ep_cnt,
            "exec_pass_rate": round(rate, 4),
        }

    m, sd = mean_std(seed_rates)
    return {
        "preds_path": str(preds_path),
        "n_items": len(items_by_id),
        "n_seeds": len(by_seed),
        "exec_pass_rate_mean": round(m, 4),
        "exec_pass_rate_seed_std": round(sd, 4),
        "per_seed": per_seed,
        "confusion_all_seeds": dict(confusion),
        "failures_by_item": dict(by_item_fail_reasons),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-seed local toolchain verifier for migration_code predictions.")
    parser.add_argument("--eval_data", required=True)
    parser.add_argument("--preds", nargs="+", required=True, help="Pairs of label=path_to_preds_pqc.jsonl")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    mc_items = [x for x in eval_pqc.load_jsonl(Path(args.eval_data)) if x.get("axis") == "migration_code"]
    items_by_id = {x["id"]: x for x in mc_items}

    summary: dict[str, Any] = {"eval_data": args.eval_data, "n_mc_items": len(items_by_id), "models": {}}
    for spec in args.preds:
        if "=" not in spec:
            raise ValueError(f"Expected label=path, got {spec!r}")
        label, p_str = spec.split("=", 1)
        res = evaluate_model_exec(items_by_id, Path(p_str))
        summary["models"][label] = res
        print(
            f"[{label}] exec={res['exec_pass_rate_mean']:.1%} (±{res['exec_pass_rate_seed_std']:.1%}) "
            f"| per_seed={ {k: v['exec_pass'] for k, v in res['per_seed'].items()} } "
            f"| confusion={res['confusion_all_seeds']}",
            flush=True,
        )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
