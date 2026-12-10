#!/usr/bin/env python3
"""Build paired-cluster sidecar (pqc/data/test_160_pairs.json) without touching test_160.jsonl,
and run clustered bootstrap + unseen-transfer + triage flip-pair analysis on test_160 predictions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def build_clusters(items: list[dict[str, Any]]) -> dict[str, Any]:
    by_id = {x["id"]: x for x in items}
    item_to_cluster: dict[str, str] = {}
    clusters: dict[str, list[str]] = {}
    transfer_pairs: list[dict[str, str]] = []
    triage_flip_pairs: list[dict[str, str]] = []

    # 12 CBOM transfer/familiar pairs: (test_cbom_01, test_cbom_02) ... (test_cbom_23, test_cbom_24)
    for k in range(1, 13):
        t_id = f"test_cbom_{2 * k - 1:02d}"
        f_id = f"test_cbom_{2 * k:02d}"
        assert t_id in by_id and f_id in by_id, f"Missing CBOM pair {(t_id, f_id)}"
        assert by_id[t_id].get("split_tag") == "transfer_unseen_format"
        assert by_id[f_id].get("split_tag") == "familiar_counterpart"
        cid = f"cbom_pair_{k:02d}"
        clusters[cid] = [t_id, f_id]
        item_to_cluster[t_id] = cid
        item_to_cluster[f_id] = cid
        fam = by_id[t_id].get("scenario_family", "")
        if "haproxy" in fam:
            subfmt = "haproxy"
        elif "envoy" in fam:
            subfmt = "envoy"
        else:
            subfmt = "java_bouncycastle"
        transfer_pairs.append({"cluster_id": cid, "transfer_id": t_id, "familiar_id": f_id, "subformat": subfmt})

    # 20 Adversarial triage flip pairs: (test_at_01, test_at_02) ... (test_at_39, test_at_40)
    for k in range(1, 21):
        i_id = f"test_at_{2 * k - 1:02d}"
        v_id = f"test_at_{2 * k:02d}"
        assert i_id in by_id and v_id in by_id, f"Missing AT pair {(i_id, v_id)}"
        cid = f"at_pair_{k:02d}"
        clusters[cid] = [i_id, v_id]
        item_to_cluster[i_id] = cid
        item_to_cluster[v_id] = cid
        triage_flip_pairs.append({"cluster_id": cid, "invalid_id": i_id, "valid_id": v_id})

    # Remaining 96 singletons
    for x in items:
        iid = x["id"]
        if iid not in item_to_cluster:
            cid = f"solo_{iid}"
            clusters[cid] = [iid]
            item_to_cluster[iid] = cid

    assert len(clusters) == 128, f"Expected 128 independent clusters, got {len(clusters)}"
    assert len(item_to_cluster) == 160, f"Expected 160 mapped items, got {len(item_to_cluster)}"
    return {
        "n_items": len(items),
        "n_clusters": len(clusters),
        "clusters": clusters,
        "item_to_cluster": item_to_cluster,
        "transfer_pairs": transfer_pairs,
        "triage_flip_pairs": triage_flip_pairs,
    }


def _cluster_means(records: list[dict[str, Any]], item_to_cluster: dict[str, str]) -> tuple[dict[str, float], dict[str, float]]:
    c_scores: dict[str, list[float]] = defaultdict(list)
    c_pass: dict[str, list[float]] = defaultdict(list)
    for r in records:
        cid = item_to_cluster[r["id"]]
        c_scores[cid].append(float(r["score"]))
        c_pass[cid].append(1.0 if r["passed"] else 0.0)
    return (
        {c: sum(v) / len(v) for c, v in c_scores.items()},
        {c: sum(v) / len(v) for c, v in c_pass.items()},
    )


def _boot_ci(vals: list[float], n_boot: int = 2000, seed: int = 12345) -> tuple[float, float, float]:
    point = sum(vals) / len(vals)
    rng = random.Random(seed)
    n = len(vals)
    boots = [sum(vals[rng.randrange(n)] for _ in range(n)) / n for _ in range(n_boot)]
    boots.sort()
    return round(point, 4), round(boots[int(0.025 * n_boot)], 4), round(boots[int(0.975 * n_boot)], 4)


def analyze_model(records: list[dict[str, Any]], sidecar: dict[str, Any]) -> dict[str, Any]:
    itc = sidecar["item_to_cluster"]
    by_seed_id: dict[int, dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in records:
        by_seed_id[int(r["seed"])][r["id"]] = r

    seeds = sorted(by_seed_id.keys())
    tpairs = sidecar["transfer_pairs"]
    at_pairs = sidecar["triage_flip_pairs"]

    # Transfer /12 & subformat breakdown & paired consistency
    t_seed_cnts = []
    f_seed_cnts = []
    both_seed_cnts = []
    sub_counts: dict[str, list[int]] = defaultdict(list)
    sub_fam_counts: dict[str, list[int]] = defaultdict(list)
    at_both_cnts = []
    at_inv_cnts = []
    at_val_cnts = []

    for s in seeds:
        rec = by_seed_id[s]
        t_cnt = sum(1 for p in tpairs if rec[p["transfer_id"]]["passed"])
        f_cnt = sum(1 for p in tpairs if rec[p["familiar_id"]]["passed"])
        b_cnt = sum(1 for p in tpairs if rec[p["transfer_id"]]["passed"] and rec[p["familiar_id"]]["passed"])
        t_seed_cnts.append(t_cnt)
        f_seed_cnts.append(f_cnt)
        both_seed_cnts.append(b_cnt)

        for sf in ("haproxy", "envoy", "java_bouncycastle"):
            sfp = [p for p in tpairs if p["subformat"] == sf]
            sub_counts[sf].append(sum(1 for p in sfp if rec[p["transfer_id"]]["passed"]))
            sub_fam_counts[sf].append(sum(1 for p in sfp if rec[p["familiar_id"]]["passed"]))

        at_inv = sum(1 for p in at_pairs if rec[p["invalid_id"]]["passed"])
        at_val = sum(1 for p in at_pairs if rec[p["valid_id"]]["passed"])
        at_both = sum(1 for p in at_pairs if rec[p["invalid_id"]]["passed"] and rec[p["valid_id"]]["passed"])
        at_inv_cnts.append(at_inv)
        at_val_cnts.append(at_val)
        at_both_cnts.append(at_both)

    return {
        "n_seeds": len(seeds),
        "transfer_unseen_format": {
            "pass_counts_per_seed_of_12": t_seed_cnts,
            "mean_of_12": round(sum(t_seed_cnts) / len(t_seed_cnts), 2),
            "familiar_counts_per_seed_of_12": f_seed_cnts,
            "familiar_mean_of_12": round(sum(f_seed_cnts) / len(f_seed_cnts), 2),
            "paired_both_correct_per_seed_of_12": both_seed_cnts,
            "paired_both_correct_mean_of_12": round(sum(both_seed_cnts) / len(both_seed_cnts), 2),
            "by_subformat_per_seed_of_4": {sf: sub_counts[sf] for sf in ("haproxy", "envoy", "java_bouncycastle")},
            "by_subformat_mean_of_4": {sf: round(sum(sub_counts[sf]) / len(sub_counts[sf]), 2) for sf in ("haproxy", "envoy", "java_bouncycastle")},
            "familiar_by_subformat_per_seed_of_4": {sf: sub_fam_counts[sf] for sf in ("haproxy", "envoy", "java_bouncycastle")},
        },
        "triage_flip_pairs": {
            "invalid_pass_per_seed_of_20": at_inv_cnts,
            "valid_pass_per_seed_of_20": at_val_cnts,
            "joint_both_pass_per_seed_of_20": at_both_cnts,
            "joint_both_pass_mean_of_20": round(sum(at_both_cnts) / len(at_both_cnts), 2),
        },
        "clustered_bootstrap_128": _clustered_ci(records, itc),
    }


def _clustered_ci(records: list[dict[str, Any]], itc: dict[str, str]) -> dict[str, Any]:
    cs, cp = _cluster_means(records, itc)
    cids = sorted(cs.keys())
    sm, slo, shi = _boot_ci([cs[c] for c in cids])
    pm, plo, phi = _boot_ci([cp[c] for c in cids])
    return {
        "n_clusters": len(cids),
        "score_mean_cluster": sm,
        "score_cluster_ci95": [slo, shi],
        "pass_rate_mean_cluster": pm,
        "pass_rate_cluster_ci95": [plo, phi],
    }


def paired_cluster_delta(base_records: list[dict[str, Any]], cand_records: list[dict[str, Any]], itc: dict[str, str]) -> dict[str, Any]:
    bs, bp = _cluster_means(base_records, itc)
    cs, cp = _cluster_means(cand_records, itc)
    common = sorted(set(bs) & set(cs))
    ds, dslo, dshi = _boot_ci([cs[c] - bs[c] for c in common])
    dp, dplo, dphi = _boot_ci([cp[c] - bp[c] for c in common])
    return {
        "n_clusters": len(common),
        "delta_score_cluster": ds,
        "delta_score_cluster_ci95": [dslo, dshi],
        "delta_pass_rate_cluster": dp,
        "delta_pass_rate_cluster_ci95": [dplo, dphi],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Paired-cluster analysis sidecar for locked test_160.jsonl")
    parser.add_argument("--eval_data", default=str(REPO / "pqc/data/test_160.jsonl"))
    parser.add_argument("--sidecar", default=str(REPO / "pqc/data/test_160_pairs.json"))
    parser.add_argument("--build_pairs_only", action="store_true")
    parser.add_argument("--preds", nargs="*", default=[], help="Pairs label=path_to_preds_pqc.jsonl")
    parser.add_argument("--out", default=str(REPO / "pqc/reports/test_160_paired_analysis.json"))
    args = parser.parse_args()

    eval_path = Path(args.eval_data)
    items = eval_pqc.load_jsonl(eval_path)
    sidecar = build_clusters(items)
    sidecar["test_160_sha256"] = hashlib.sha256(eval_path.read_bytes()).hexdigest()

    sidecar_path = Path(args.sidecar)
    sidecar_path.parent.mkdir(parents=True, exist_ok=True)
    sidecar_path.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote paired-cluster sidecar ({sidecar['n_clusters']} clusters for {sidecar['n_items']} items) -> {sidecar_path}")
    if args.build_pairs_only:
        return 0

    records_by_label: dict[str, list[dict[str, Any]]] = {}
    out_data: dict[str, Any] = {
        "test_160_sha256": sidecar["test_160_sha256"],
        "n_clusters": sidecar["n_clusters"],
        "models": {},
        "paired_cluster_comparisons": {},
    }
    for spec in args.preds:
        label, p_str = spec.split("=", 1)
        recs = eval_pqc.load_jsonl(Path(p_str))
        records_by_label[label] = recs
        out_data["models"][label] = analyze_model(recs, sidecar)

    if "final_dpo_ep1" in records_by_label:
        cand = records_by_label["final_dpo_ep1"]
        for ref_lbl in ("base", "prompted_base", "sft_ep2"):
            if ref_lbl in records_by_label:
                out_data["paired_cluster_comparisons"][f"final_dpo_ep1 vs {ref_lbl}"] = paired_cluster_delta(
                    records_by_label[ref_lbl], cand, sidecar["item_to_cluster"]
                )
    if "sft_ep2" in records_by_label and "base" in records_by_label:
        out_data["paired_cluster_comparisons"]["sft_ep2 vs base"] = paired_cluster_delta(
            records_by_label["base"], records_by_label["sft_ep2"], sidecar["item_to_cluster"]
        )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out_data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote paired analysis -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
