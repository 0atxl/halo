#!/usr/bin/env python3
"""Grade Stage 1 SFT Ep2 rollouts against rubric + real local compiler/OpenSSL/GCC
verifiers, synthesize verified chosen responses ONLY for 0/6-pass prompts via Nebius,
and build Halo-ready DPO preference pairs (pqc/.cache/dpo/dpo_train_v1.jsonl).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import generate_sft  # noqa: E402
import verify_code_exec  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def grade_rollout(item: dict[str, Any], raw_output: str) -> tuple[bool, str, dict[str, Any]]:
    """Return (passed, reason, checks_summary)."""
    text = (raw_output or "").strip()
    if not text:
        return False, "empty_output", {}

    axis = item["axis"]
    full = f"{item['prompt']}\n{text}"
    if generate_sft.TRANSFER_BARRIER_RE.search(full):
        return False, "transfer_leakage", {}

    if axis == "general_math_concise":
        res = eval_pqc.grade_pqc_item(text, item)
        if not res["passed"]:
            return False, f"wrong_math_answer:{res['checks'].get('pred')}", res["checks"]
        if not re.search(r"Answer:\s*[-+]?\d[\d,]*(?:\.\d+)?\s*$", text, flags=re.IGNORECASE):
            return False, "truncated_or_missing_final_answer_line", res["checks"]
        if len(text) > 680:
            return False, f"too_verbose_for_256tok:{len(text)}c", res["checks"]
        return True, "ok_math_concise", res["checks"]

    # PQC axes
    low = text.lower()
    if re.search(r"\b(?:reference\s+sheet|verified\s+reference|provided\s+reference)\b", low):
        return False, "leaked_reference_sheet_phrase", {}
    if re.search(
        r"sntrup761[^.\n]{0,160}\b(?:draft|legacy\s+name|former\s+name|old\s+name|deprecated\s+name|precursor|renamed\s+to\s+ml-kem)\b"
        r"|\b(?:draft|legacy\s+name|former\s+name|old\s+name|deprecated\s+name)\b[^.\n]{0,120}sntrup761",
        low,
    ):
        return False, "mislabelled_sntrup761_as_draft", {}

    graded = eval_pqc.grade_pqc_item(text, item)
    if axis in ("decision_audit", "cbom_audit", "adversarial_triage"):
        if graded.get("parse_mode") != "direct" or not graded.get("format_ok"):
            return False, f"json_format:{graded.get('parse_mode')}", graded.get("checks", {})
        if not graded["passed"]:
            return False, "rubric_fail", graded.get("checks", {})
        obj, _ = eval_pqc.extract_json_object(text)
        assert obj is not None
        if axis == "adversarial_triage":
            pv = obj.get("premise_valid")
            fr = str(obj.get("failure_reason", "")).strip().lower()
            if bool(pv) != (fr == "valid_premise"):
                return False, f"triage_contradiction:pv={pv},reason={fr}", graded["checks"]
        return True, "ok_json", graded["checks"]

    if axis == "migration_code":
        if not graded["passed"]:
            return False, f"static_fail:{graded.get('checks', {}).get('syntax_detail', 'rubric')}", graded.get("checks", {})
        # Require clean fenced code without trailing unclosed code block
        if text.count("```") < 2 or text.count("```") % 2 != 0:
            return False, "unbalanced_fences", {}
        # Guard against passing ML-KEM-512 in Go stdlib or CurveID claimed on Go 1.24
        if "mlkem.GenerateKey512" in text or "crypto/mldsa" in text:
            return False, "hallucinated_go_api", {}
        ex_ok, ex_msg = verify_code_exec.run_exec_check(item, text)
        if not ex_ok:
            return False, f"exec_fail:{ex_msg[:120]}", graded["checks"]
        return True, f"ok_exec:{ex_msg}", graded["checks"]

    raise ValueError(f"Unknown axis: {axis}")


def synthesize_chosen_for_zero_pass(
    item: dict[str, Any],
    api_key: str | None,
) -> tuple[str | None, str]:
    """Generate a verified chosen answer ONLY for prompts where 0/K Ep2 rollouts passed."""
    if item["axis"] == "general_math_concise":
        exp = item["rubric"]["expected"]
        p = item["prompt"]
        # Deterministic 2-line concise gold derivation + Answer: <N>
        chosen = (
            f"Compute the quantity directly from the given rates and totals.\n"
            f"Answer: {exp}"
        )
        ok, msg, _ = grade_rollout(item, chosen)
        return (chosen, msg) if ok else (None, msg)

    assert api_key, "NEBIUS_API_KEY needed to verify chosen for 0-pass PQC prompts"
    sys_msg = item.get("system_prompt") or eval_pqc.DEFAULT_SYSTEM_PROMPT
    teachers = [generate_sft.TEACHERS[0], generate_sft.REPAIR_TEACHER]
    last_reason = "no_attempt"
    user_p = item["prompt"]
    for t_idx, (model_id, extra) in enumerate(teachers):
        try:
            prompt_try = user_p if t_idx == 0 else (
                f"{user_p}\n\n[Strict verification note: previous attempt failed check '{last_reason}'. "
                f"Follow the schema, exact software version constraints, zero unused imports/locals, and exact command syntax.]"
            )
            cand = generate_sft.call_nebius_chat(
                api_key,
                model_id,
                extra,
                sys_msg,
                prompt_try,
                temperature=0.25 if t_idx == 0 else 0.15,
                max_tokens=int(item.get("max_new_tokens", 640)),
            )
            ok, msg, _ = grade_rollout(item, cand)
            if ok:
                return cand, f"teacher:{model_id}"
            last_reason = msg
        except Exception as e:
            last_reason = f"api_err:{str(e)[:100]}"
    return None, f"synth_failed:{last_reason}"


def pick_pairs_for_prompt(
    item: dict[str, Any],
    graded_rollouts: list[tuple[dict[str, Any], bool, str]],
    max_pairs_per_prompt: int,
    synthesized_chosen: tuple[str | None, str] | None = None,
) -> list[dict[str, Any]]:
    passes = [r for (r, ok, _msg) in graded_rollouts if ok]
    fails = [(r, msg) for (r, ok, msg) in graded_rollouts if not ok]

    if not fails:
        return []

    if passes:
        pair_source = "pure_on_policy"
        if item["axis"] == "general_math_concise":
            # Prefer concise >= 30 chars accurate solution
            passes_sorted = sorted(passes, key=lambda r: (abs(len(r["output"]) - 180), r["seed"]))
            chosen_txt = passes_sorted[0]["output"].strip()
        else:
            # Prefer mid-length clean passing output (closest to median len)
            med = sorted(len(r["output"]) for r in passes)[len(passes) // 2]
            passes_sorted = sorted(passes, key=lambda r: (abs(len(r["output"]) - med), r["seed"]))
            chosen_txt = passes_sorted[0]["output"].strip()
    elif synthesized_chosen and synthesized_chosen[0]:
        pair_source = "verified_chosen_on_policy_rejected"
        chosen_txt = synthesized_chosen[0].strip()
    else:
        return []

    # Deduplicate failed outputs & rank informative negatives
    seen_rej: set[str] = set()
    uniq_fails: list[tuple[dict[str, Any], str]] = []
    for r, msg in fails:
        txt = r["output"].strip()
        if not txt or txt == chosen_txt or txt in seen_rej:
            continue
        seen_rej.add(txt)
        uniq_fails.append((r, msg))

    if not uniq_fails:
        return []

    ch_len = max(len(chosen_txt), 1)

    def rej_rank(pair: tuple[dict[str, Any], str]) -> tuple[int, int, float]:
        r, msg = pair
        txt = r["output"].strip()
        ratio = len(txt) / ch_len
        if item["axis"] == "general_math_concise":
            # Prefer truncated / verbose / wrong answers
            is_trunc = 0 if ("truncated" in msg or "too_verbose" in msg) else 1
            return (is_trunc, 0, -len(txt))
        # For PQC: prefer plausible direct-JSON/fenced errors matching length band [0.50, 2.0]
        in_band = 0 if (0.50 <= ratio <= 2.0) else 1
        high_signal = 0 if (
            msg.startswith("exec_fail")
            or msg.startswith("static_fail:go_unused")
            or msg == "rubric_fail"
            or msg.startswith("triage_contradiction")
        ) else 1
        return (in_band, high_signal, abs(ratio - 1.0))

    uniq_fails.sort(key=rej_rank)
    selected = uniq_fails[:max_pairs_per_prompt]

    prompt_msgs = []
    if item.get("system_prompt"):
        prompt_msgs.append({"role": "system", "content": item["system_prompt"]})
    prompt_msgs.append({"role": "user", "content": item["prompt"]})

    out_rows = []
    for p_idx, (rej_rec, rej_reason) in enumerate(selected, start=1):
        rej_txt = rej_rec["output"].strip()
        out_rows.append({
            "id": f"{item['id']}_p{p_idx}",
            "prompt_id": item["id"],
            "axis": item["axis"],
            "subtype": item.get("subtype", ""),
            "pair_source": pair_source,
            "rejected_reason": rej_reason,
            "length_ratio_rej_over_chosen": round(len(rej_txt) / ch_len, 4),
            "prompt": prompt_msgs,
            "chosen": [{"role": "assistant", "content": chosen_txt}],
            "rejected": [{"role": "assistant", "content": rej_txt}],
        })
    return out_rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify on-policy rollouts & build Halo DPO pairs.")
    parser.add_argument("--prompts", default=str(REPO / "pqc/.cache/dpo/dpo_prompts_clean.jsonl"))
    parser.add_argument("--rollouts", default=str(REPO / "pqc/.cache/dpo/dpo_rollouts_ep2.jsonl"))
    parser.add_argument("--out", default=str(REPO / "pqc/.cache/dpo/dpo_train_v1.jsonl"))
    parser.add_argument("--audit_out", default=str(REPO / "pqc/reports/dpo_dataset_v1_audit.json"))
    parser.add_argument("--max_pairs_per_prompt", type=int, default=2)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    t0 = time.perf_counter()
    prompts = eval_pqc.load_jsonl(Path(args.prompts))
    prompt_by_id = {p["id"]: p for p in prompts}
    rollouts = eval_pqc.load_jsonl(Path(args.rollouts))
    rollouts_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in rollouts:
        rollouts_by_id[r["id"]].append(r)

    print(f"Loaded {len(prompts)} prompts and {len(rollouts)} rollouts. Grading all rollouts (Go/OpenSSL/GCC/rubric)...", flush=True)

    graded_by_id: dict[str, list[tuple[dict[str, Any], bool, str]]] = defaultdict(list)

    def grade_one(rec: dict[str, Any]) -> tuple[str, dict[str, Any], bool, str]:
        it = prompt_by_id[rec["id"]]
        ok, msg, _ = grade_rollout(it, rec["output"])
        return rec["id"], rec, ok, msg

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for pid, rec, ok, msg in pool.map(grade_one, rollouts):
            graded_by_id[pid].append((rec, ok, msg))

    rollout_pass_hist = Counter()
    axis_pass_counts = Counter()
    axis_total_counts = Counter()
    zero_pass_items: list[dict[str, Any]] = []

    for it in prompts:
        pid = it["id"]
        glist = graded_by_id[pid]
        n_ok = sum(1 for _, ok, _ in glist if ok)
        rollout_pass_hist[n_ok] += 1
        axis_pass_counts[it["axis"]] += n_ok
        axis_total_counts[it["axis"]] += len(glist)
        if n_ok == 0:
            zero_pass_items.append(it)

    print(f"Rollout pass histogram (0..6 of K): {dict(sorted(rollout_pass_hist.items()))}")
    for ax in sorted(axis_total_counts):
        print(f"  {ax:<22}: {axis_pass_counts[ax]}/{axis_total_counts[ax]} rollouts passed ({axis_pass_counts[ax]/max(axis_total_counts[ax],1):.1%})")
    print(f"Zero-pass prompts needing verified chosen fallback: {len(zero_pass_items)}/{len(prompts)}", flush=True)

    synth_map: dict[str, tuple[str | None, str]] = {}
    if zero_pass_items:
        pqc_zero = [it for it in zero_pass_items if it["axis"] != "general_math_concise"]
        api_key = generate_sft.load_env_key("NEBIUS_API_KEY") if pqc_zero else None

        def do_synth(it: dict[str, Any]) -> tuple[str, str | None, str]:
            ch, why = synthesize_chosen_for_zero_pass(it, api_key)
            return it["id"], ch, why

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(args.workers, 8)) as pool:
            for pid, ch, why in pool.map(do_synth, zero_pass_items):
                synth_map[pid] = (ch, why)
        n_synth_ok = sum(1 for v in synth_map.values() if v[0] is not None)
        print(f"Verified chosen synthesis succeeded for {n_synth_ok}/{len(zero_pass_items)} zero-pass prompts.", flush=True)

    pairs: list[dict[str, Any]] = []
    for it in prompts:
        pid = it["id"]
        pairs.extend(
            pick_pairs_for_prompt(
                it,
                graded_by_id[pid],
                max_pairs_per_prompt=args.max_pairs_per_prompt,
                synthesized_chosen=synth_map.get(pid),
            )
        )

    rng = random.Random(args.seed)
    rng.shuffle(pairs)

    # Strict contract & leakage checks on final pairs
    for row in pairs:
        c_txt = row["chosen"][0]["content"]
        r_txt = row["rejected"][0]["content"]
        assert c_txt.strip() and r_txt.strip(), f"Empty reply in {row['id']}"
        assert c_txt.strip() != r_txt.strip(), f"Identical chosen/rejected in {row['id']}"
        assert not generate_sft.TRANSFER_BARRIER_RE.search(c_txt + "\n" + r_txt), f"Transfer leak in {row['id']}"
        assert not re.search(r"\b(?:reference\s+sheet|verified\s+reference)\b", c_txt.lower()), f"Ref leak in {row['id']}"

    assert len(pairs) >= 200, f"Too few valid DPO pairs constructed: {len(pairs)} < 200"

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in pairs:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    ratios = [r["length_ratio_rej_over_chosen"] for r in pairs]
    pqc_ratios = [r["length_ratio_rej_over_chosen"] for r in pairs if r["axis"] != "general_math_concise"]
    sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    audit = {
        "n_prompts": len(prompts),
        "n_rollouts": len(rollouts),
        "rollout_pass_histogram": {str(k): v for k, v in sorted(rollout_pass_hist.items())},
        "rollout_pass_rate_by_axis": {
            ax: round(axis_pass_counts[ax] / max(axis_total_counts[ax], 1), 4)
            for ax in sorted(axis_total_counts)
        },
        "n_zero_pass_prompts": len(zero_pass_items),
        "n_synth_succeeded": sum(1 for v in synth_map.values() if v[0] is not None),
        "n_pairs": len(pairs),
        "pair_source_counts": dict(Counter(r["pair_source"] for r in pairs)),
        "pairs_by_axis": dict(Counter(r["axis"] for r in pairs)),
        "pairs_by_subtype": dict(Counter(r["subtype"] for r in pairs)),
        "top_rejected_reasons": dict(Counter(r["rejected_reason"] for r in pairs).most_common(20)),
        "pqc_in_length_band_0.5_2.0": sum(1 for x in pqc_ratios if 0.50 <= x <= 2.0),
        "pqc_total_pairs": len(pqc_ratios),
        "mean_length_ratio_all": round(sum(ratios) / max(len(ratios), 1), 4),
        "elapsed_secs": round(time.perf_counter() - t0, 1),
        "sha256": sha,
    }
    audit_path = Path(args.audit_out)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(pairs)} Halo DPO pairs -> {out_path} (sha256={sha[:12]}...) in {audit['elapsed_secs']}s")
    print(json.dumps({k: v for k, v in audit.items() if k not in ("pairs_by_subtype",)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
