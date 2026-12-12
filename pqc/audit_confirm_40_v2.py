#!/usr/bin/env python3
"""Offline, exhaustive confirm_40 comparisons with retained training and evaluation rows."""

from __future__ import annotations

import difflib
import hashlib
import json

import audit_confirm_40 as original
import audit_dataset
from eval_pqc import load_jsonl

REPORTS = original.OUT_REPORT.parent
OUTPUT = REPORTS / "confirm_40_leakage_audit_v2.json"


def training_records(sft, dpo):
    prompts, blocks = [], []
    for split, rows in (("sft", sft), ("dpo", dpo)):
        for row in rows:
            if split == "sft":
                user = answer = row["messages"]
            else:
                user, answer = row["prompt"], row["chosen"]
            if not isinstance(user, str):
                user = next(m["content"] for m in user if m["role"] == "user")
            if not isinstance(answer, str):
                answer = next(m["content"] for m in answer if m["role"] == "assistant")
            prompts.append((row["id"], user))
            for block in original.extract_fenced_blocks(answer):
                tokens = original.normalize_code_tokens(block)
                if len(tokens) >= 8:
                    blocks.append((f"{split}:{row['id']}", tokens))
    return prompts, blocks


def features(prompt):
    body = audit_dataset.strip_schema(prompt)
    return audit_dataset.norm_prompt(body), audit_dataset.ngrams_8(body), audit_dataset.extract_norm_config_lines(body)


def compare_prompts(items, records, target):
    targets = [(key, *features(prompt)) for key, prompt in records]
    maxima = {}
    violations = []
    for item in items:
        c_norm, grams, lines = features(item["prompt"])
        best = {}
        for key, tnorm, other_grams, other_lines in targets:
            ratio = difflib.SequenceMatcher(None, c_norm, tnorm).ratio()
            # The original config metric requires two informative lines on both sides.
            size = min(len(lines), len(other_lines))
            containment = len(lines & other_lines) / size if size >= 2 else 0.0
            scores = {
                "prompt_seq_ratio": ratio,
                "8gram_jaccard": audit_dataset.jaccard(grams, other_grams),
                "config_containment": containment,
            }
            for metric, value in scores.items():
                if metric not in best or value > best[metric][0]:
                    best[metric] = (value, key)
        for metric, (value, key) in best.items():
            name = "max_" + metric
            if name not in maxima or value > maxima[name]["val"]:
                maxima[name] = {"item": item["id"], target: key, "val": value}
        if (
            best["8gram_jaccard"][0] >= 0.35
            or best["config_containment"][0] >= 0.60
            or best["prompt_seq_ratio"][0] >= 0.80
        ):
            violations.append({"id": item["id"], **best})
    return {"n_prompt_pairs": len(items) * len(targets), **maxima, "prompt_violations": violations}


def compare_code(items, blocks):
    gold = {r["id"]: r["output"] for r in load_jsonl(original.CONFIRM_GOLD_PATH)}
    matches, nearest = [], []
    for item in items:
        if item["axis"] != "migration_code":
            continue
        fences = original.extract_fenced_blocks(gold[item["id"]])
        tokens = [t for block in fences for t in original.normalize_code_tokens(block)]
        if not tokens:
            raise ValueError(f"Missing gold code for {item['id']}")
        for key, other in blocks:
            if tokens == other:
                matches.append({"item": item["id"], "train": key, "tokens": len(tokens)})
        score, key = max(((original.lcs_similarity(tokens, b), k) for k, b in blocks), key=lambda p: p[0])
        nearest.append(
            {
                "id": item["id"],
                "norm_token_len": len(tokens),
                "max_norm_lcs_sim": round(score, 4),
                "nearest_train": key,
            }
        )
    return {"exact_normalized_code_matches": matches, "migration_code_normalized_audit": nearest}


def main():
    cached = json.loads(original.OUT_REPORT.read_text())
    for path, source in (
        (original.CONFIRM_PATH, "confirm_40_lock"),
        (original.TEST_160_PATH, "test_160_lock"),
        (original.SFT_PATH, "dataset_audit_v2"),
        (original.DPO_PATH, "dpo_dataset_v1_audit"),
    ):
        expected = json.loads((REPORTS / f"{source}.json").read_text())["sha256"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Input changed since {source}: {path.name}")
    items = load_jsonl(original.CONFIRM_PATH)
    families = {r["scenario_family"] for r in items}
    train, blocks = training_records(load_jsonl(original.SFT_PATH), load_jsonl(original.DPO_PATH))
    if (
        len(families) != len(items)
        or len(items) != cached["n_confirm_items"]
        or len(train) != cached["n_train_prompts_checked"]
        or len(blocks) != cached["n_train_code_blocks_checked"]
    ):
        raise ValueError("Unexpected confirm families or input counts for the cached embedding summary")
    report = {
        "confirm_jsonl": cached["confirm_jsonl"],
        "n_confirm_items": len(items),
        "n_train_prompts_checked": len(train),
        "n_train_code_blocks_checked": len(blocks),
        "method": (
            "Schema-stripped bodies, lowercase and collapsed whitespace for SequenceMatcher.ratio "
            "(confirm first, default autojunk), all pairs. Config containment = intersection / smaller set "
            "when both have at least two informative lines. Code compares gold with SFT assistant and DPO "
            "chosen fences of at least eight tokens."
        ),
        "embedding_source": f"{original.OUT_REPORT.name} (text-embedding-3-large, reused without new requests)",
        **{k: cached[k] for k in ("max_embedding_cosine", "embedding_violations_ge_0_85", "top5_highest_cosine_items")},
    }
    overlap = set()
    for path in (original.TEST_160_PATH, original.DEV_48_PATH):
        rows = load_jsonl(path)
        overlap.update(families.intersection(r["scenario_family"] for r in rows))
        report[path.stem] = compare_prompts(items, [(r["id"], r["prompt"]) for r in rows], path.stem)
        print(path.stem, report[path.stem], flush=True)
    report["scenario_family_overlap_dev48_test160"] = len(overlap)
    report.update(compare_prompts(items, train, "train"))
    report.update(compare_code(items, blocks))
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n")
    print({k: v for k, v in report.items() if k.startswith("max_")})
    if (
        overlap
        or report["prompt_violations"]
        or report["exact_normalized_code_matches"]
        or report["embedding_violations_ge_0_85"]
    ):
        raise SystemExit("Training or family overlap threshold reached. Inspect the report.")


if __name__ == "__main__":
    main()
