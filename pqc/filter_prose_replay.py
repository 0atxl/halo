#!/usr/bin/env python3
"""Filter self-distilled Base Ministral-3-8B prose replay responses cleanly."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
TRANSFER_RE = re.compile(r"\b(haproxy|envoy|bouncycastle)\b", flags=re.IGNORECASE)
PQC_LEAK_RE = re.compile(r"\b(?:ml-kem|ml-dsa|slh-dsa|kyber|dilithium|sphincs)\b", flags=re.IGNORECASE)
REFUSAL_RE = re.compile(r"^(?:i'm sorry,?\s+i cannot|i cannot fulfill|i cannot assist with that)", flags=re.IGNORECASE)


def sixgram_unique_ratio(text: str) -> float:
    toks = re.sub(r"[^a-z0-9\s]", " ", text.lower()).split()
    if len(toks) < 25:
        return 1.0
    grams = [" ".join(toks[i : i + 6]) for i in range(len(toks) - 5)]
    return len(set(grams)) / max(len(grams), 1)


def main() -> int:
    parser = argparse.ArgumentParser(description="Filter self-distilled prose replay outputs.")
    parser.add_argument("--raw", default="pqc/.cache/prose_replay_raw_preds.jsonl")
    parser.add_argument("--out", default="pqc/.cache/sft_raw/general_prose_replay_verified.jsonl")
    args = parser.parse_args()

    raw_rows = eval_pqc.load_jsonl(REPO / args.raw)
    kept: list[dict[str, Any]] = []
    drops = Counter()

    for row in raw_rows:
        out = (row.get("output") or "").strip()
        c = row.get("constraints", {})
        min_c = int(c.get("min_chars", 80))
        max_c = int(c.get("max_chars", 1800))

        if len(out) < min_c:
            drops["too_short"] += 1
            continue
        if len(out) > max_c:
            drops["too_long"] += 1
            continue
        if REFUSAL_RE.search(out):
            drops["refusal"] += 1
            continue
        if TRANSFER_RE.search(out) or PQC_LEAK_RE.search(out):
            drops["topic_leak"] += 1
            continue
        if eval_pqc.find_hallucinations(out):
            drops["hallucination"] += 1
            continue
        if sixgram_unique_ratio(out) < 0.70:
            drops["repetitive_6gram"] += 1
            continue

        if c.get("expect_json"):
            obj, _mode = eval_pqc.extract_json_object(out)
            if obj is None:
                drops["bad_json"] += 1
                continue
            out = json.dumps(obj, ensure_ascii=False)

        if c.get("min_bullets"):
            bullets = re.findall(r"(?m)^\s*(?:[-*]|\d+[.)])\s+\S+", out)
            if len(bullets) < int(c["min_bullets"]):
                drops["few_bullets"] += 1
                continue

        kept.append({
            "id": row["id"],
            "axis": row["category"],
            "category": row["category"],
            "prompt": row["prompt"],
            "answer": out,
            "verified_by": "prose_filter",
        })

    out_path = REPO / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in kept:
            f.write(json.dumps(r) + "\n")

    print(json.dumps({
        "raw_total": len(raw_rows),
        "kept_total": len(kept),
        "drops": dict(drops),
        "out": args.out,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
