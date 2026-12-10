#!/usr/bin/env python3
"""Clean, canonicalize, and merge Phase A raw PQC & replay pools before audit_dataset.py.

Fixes all v1 data bugs before embedding dedup:
  1. Drops reference-sheet phrase leaks ("reference sheet", "verified reference", etc.).
  2. Drops rows mislabeling sntrup761 as a draft/legacy ML-KEM name.
  3. Canonicalizes all structured JSON answers (decision_audit, cbom_audit, adversarial_triage)
     to raw single-line unfenced JSON.
  4. Enforces axis-specific char caps aligned with eval max_new_tokens.
  5. Paraphrases repetitive decision_audit opening lines across 10 varied engineering styles.
  6. Strips synthetic variant/review tags from replay prompts and merges prose replay.
"""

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
import generate_sft  # noqa: E402

REPO = Path(__file__).resolve().parent.parent

TRANSFER_RE = re.compile(r"\b(haproxy|envoy|bouncycastle)\b", flags=re.IGNORECASE)
REF_SHEET_RE = re.compile(r"\b(?:reference\s+sheet|verified\s+reference|provided\s+reference)\b", flags=re.IGNORECASE)
SNTRUP_MISLABEL_RE = re.compile(
    r"sntrup761[^.\n]{0,160}\b(?:draft|legacy\s+name|former\s+name|old\s+name|deprecated\s+name|precursor|renamed\s+to\s+ml-kem)\b"
    r"|\b(?:draft|legacy\s+name|former\s+name|old\s+name|deprecated\s+name)\b[^.\n]{0,120}sntrup761",
    flags=re.IGNORECASE,
)
# Also catch "X ... sntrup761 ... draft/legacy ..." unless negated ("not a draft", "distinct")
SNTRUP_SENT_NEGATED_RE = re.compile(r"\b(?:not\s+(?:a|an)\b[^.\n]{0,30}(?:draft|legacy)|distinct\s+from|separate\s+algorithm)", flags=re.IGNORECASE)
REPLAY_TAG_RE = re.compile(r"\s*\[(?:Practice variant|Quick technical review|Software systems check)[^\]]*\]\s*")

MAX_CHARS_BY_AXIS = {
    "decision_audit": 1450,
    "cbom_audit": 1850,
    "migration_code": 2000,
    "adversarial_triage_structured": 1150,
    "adversarial_triage_freeform": 1100,
}


def has_sntrup_mislabel(answer: str) -> bool:
    low = answer.lower()
    if "sntrup761" not in low:
        return False
    if SNTRUP_MISLABEL_RE.search(answer):
        # Allow explicit corrections like "sntrup761 ... is not a draft/legacy name"
        for sent in re.split(r"(?<=[.!?])\s+|\n+", answer):
            if "sntrup761" in sent.lower() and SNTRUP_MISLABEL_RE.search(sent):
                if not SNTRUP_SENT_NEGATED_RE.search(sent):
                    return True
    for sent in re.split(r"(?<=[.!?])\s+|\n+", answer):
        sl = sent.lower()
        if "sntrup761" in sl and re.search(r"\b(?:draft|legacy|former|old name|precursor|deprecated name)\b", sl):
            if not SNTRUP_SENT_NEGATED_RE.search(sent) and "ntru prime" not in sl:
                return True
    return False


def norm_prompt(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def clean_pqc_pools(v1_path: Path, topup_path: Path, out_path: Path) -> dict[str, Any]:
    topup_rows = eval_pqc.load_jsonl(topup_path) if topup_path.exists() else []
    v1_rows = eval_pqc.load_jsonl(v1_path)

    # Process top-up first so improved/paraphrased tasks win on prompt collisions
    all_raw = [(r, "v2_topup") for r in topup_rows] + [(r, "v1_cleaned") for r in v1_rows]
    seen_prompts: set[str] = set()
    kept: list[dict[str, Any]] = []
    drops = Counter()

    da_openings = generate_sft.DA_OPENINGS
    da_idx = 0

    for row, tag in all_raw:
        prompt = row["prompt"]
        answer = row["answer"].strip()
        axis = row["axis"]
        structured = bool(row.get("structured", True))

        if REF_SHEET_RE.search(prompt) or REF_SHEET_RE.search(answer):
            drops["ref_sheet_leak"] += 1
            continue
        if has_sntrup_mislabel(answer):
            drops["sntrup761_mislabel"] += 1
            continue
        if TRANSFER_RE.search(prompt) or TRANSFER_RE.search(answer):
            drops["transfer_leak"] += 1
            continue
        if eval_pqc.find_hallucinations(prompt + "\n" + answer):
            drops["hallucination"] += 1
            continue

        # Canonicalize JSON answers for structured non-code tasks
        if axis in ("decision_audit", "cbom_audit", "adversarial_triage") and structured:
            obj, _mode = eval_pqc.extract_json_object(answer)
            if obj is None:
                drops["bad_structured_json"] += 1
                continue
            answer = json.dumps(obj, ensure_ascii=False)
        elif axis == "migration_code":
            code, _pmode = eval_pqc.extract_code_block(answer)
            if not code:
                drops["missing_code_block"] += 1
                continue

        # Length check aligned with eval max_new_tokens
        cap_key = (
            "adversarial_triage_structured" if (axis == "adversarial_triage" and structured)
            else ("adversarial_triage_freeform" if axis == "adversarial_triage" else axis)
        )
        max_len = MAX_CHARS_BY_AXIS.get(cap_key, 1800)
        if len(answer) > max_len:
            drops[f"too_long_{axis}"] += 1
            continue

        # Paraphrase repetitive v1 decision_audit opening prefix deterministically
        if axis == "decision_audit":
            m_open = re.match(r"^Audit the PQC readiness of service `([^`]+)`:", prompt)
            if m_open:
                svc = m_open.group(1)
                template = da_openings[1 + (da_idx % (len(da_openings) - 1))]
                da_idx += 1
                prompt = template.format(svc=svc) + prompt[m_open.end():]

        np = norm_prompt(prompt)
        if np in seen_prompts:
            drops["exact_dup_prompt"] += 1
            continue
        seen_prompts.add(np)

        kept.append({
            **row,
            "pool_origin": tag,
            "prompt": prompt,
            "answer": answer,
        })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in kept:
            f.write(json.dumps(r) + "\n")

    mc_subs = Counter(r.get("subtype", "") for r in kept if r["axis"] == "migration_code")
    return {
        "raw_v1": len(v1_rows),
        "raw_topup": len(topup_rows),
        "kept_total": len(kept),
        "drops": dict(drops),
        "kept_by_axis": dict(Counter(r["axis"] for r in kept)),
        "kept_mc_subtypes": dict(mc_subs),
    }


def clean_replay_pools(orig_path: Path, prose_path: Path, out_path: Path) -> dict[str, Any]:
    orig_rows = eval_pqc.load_jsonl(orig_path) if orig_path.exists() else []
    prose_rows = eval_pqc.load_jsonl(prose_path) if prose_path.exists() else []

    seen: set[str] = set()
    kept: list[dict[str, Any]] = []
    drops = Counter()
    tags_stripped = 0

    for row in orig_rows + prose_rows:
        prompt = row["prompt"]
        cleaned_p = REPLAY_TAG_RE.sub(" ", prompt)
        if cleaned_p != prompt:
            tags_stripped += 1
        # Normalize extra spaces around stripped tags without crushing newlines
        cleaned_p = "\n".join(re.sub(r"[ \t]{2,}", " ", ln).strip() for ln in cleaned_p.splitlines()).strip()

        ans = row["answer"].strip()
        if not cleaned_p or not ans:
            drops["empty"] += 1
            continue
        if REPLAY_TAG_RE.search(cleaned_p) or TRANSFER_RE.search(cleaned_p + "\n" + ans):
            drops["leak_or_tag"] += 1
            continue

        np = norm_prompt(cleaned_p)
        if np in seen:
            drops["dup_after_tag_strip"] += 1
            continue
        seen.add(np)
        kept.append({**row, "prompt": cleaned_p, "answer": ans})

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for r in kept:
            f.write(json.dumps(r) + "\n")

    return {
        "raw_orig": len(orig_rows),
        "raw_prose": len(prose_rows),
        "tags_stripped": tags_stripped,
        "kept_total": len(kept),
        "drops": dict(drops),
        "kept_by_category": dict(Counter(r["category"] for r in kept)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare clean Phase A PQC and replay pools for audit_dataset.py")
    parser.add_argument("--pqc_v1", default="pqc/.cache/sft_raw/pqc_sft_verified.jsonl")
    parser.add_argument("--pqc_topup", default="pqc/.cache/sft_raw/pqc_v2_topup.jsonl")
    parser.add_argument("--pqc_out", default="pqc/.cache/sft_raw/pqc_sft_v2_clean.jsonl")
    parser.add_argument("--replay_orig", default="pqc/.cache/sft_raw/general_replay_verified.jsonl")
    parser.add_argument("--replay_prose", default="pqc/.cache/sft_raw/general_prose_replay_verified.jsonl")
    parser.add_argument("--replay_out", default="pqc/.cache/sft_raw/general_replay_v2_clean.jsonl")
    args = parser.parse_args()

    pqc_stats = clean_pqc_pools(REPO / args.pqc_v1, REPO / args.pqc_topup, REPO / args.pqc_out)
    rep_stats = clean_replay_pools(REPO / args.replay_orig, REPO / args.replay_prose, REPO / args.replay_out)
    print(json.dumps({"pqc": pqc_stats, "replay": rep_stats}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
