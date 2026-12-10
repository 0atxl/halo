#!/usr/bin/env python3
"""Pre-flight verification of Ministral-3-8B chat rendering, token lengths, real supervised
assistant token counts/replay share, and Halo DataCollatorForCompletionOnlyLM masking
over all rows of sft_train_v2.jsonl before launching GPU SFT training.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from transformers import AutoConfig, AutoTokenizer, GenerationConfig

from halo.data.collators.factory import select_data_collator
from halo.data.pipeline.text_rows import tokenize_training_row
from halo.data.turn_markers import resolve_eos_token_ids, tokenize_response_template


def find_subsequence(seq: list[int], sub: list[int]) -> int:
    n, m = len(seq), len(sub)
    for i in range(n - m + 1):
        if seq[i : i + m] == sub:
            return i
    return -1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="mistralai/Ministral-3-8B-Instruct-2512-BF16")
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--max_length", type=int, default=4096)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    hf_config = AutoConfig.from_pretrained(args.model, trust_remote_code=False)
    gen_config = GenerationConfig.from_pretrained(args.model, trust_remote_code=False)
    tokenizer = AutoTokenizer.from_pretrained(args.model, trust_remote_code=False)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    eos_ids = resolve_eos_token_ids(tokenizer, hf_config, gen_config)
    marker = "[/INST]"
    marker_ids = tokenize_response_template(marker, tokenizer)
    collator = select_data_collator(
        tokenizer=tokenizer,
        padding_free=False,
        packing=False,
        train_on_completions_only=True,
        assistant_message_template=marker,
        model_config=hf_config,
        generation_config=gen_config,
        per_device_train_batch_size=4,
    )

    rows = [json.loads(ln) for ln in Path(args.dataset).read_text(encoding="utf-8").splitlines() if ln.strip()]

    dropped_over_max = 0
    zero_supervised = 0
    eos_unsupervised = 0
    bad_mask_start = 0
    total_seq_tokens = 0
    pqc_sup_tokens = 0
    replay_sup_tokens = 0
    by_axis_sup = Counter()
    by_axis_rows = Counter()
    max_seq_len = 0

    want_slices = {
        "migration_code": lambda r: r["axis"] == "migration_code",
        "decision_audit": lambda r: r["axis"] == "decision_audit",
        "cbom_audit": lambda r: r["axis"] == "cbom_audit",
        "adversarial_triage": lambda r: r["axis"] == "adversarial_triage",
        "general_replay": lambda r: r["axis"] == "general_replay",
        "no_system_prompt": lambda r: r["messages"][0]["role"] == "user",
    }
    slice_samples: dict[str, dict[str, Any]] = {}

    for row in rows:
        enc = tokenize_training_row(
            {"messages": row["messages"]},
            tokenizer,
            eos_ids,
            conversation_field="messages",
        )
        ids = list(enc["input_ids"])
        slen = len(ids)
        if slen > max_seq_len:
            max_seq_len = slen
        if slen > args.max_length:
            dropped_over_max += 1
            continue

        total_seq_tokens += slen
        batch = collator([{"input_ids": ids, "attention_mask": list(enc["attention_mask"])}])
        lbls = batch["labels"][0].tolist()

        sup_positions = [idx for idx, val in enumerate(lbls) if val != -100]
        if not sup_positions:
            zero_supervised += 1
            continue

        sup_count = len(sup_positions)
        ax = row["axis"]
        by_axis_rows[ax] += 1
        by_axis_sup[ax] += sup_count
        if row["source"] == "self_distilled_base_replay":
            replay_sup_tokens += sup_count
        else:
            pqc_sup_tokens += sup_count

        # Verify EOS at end is supervised and masking flips right after [/INST]
        if lbls[-1] == -100 or ids[-1] not in eos_ids:
            eos_unsupervised += 1

        m_pos = find_subsequence(ids, marker_ids)
        if m_pos < 0:
            bad_mask_start += 1
        else:
            # Halo's PADDED_SPAN_POLICY sets include_marker=True, so supervised labels begin at m_pos ([/INST])
            # (or m_pos + len(marker_ids) when include_marker=False). Require all prompt tokens before m_pos masked
            # and all tokens from the assistant content start through EOS supervised.
            first_sup = sup_positions[0]
            content_start = m_pos + len(marker_ids)
            if first_sup not in (m_pos, content_start) or any(lbls[k] != -100 for k in range(first_sup)):
                bad_mask_start += 1

        for skey, pred in want_slices.items():
            if skey not in slice_samples and pred(row):
                first_sup = sup_positions[0]
                content_start = m_pos + len(marker_ids) if m_pos >= 0 else first_sup
                slice_samples[skey] = {
                    "id": row["id"],
                    "axis": ax,
                    "source": row["source"],
                    "has_custom_system_prompt": (row["messages"][0]["role"] == "system"),
                    "seq_len": slen,
                    "supervised_tokens": sup_count,
                    "masked_tokens": first_sup,
                    "marker_pos": m_pos,
                    "includes_marker_token": (m_pos >= 0 and first_sup == m_pos),
                    "first_supervised_matches_marker_boundary": (m_pos >= 0 and first_sup in (m_pos, content_start)),
                    "eos_id": ids[-1],
                    "eos_label": lbls[-1],
                    "eos_token": tokenizer.decode([ids[-1]], skip_special_tokens=False),
                    "prompt_tail_masked": tokenizer.decode(ids[max(0, first_sup - 25) : first_sup], skip_special_tokens=False),
                    "marker_token": tokenizer.decode(ids[m_pos:content_start], skip_special_tokens=False) if m_pos >= 0 else "",
                    "assistant_head_supervised": tokenizer.decode(ids[content_start : min(slen, content_start + 25)], skip_special_tokens=False),
                    "assistant_tail_supervised": tokenizer.decode(ids[max(content_start, slen - 15) : slen], skip_special_tokens=False),
                }

    tot_sup = pqc_sup_tokens + replay_sup_tokens
    rep_share = replay_sup_tokens / max(tot_sup, 1)
    report = {
        "model": args.model,
        "dataset": args.dataset,
        "max_length": args.max_length,
        "total_input_rows": len(rows),
        "retained_rows": len(rows) - dropped_over_max,
        "dropped_over_max_length": dropped_over_max,
        "max_seq_len_tokens": max_seq_len,
        "eos_token_ids": sorted(eos_ids),
        "marker_token_ids": marker_ids,
        "zero_supervised_rows": zero_supervised,
        "eos_unsupervised_rows": eos_unsupervised,
        "bad_mask_start_rows": bad_mask_start,
        "token_totals": {
            "total_sequence_tokens": total_seq_tokens,
            "total_supervised_tokens": tot_sup,
            "pqc_supervised_tokens": pqc_sup_tokens,
            "replay_supervised_tokens": replay_sup_tokens,
            "real_replay_supervised_token_share": round(rep_share, 4),
        },
        "by_axis_rows": dict(by_axis_rows),
        "by_axis_supervised_tokens": dict(by_axis_sup),
        "slice_samples": slice_samples,
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "slice_samples"}, indent=2))
    print(f"Inspected slices ({len(slice_samples)}): {list(slice_samples.keys())}")
    for skey, s in slice_samples.items():
        print(
            f"  [{skey}] id={s['id']} seq={s['seq_len']} sup={s['supervised_tokens']} "
            f"boundary_ok={s['first_supervised_matches_marker_boundary']} includes_marker={s['includes_marker_token']} "
            f"eos={s['eos_token']!r} (lbl={s['eos_label']})"
        )

    assert dropped_over_max == 0, f"dropped_over_max={dropped_over_max}"
    assert zero_supervised == 0, f"zero_supervised={zero_supervised}"
    assert eos_unsupervised == 0, f"eos_unsupervised={eos_unsupervised}"
    assert bad_mask_start == 0, f"bad_mask_start={bad_mask_start}"
    assert 0.08 <= rep_share <= 0.30, f"real_replay_supervised_token_share={rep_share:.4f} outside [0.08, 0.30]"
    assert len(slice_samples) == 6, f"Missing slices: {set(want_slices) - set(slice_samples)}"
    print("PREFLIGHT_ALL_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
