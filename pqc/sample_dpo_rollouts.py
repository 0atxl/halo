#!/usr/bin/env python3
"""Generate K on-policy rollouts per training-only prompt using merged SFT checkpoint.

Runs inside public.ecr.aws/whitecircle/halo:hopper-1.3.0 with stock transformers.
Uses batched left-padded generation sorted by (max_new_tokens, prompt_len) just
like eval_pqc.py, respecting each prompt's system_prompt (DEFAULT_SYSTEM_PROMPT or None).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import torch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402


def generate_k_rollouts(
    model,
    tokenizer,
    prompts: list[dict[str, Any]],
    seeds: list[int],
    temperature: float,
    top_p: float,
    batch_size: int,
) -> list[dict[str, Any]]:
    prepared = []
    for idx, item in enumerate(prompts):
        sys_p = item.get("system_prompt")
        rendered = eval_pqc.render_prompt(tokenizer, item["prompt"], sys_p)
        max_tok = int(item.get("max_new_tokens", 512))
        prepared.append((idx, len(rendered), max_tok, rendered, item))

    prepared.sort(key=lambda x: (x[2], x[1]))

    all_records: list[dict[str, Any]] = []
    for k_idx, seed in enumerate(seeds, start=1):
        torch.manual_seed(seed)
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)

        outputs_by_idx: dict[int, str] = {}
        t0 = time.perf_counter()
        for start in range(0, len(prepared), batch_size):
            batch = prepared[start : start + batch_size]
            texts = [b[3] for b in batch]
            batch_max_new = max(b[2] for b in batch)
            enc = tokenizer(
                texts,
                return_tensors="pt",
                padding=True,
                add_special_tokens=False,
            ).to(model.device)
            input_len = enc["input_ids"].shape[1]

            gen_kwargs: dict[str, Any] = {
                "max_new_tokens": batch_max_new,
                "pad_token_id": tokenizer.pad_token_id,
                "eos_token_id": tokenizer.eos_token_id,
            }
            if temperature > 0.0:
                gen_kwargs.update({"do_sample": True, "temperature": temperature, "top_p": top_p})
            else:
                gen_kwargs.update({"do_sample": False})

            with torch.inference_mode():
                out_ids = model.generate(**enc, **gen_kwargs)

            decoded = tokenizer.batch_decode(out_ids[:, input_len:], skip_special_tokens=True)
            for b, txt in zip(batch, decoded):
                outputs_by_idx[b[0]] = txt.strip()

        elapsed = time.perf_counter() - t0
        print(
            f"Rollout {k_idx}/{len(seeds)} (seed={seed}): generated {len(prompts)} outputs in {elapsed:.1f}s "
            f"({elapsed / max(len(prompts), 1):.2f}s/item)",
            flush=True,
        )
        for idx, item in enumerate(prompts):
            all_records.append({
                "id": item["id"],
                "axis": item["axis"],
                "subtype": item.get("subtype", ""),
                "seed": seed,
                "system_prompt": item.get("system_prompt"),
                "output": outputs_by_idx[idx],
            })

    return all_records


def main() -> int:
    parser = argparse.ArgumentParser(description="Sample K on-policy rollouts per prompt for Stage 2 DPO.")
    parser.add_argument("--model", required=True)
    parser.add_argument("--prompts", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--k", type=int, default=6)
    parser.add_argument("--seeds", nargs="+", type=int, default=None)
    parser.add_argument("--temperature", type=float, default=0.75)
    parser.add_argument("--top_p", type=float, default=0.95)
    parser.add_argument("--batch_size", type=int, default=32)
    args = parser.parse_args()

    seeds = args.seeds if args.seeds else [101 + i for i in range(args.k)]
    prompts = eval_pqc.load_jsonl(Path(args.prompts))
    print(f"Loaded {len(prompts)} prompts; loading model {args.model}...", flush=True)
    t_load = time.perf_counter()
    model, tokenizer = eval_pqc.load_model_and_tokenizer(args.model)
    print(f"Loaded {model.__class__.__name__} in {time.perf_counter() - t_load:.1f}s", flush=True)

    records = generate_k_rollouts(
        model,
        tokenizer,
        prompts,
        seeds=seeds,
        temperature=args.temperature,
        top_p=args.top_p,
        batch_size=args.batch_size,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"Wrote {len(records)} rollouts -> {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
