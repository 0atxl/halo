#!/usr/bin/env python3
"""Generate unmodified Base Ministral-3-8B responses for general replay prompts
inside public.ecr.aws/whitecircle/halo:hopper-1.3.0 (1x H200).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="mistralai/Ministral-3-8B-Instruct-2512-BF16")
    parser.add_argument("--prompts", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--batch_size", type=int, default=32)
    parser.add_argument("--max_new_tokens", type=int, default=512)
    parser.add_argument("--temperature", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    import torch

    torch.manual_seed(args.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(args.seed)

    items = eval_pqc.load_jsonl(Path(args.prompts))
    t0 = time.perf_counter()
    model, tokenizer = eval_pqc.load_model_and_tokenizer(args.model, adapter_path=None)
    print(f"Loaded {args.model} in {time.perf_counter() - t0:.1f}s for {len(items)} replay prompts", flush=True)

    prepared = []
    for idx, item in enumerate(items):
        # Neutral unmodified base prompt (no custom PQC system prompt)
        txt = eval_pqc.render_prompt(tokenizer, item["prompt"], system_prompt=None)
        prepared.append((idx, len(txt), txt))
    prepared.sort(key=lambda x: x[1])

    outputs: dict[int, str] = {}
    t_gen = time.perf_counter()
    for start in range(0, len(prepared), args.batch_size):
        batch = prepared[start : start + args.batch_size]
        enc = tokenizer(
            [b[2] for b in batch],
            return_tensors="pt",
            padding=True,
            add_special_tokens=False,
        ).to(model.device)
        in_len = enc["input_ids"].shape[1]
        gen_kwargs = {
            "max_new_tokens": args.max_new_tokens,
            "pad_token_id": tokenizer.pad_token_id,
            "eos_token_id": tokenizer.eos_token_id,
        }
        if args.temperature > 0.0:
            gen_kwargs.update({"do_sample": True, "temperature": args.temperature, "top_p": 0.95})
        else:
            gen_kwargs.update({"do_sample": False})

        with torch.inference_mode():
            out_ids = model.generate(**enc, **gen_kwargs)
        decoded = tokenizer.batch_decode(out_ids[:, in_len:], skip_special_tokens=True)
        for b, text_out in zip(batch, decoded):
            outputs[b[0]] = text_out.strip()

    dt = time.perf_counter() - t_gen
    print(f"Generated {len(items)} replay responses in {dt:.1f}s ({dt / max(len(items), 1):.2f}s/item)", flush=True)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for idx, item in enumerate(items):
            f.write(json.dumps({**item, "output": outputs[idx]}) + "\n")
    print(f"Wrote {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
