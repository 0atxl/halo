#!/usr/bin/env python3
"""Verify PEFT LoRA adapter tensor filtering, merge correctness vs base+adapter logits,
vision-tower/config integrity, and standalone Mistral3ForConditionalGeneration loading.
"""

from __future__ import annotations

import argparse
import gc
import json
import re
import sys
from pathlib import Path
from typing import Any

import torch
import torch.nn.functional as F
from peft import PeftModel
from safetensors import safe_open
from transformers import AutoConfig, AutoModelForImageTextToText, AutoTokenizer

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

FORBIDDEN_ADAPTER_RE = re.compile(r"(?:vision_tower|multi_modal_projector|embed_tokens|lm_head)")


def inspect_adapter_keys(adapter_dir: Path) -> dict[str, Any]:
    st_path = adapter_dir / "adapter_model.safetensors"
    if not st_path.exists():
        raise FileNotFoundError(f"Missing {st_path}")
    with safe_open(str(st_path), framework="pt") as f:
        keys = sorted(f.keys())

    bad_keys = [k for k in keys if FORBIDDEN_ADAPTER_RE.search(k)]
    non_lm_layers = [k for k in keys if "language_model.layers." not in k]
    assert len(keys) > 0, "Adapter has 0 keys!"
    assert not bad_keys, f"Forbidden adapter keys targeted non-text modules: {bad_keys[:10]}"
    assert not non_lm_layers, f"Unexpected keys outside language_model.layers: {non_lm_layers[:10]}"

    # Expected for Ministral-3-8B: 36 text layers x 7 projections x 2 (lora_A, lora_B) = 504 keys (or similar multiple of 14)
    return {
        "total_adapter_keys": len(keys),
        "forbidden_key_hits": len(bad_keys),
        "outside_lm_layers_hits": len(non_lm_layers),
        "sample_keys": keys[:6] + keys[-4:],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base_model", default="mistralai/Ministral-3-8B-Instruct-2512-BF16")
    parser.add_argument("--adapter_dir", required=True)
    parser.add_argument("--merged_dir", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    adapter_dir = Path(args.adapter_dir)
    merged_dir = Path(args.merged_dir)

    key_audit = inspect_adapter_keys(adapter_dir)

    tokenizer = AutoTokenizer.from_pretrained(args.base_model, trust_remote_code=False)
    prompt = (
        "Audit the PQC readiness of service `payments-ingress`:\n\n"
        "Runtime: `Go 1.24.3` (no `GODEBUG`)\n"
        "```go\n"
        "cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{rsa2048Cert}}\n"
        "```\n\n"
        "Give a 1-sentence verdict on KEX and authentication."
    )
    rendered = eval_pqc.render_prompt(tokenizer, prompt, eval_pqc.DEFAULT_SYSTEM_PROMPT)
    enc = tokenizer(rendered, return_tensors="pt", add_special_tokens=False)

    # 1. Base + PEFT Adapter forward logits
    base_model = AutoModelForImageTextToText.from_pretrained(
        args.base_model, dtype=torch.bfloat16, device_map="auto"
    )
    peft_model = PeftModel.from_pretrained(base_model, str(adapter_dir))
    peft_model.eval()
    with torch.inference_mode():
        dev_in = {k: v.to(peft_model.device) for k, v in enc.items()}
        logits_adapter = peft_model(**dev_in).logits[0, -1, :].float().cpu()

    del peft_model, base_model, dev_in
    gc.collect()
    torch.cuda.empty_cache()

    # 2. Merged standalone checkpoint check via judge's AutoModelForImageTextToText entry point
    assert (merged_dir / "config.json").exists(), "Missing config.json in merged_dir"
    assert (merged_dir / "tokenizer.json").exists(), "Missing tokenizer.json in merged_dir"
    m_cfg = AutoConfig.from_pretrained(str(merged_dir), trust_remote_code=False)
    assert getattr(m_cfg, "vision_config", None) is not None, "Missing vision_config in merged config.json!"

    m_tok = AutoTokenizer.from_pretrained(str(merged_dir), trust_remote_code=False)
    merged_model = AutoModelForImageTextToText.from_pretrained(
        str(merged_dir), dtype=torch.bfloat16, device_map="auto"
    )
    merged_model.eval()
    assert merged_model.__class__.__name__ == "Mistral3ForConditionalGeneration", (
        f"Unexpected class: {merged_model.__class__.__name__}"
    )

    with torch.inference_mode():
        dev_in2 = {k: v.to(merged_model.device) for k, v in enc.items()}
        logits_merged = merged_model(**dev_in2).logits[0, -1, :].float().cpu()
        gen_ids = merged_model.generate(
            **dev_in2,
            max_new_tokens=48,
            do_sample=False,
            pad_token_id=m_tok.pad_token_id or m_tok.eos_token_id,
            eos_token_id=m_tok.eos_token_id,
        )
    gen_txt = m_tok.decode(gen_ids[0, dev_in2["input_ids"].shape[1] :], skip_special_tokens=True).strip()

    cos_sim = float(F.cosine_similarity(logits_adapter.unsqueeze(0), logits_merged.unsqueeze(0)).item())
    max_abs = float((logits_adapter - logits_merged).abs().max().item())
    top5_a = torch.topk(logits_adapter, 5).indices.tolist()
    top5_m = torch.topk(logits_merged, 5).indices.tolist()
    top1_match = (top5_a[0] == top5_m[0])

    report = {
        "adapter_key_audit": key_audit,
        "merged_class": merged_model.__class__.__name__,
        "merged_has_vision_config": getattr(m_cfg, "vision_config", None) is not None,
        "merged_has_tokenizer_json": (merged_dir / "tokenizer.json").exists(),
        "logit_parity": {
            "cosine_sim": round(cos_sim, 6),
            "max_abs_diff": round(max_abs, 6),
            "top1_match": top1_match,
            "top5_adapter_ids": top5_a,
            "top5_merged_ids": top5_m,
        },
        "generate_sanity_48tok": gen_txt,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))

    assert cos_sim > 0.999, f"Merged logit cosine_sim {cos_sim} <= 0.999"
    assert top1_match, f"Top-1 mismatch: {top5_a[0]} vs {top5_m[0]}"
    assert len(gen_txt) > 0, "Empty generation from merged model"
    print("MERGE_PARITY_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
