#!/usr/bin/env bash
# Run from a Halo image with one H200 and enough scratch space for both full BF16 merges.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
export CUDA_VISIBLE_DEVICES="${CUDA_VISIBLE_DEVICES:-0}"
export HALO_DATASET_NUM_PROC=1 TOKENIZERS_PARALLELISM=false
runs=/tmp/pqc_runs

merge_checkpoint() {
    python3 scripts/after_training/merge_peft_adapters.py \
        --adapter_dir "$1" --output_dir "$2" --dtype bfloat16
    # Halo saves the composite and its full processor. Check both before reusing the merge.
    python3 - "$1" "$2" <<'PY'
import json
import shutil
import sys
from pathlib import Path

from huggingface_hub import hf_hub_download

adapter, merged = map(Path, sys.argv[1:])
config = json.loads((merged / "config.json").read_text())
if "Mistral3ForConditionalGeneration" not in config["architectures"] or not config.get("vision_config"):
    raise SystemExit(f"{merged} lost the Ministral 3 vision wrapper")

metadata = json.loads((adapter / "adapter_config.json").read_text())
base = metadata["base_model_name_or_path"]
for name in ("chat_template.jinja", "processor_config.json"):
    dest = merged / name
    if not dest.exists():
        source = adapter / name
        if not source.is_file():
            source = (Path(base) / name if Path(base).is_dir() else
                      Path(hf_hub_download(base, name, revision=metadata.get("revision"))))
        shutil.copyfile(source, dest)
    if not dest.read_text().strip():
        raise SystemExit(f"Empty processor file {dest}")
if not json.loads((merged / "processor_config.json").read_text()) or not (merged / "tokenizer.json").is_file():
    raise SystemExit(f"Incomplete processor in {merged}")
PY
}

python3 scripts/training/sft.py pqc/configs/sft-ministral3-8b-pqc-lora.yaml --report_to=none
merge_checkpoint "$runs/sft_v2_lora_3ep/checkpoint-172" "$runs/sft_ep2_merged"
python3 scripts/training/preference/dpo.py pqc/configs/dpo-ministral3-8b-pqc-lora.yaml --report_to=none
merge_checkpoint "$runs/dpo_v1_lora_2ep/checkpoint-14" "$runs/pqc_final_merged"
