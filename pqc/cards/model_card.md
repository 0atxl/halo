---
base_model: mistralai/Ministral-3-8B-Instruct-2512-BF16
license: apache-2.0
library_name: transformers
language:
  - en
datasets:
  - 0atxl/pqc-ministral3-sft-dataset
tags:
  - halo-competition
  - post-quantum-cryptography
  - ministral-3
  - lora
  - dpo
---

# Ministral 3 8B PQC Specialist

White Circle Halo Competition · `ft-mistral`

Team lead: @0atxl

This merged model assists with post-quantum migration reviews. It classifies key exchange and authentication separately, extracts cryptographic inventories, drafts version-specific code and checks proposed changes for false premises. It was trained and evaluated on text. A passing output still needs engineering review.

## Architecture and training

The base is `mistralai/Ministral-3-8B-Instruct-2512-BF16`. The BF16 checkpoint retains the `Mistral3ForConditionalGeneration` wrapper, Pixtral vision tower, projector and dense Ministral 3 language model. Both Halo LoRA stages targeted only the language layers' q/k/v/o attention projections and gate/up/down MLP projections. Each adapter audit found 476 keys, all within those layers. The vision modules, embeddings and output head stayed frozen. The merge parity probes matched the top token, with logit cosines 0.999931 and 0.999887 for Stage 1 and Final.

On one H200, both stages used seed 42, length 4,096, effective batch 16, dropout 0.05, cosine scheduling and weight decay 0.01. The [dataset card](https://huggingface.co/datasets/0atxl/pqc-ministral3-sft-dataset) records file hashes, Nebius teachers, replay and overlap.

| Stage | Input and held-out share | LoRA rank / alpha | Batch × accumulation | LR / warmup steps | Epochs and dev_48 pass rates | Selected merge |
|---|---|---:|---:|---|---|---|
| SFT | sft_v2, 1,395 rows, 2% | 64 / 128 | 4 × 4 | 1e-4 / 10 | 3 · 77.08%, 84.72%, 83.33% | Epoch 2, checkpoint-172 |
| DPO | dpo_v1, 227 pairs, 4% | 32 / 64 | 2 × 8 | 2e-5 / 5 | 2 · 88.89%, 85.42% | Epoch 1, checkpoint-14 |

SFT supervised completions after `[/INST]` without packing. Replay contributed 15.96% of supervised tokens. DPO used the merged Stage 1 model as the reference with the new adapter disabled, β = 0.1, sigmoid loss weight 1.0 and SFT loss weight 0.2. Both selections used `dev_48.jsonl`. Run `bash pqc/reproduce_training.sh` in the Halo image to train and merge in sequence. The final directory is `/tmp/pqc_runs/pqc_final_merged`.

## Prompting and evaluation

Load with Transformers `AutoModelForImageTextToText` and `AutoTokenizer`. Render a system turn followed by the user request with `apply_chat_template(..., add_generation_prompt=True)`. For comparability use `DEFAULT_SYSTEM_PROMPT` from `pqc/eval_pqc.py` verbatim.

> You are a Post-Quantum Cryptography (PQC) migration and security audit specialist. Evaluate Go, OpenSSL, TLS, and SSH configurations and code strictly against finalized NIST standards (FIPS 203 ML-KEM-512/768/1024, FIPS 204 ML-DSA-44/65/87, FIPS 205 SLH-DSA), Go 1.24/1.25/1.26 stdlib, OpenSSL 3.5+, and OpenSSH 9.9/10.0 behavior. When required version or runtime evidence is absent, state insufficient_evidence instead of guessing. Follow the requested output format exactly.

Base, SFT Ep2 and Final use this prompt. Prompted Base appends `pqc/reference_sheet.md` via `--system_prompt_file`. The `--no_system_prompt` ablation omits the custom turn entirely. The stock template can still supply its own date-dependent default. General questions always omit the custom turn.

```bash
CUDA_VISIBLE_DEVICES=0 python3 pqc/eval_pqc.py --models mistralai/Ministral-3-8B-Instruct-2512-BF16 0atxl/Ministral-3-8B-PQC-Specialist --eval_data pqc/data/test_160.jsonl --general_data pqc/data/general_100.jsonl --output_dir /tmp/pqc_eval_test160 --seeds 42 43 44 --batch_size 32 --temperature 0.2
```

The command covers the default Base and Final comparison. For confirmation switch the evaluation file to `pqc/data/confirm_40.jsonl`, set `--batch_size 16`, omit general data and choose a fresh output directory. The reported test run used the local merged Final, and confirmation used the Hub checkpoint. The evaluator samples with seeds 42, 43 and 44 at temperature 0.2 and top-p 0.95. Pass rates pool item-seed outcomes. The score awards partial credit. Execution is a separate check.

## Locked test and general results

| Measure | Base | Prompted Base | SFT Ep2 | Final |
| --- | ---: | ---: | ---: | ---: |
| All 160 | 18.96% | 55.21% | 72.08% | 72.71% |
| decision_audit | 10.00% | 72.50% | 85.83% | 77.50% |
| migration_code | 26.67% | 39.17% | 78.33% | 80.83% |
| cbom_audit | 15.00% | 48.33% | 52.50% | 60.00% |
| adversarial_triage | 24.17% | 60.83% | 71.67% | 72.50% |
| test_core | 21.57% | 57.84% | 74.75% | 73.77% |
| transfer_unseen_format | 0.00% | 25.00% | 36.11% | 50.00% |
| familiar_counterpart | 8.33% | 55.56% | 77.78% | 83.33% |
| Both CBOM counterparts | 0/36 | 7/36 | 13/36 | 15/36 |
| Both triage flip items | 0/60 | 20/60 | 31/60 | 34/60 |
| Mean rubric score | 0.5853 | 0.8126 | 0.8757 | 0.8811 |
| Format compliance | 98.33% | 98.75% | 100.00% | 100.00% |
| general_100 | 93.00% | — | 88.33% | 91.33% |
| general_math | 88.67% | — | 81.33% | 88.00% |
| general_mcq | 97.33% | — | 95.33% | 94.67% |

The 12 unseen CBOMs cover HAProxy, Envoy and Java/Bouncy Castle. Final passed 4/12, 5/12 and 9/12 runs respectively. Joint counts require both items in a pair to pass at the same seed. The general spot check contains 100 items. Prompted Base has no general measurement. With the custom turn omitted, Final passed 60.00% on test_160 (seed 42 only).

### Overlap sensitivity

Eleven migration gold snippets matched normalized training code. `test_mc_30` matched the C snippet in `train_0609` verbatim. Removing the eleven changes only the migration axis. The other three axis rates remain as above. This post-hoc check cannot exclude other similarities.

| Slice | Base | Prompted Base | SFT Ep2 | Final |
| --- | ---: | ---: | ---: | ---: |
| Retained 149 | 85/447 (19.02%) | 258/447 (57.72%) | 319/447 (71.36%) | 322/447 (72.04%) |
| Retained migration | 26/87 (29.89%) | 40/87 (45.98%) | 67/87 (77.01%) | 70/87 (80.46%) |
| No migration | 59/360 (16.39%) | 218/360 (60.56%) | 252/360 (70.00%) | 252/360 (70.00%) |
| Removed 11 only | 6/33 (18.18%) | 7/33 (21.21%) | 27/33 (81.82%) | 27/33 (81.82%) |

## Separately locked confirmation

| View | Base | Prompted Base | SFT Ep2 | Final | Final without custom turn (42 only) |
| --- | ---: | ---: | ---: | ---: | ---: |
| frozen_locked | 25.00% | 58.33% | 70.83% | 78.33% | 72.50% |
| diagnostic_2rule | 24.17% | 54.17% | 68.33% | 73.33% | 70.00% |
| diagnostic_3rule | 24.17% | 51.67% | 68.33% | 73.33% | 70.00% |

The frozen result uses the original rubric. The two-rule diagnostic rejects `none_kex_migrated` and `low_no_public_key_kex` as highest priority on `confirm_cbom_01–04, 07, 08` and accepts only `migrated_pure_pqc` on `confirm_da_04`. The third rule removes `kem_cannot_sign` on `confirm_at_05`. Prompted Base correctly explained the ML-KEM bulk-encryption flaw on all three runs while choosing that label. The label set lacks a precise category for this error. These are retrospective sensitivity checks.

Each axis has 10 items. Counts pool three seeds. Core covers 24 items and unseen covers six. The last column counts joint passes on five triage pairs.

| View | Model | Decision /30 | Migration /30 | CBOM /30 | Triage /30 | Core /72 | Unseen /18 | Both /15 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| locked | Base | 6 | 17 | 2 | 5 | 24 | 1 | 0 |
| locked | Prompted Base | 18 | 20 | 16 | 16 | 44 | 10 | 6 |
| locked | SFT Ep2 | 27 | 21 | 17 | 20 | 58 | 7 | 5 |
| locked | Final | 27 | 27 | 18 | 22 | 66 | 6 | 7 |
| 2rule | Base | 6 | 17 | 1 | 5 | 24 | 0 | 0 |
| 2rule | Prompted Base | 18 | 20 | 11 | 16 | 44 | 5 | 6 |
| 2rule | SFT Ep2 | 24 | 21 | 17 | 20 | 55 | 7 | 5 |
| 2rule | Final | 24 | 27 | 15 | 22 | 63 | 3 | 7 |
| 3rule | Base | 6 | 17 | 1 | 5 | 24 | 0 | 0 |
| 3rule | Prompted Base | 18 | 20 | 11 | 13 | 44 | 5 | 3 |
| 3rule | SFT Ep2 | 24 | 21 | 17 | 20 | 55 | 7 | 5 |
| 3rule | Final | 24 | 27 | 15 | 22 | 63 | 3 | 7 |

### Paired uncertainty

Final minus each comparator in percentage points, with 95% percentile intervals. Clusters receive equal weight, so estimates can differ from differences between item means. Test uses the recorded 128 clusters (12 CBOM pairs, 20 flip pairs and 96 singletons, 2,000 draws, seed 12345). Confirmation uses 35 clusters (five flip pairs and 30 singletons, 10,000 draws, seed 42). All seeds stay attached to each item.

| Evaluation | vs Base | vs Prompted Base | vs SFT Ep2 |
| --- | ---: | ---: | ---: |
| test_160 | +53.78 [45.05, 62.50] | +17.58 [8.98, 27.21] | -0.26 [-4.95, 4.43] |
| frozen_locked | +52.86 [34.29, 70.48] | +20.00 [-0.48, 39.52] | +7.62 [0.00, 17.14] |
| diagnostic_2rule | +48.10 [30.00, 65.24] | +19.05 [-1.43, 38.57] | +4.76 [-5.71, 15.71] |
| diagnostic_3rule | +48.10 [30.00, 65.24] | +20.48 [0.48, 39.52] | +4.76 [-5.71, 15.71] |

The intervals do not establish a clear Final advantage over SFT. The confirmation comparison with Prompted Base is sensitive to the ambiguous third rule.

## Pinned execution

These are the recorded results from `final_test160_pinned_exec_report.json` and `confirm_40_pinned_exec_report.json`. The checks used Go 1.24.13, 1.25.14 or 1.26.12 according to the prompt, OpenSSL 3.5.10 and GCC 14.2.0. The harness mixes builds, command runs and configuration checks. A dash means the slice had no items.

| Set | Model | Go | CLI | C EVP | TLS config | SSH config | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| test_160 | Base | 22/54 | 0/30 | 0/18 | 0/9 | 8/9 | 30/120 (25.00%) |
| test_160 | Prompted Base | 32/54 | 0/30 | 0/18 | 0/9 | 7/9 | 39/120 (32.50%) |
| test_160 | SFT Ep2 | 45/54 | 30/30 | 9/18 | 6/9 | 8/9 | 98/120 (81.67%) |
| test_160 | Final | 46/54 | 30/30 | 9/18 | 7/9 | 9/9 | 101/120 (84.17%) |
| confirm_40 | Base | 10/12 | 0/9 | 0/6 | 3/3 | — | 13/30 (43.33%) |
| confirm_40 | Prompted Base | 12/12 | 0/9 | 0/6 | 3/3 | — | 15/30 (50.00%) |
| confirm_40 | SFT Ep2 | 12/12 | 6/9 | 0/6 | 3/3 | — | 21/30 (70.00%) |
| confirm_40 | Final | 12/12 | 9/9 | 2/6 | 3/3 | — | 26/30 (86.67%) |

## Limitations

- DPO reduced test decision-audit accuracy from 85.83% to 77.50%. General performance recovered partially after SFT but finished below Base (91.33% versus 93.00%).
- Final sometimes marks a classical reverse proxy `none_kex_migrated`. The original substring check can credit “kex” inside that shortcut. Final gets only 3/18 strict unseen confirmation runs, below Prompted Base and SFT. It also mislabels a pure KEX as hybrid.
- C EVP is difficult. Final passed 9/18 pinned test checks and 2/6 confirmation checks. Four static test passes and one static confirmation pass failed execution.
- The confirmation audit found zero exact normalized gold code matches and a maximum training prompt ratio of 0.5668. `confirm_cbom_09` and `test_cbom_34` still reach 0.7482 across evaluation sets. Related prompts, small slices, generated training answers and incomplete replay prose all constrain generalization. No image evaluation was performed.
