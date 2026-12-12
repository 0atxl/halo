---
license: apache-2.0
language:
  - en
tags:
  - halo-competition
  - post-quantum-cryptography
  - ministral-3
configs:
  - config_name: sft_v2
    default: true
    data_files:
      - split: train
        path: sft_train_v2.jsonl
  - config_name: dpo_v1
    data_files:
      - split: train
        path: dpo_train_v1.jsonl
---

# PQC migration and audit training data for Ministral 3

White Circle Halo Competition · `ft-mistral`

Team lead: @0atxl

These are the training inputs for [Ministral-3-8B-PQC-Specialist](https://huggingface.co/0atxl/Ministral-3-8B-PQC-Specialist). The tasks ask for version-specific migration decisions, code, cryptographic bills of materials (CBOMs) and triage of proposed changes. The original `data/train.jsonl` is a legacy v1 snapshot. Both active configurations read only the named root files.

| Halo dataset selector | Rows | File and SHA-256 |
|---|---:|---|
| `0atxl/pqc-ministral3-sft-dataset:sft_v2@train` | 1,395 | `sft_train_v2.jsonl` · `558d38ed997af0106aa813ec72942b6c0639dade248879792b02a236728074a1` |
| `0atxl/pqc-ministral3-sft-dataset:dpo_v1@train` | 227 | `dpo_train_v1.jsonl` · `b1f32b1da4cdb6f9ce90614d5910bb0ed786dfd817b310f135070dc08ef86940` |

## Supervised fine-tuning

Each row contains `id`, `source`, `category`, `axis`, `subtype`, `compiler_verified` and a `messages` list of role/content objects. Halo reserves 2% of the train split for internal evaluation.

Firecrawl retrieved 21 documents (593,897 characters). The source list in `pqc/scrape_docs.py` includes NIST FIPS 203–205 and IR 8547, IETF hybrid TLS work, the NSA CNSA 2.0 FAQ, Go release and API documentation, OpenSSL and OpenSSH documentation, Cloudflare and a White House statement. These references informed the scenario generators and version checks. The dataset contains generated examples.

Of 1,146 retained PQC rows, 546 cover migration code (250 Go, 259 OpenSSL, 37 OpenSSH), 303 decision audits, 160 CBOM audits and 137 adversarial triage. The recorded teachers for these answers, including repairs, were served through Nebius Token Factory.

| Teacher | Retained answers |
|---|---:|
| `deepseek-ai/DeepSeek-V4.1-Flash-1017-fast` | 542 |
| `Qwen/Qwen3.8-27B` | 489 |
| `deepseek-ai/DeepSeek-V4-Pro-0813` | 115 |

The other 249 rows are unique self-distilled replay from `mistralai/Ministral-3-8B-Instruct-2512-BF16`. They include 112 prose, 57 Python, 41 math and 39 computer science multiple-choice examples. Replay accounts for 17.85% of rows and **15.96% of supervised tokens** (48,224 of 302,149, measured with the completion mask in `sft_v2_preflight_report.json`). The 21.78% in the earlier dataset audit is an estimate from a different token count. The training audit flags 603 rows for code, configuration or unit checks. These checks do not validate every explanation.

Known defects remain in the hashed snapshot. Prose answers `train_0019`, `train_0042` and `train_0121` end mid-sentence. The wording “Go 1.24+ CurveID inspection” in `train_0004` conflicts with the project's version table, which dates `tls.ConnectionState.CurveID` to Go 1.25.

## Preference optimization

Each pair has `prompt`, `chosen` and `rejected` message lists, IDs, axis, subtype, source, rejection reason and a length ratio. Halo reserves 4% internally. Six samples per prompt from the merged SFT epoch 2 model yielded 2,004 rollouts for 334 candidate prompts. The final **227 pairs span 131 distinct prompt conversations**. There are 132 prompt IDs because `dpo_da_041` and `dpo_da_065` share one conversation.

- 169 pure on-policy pairs use a passing and a failing rollout.
- 58 verified-chosen pairs use an independently checked answer against a failing rollout when no candidate passed. The generator uses teacher answers for PQC and a deterministic target for math.
- The mix is 47 decision, 47 migration, 50 CBOM, 55 triage and 28 concise math pairs. Rejected responses intentionally include errors.

The generation path is recorded in `pqc/generate_sft.py`, `generate_sft_v2_topup.py`, `prepare_sft_v2_pools.py`, `audit_dataset.py`, `build_dpo_prompts.py`, `sample_dpo_rollouts.py` and `build_dpo_pairs.py`. Use the hashed files to reproduce the training inputs. Resampling teachers can change individual rows.

## Overlap and evaluation limits

Prompt filtering used schema-stripped 8-gram Jaccard, normalized configuration lines and OpenAI `text-embedding-3-large`. Against test_160 the highest recorded embedding cosines were 0.8287 for retained SFT and 0.8498 for the screened DPO prompt pool. Prompt screening missed **solution overlap**.

- Eleven test migration gold snippets have normalized code matches. The IDs are `test_mc_07`, `test_mc_09`, `test_mc_21` through `test_mc_26`, and `test_mc_29` through `test_mc_31`. The C snippet in `test_mc_30` matches `train_0609` verbatim. Normalization can also collapse distinct short API examples. The original test scores remain reported. Removing all eleven yields 19.02% Base and 72.04% Final on 149 items. Without any migration tasks, the 120-item rates are 16.39% and 70.00%.
- The separately locked confirm_40 has no exact normalized gold code match against retained SFT assistant and DPO chosen blocks. Across 64,880 prompt comparisons the maximum normalized sequence ratio is 0.5668 (`confirm_da_03` and `dpo_da_065_p1`), replacing the filtered 0.4750 estimate. Maximum config containment is 0.50. The reused embedding maximum is 0.8321.
- No confirmation scenario-family ID overlaps dev or test. The closest test pair, `confirm_cbom_09` and `test_cbom_34`, still reaches 0.7482. The dev maximum is 0.4103. Config containment peaks at 0.50 for both. Shared task formats and API vocabulary limit claims of independence.

See `pqc/reports/confirm_40_leakage_audit_v2.json`, `test_160_overlap_sensitivity.json` and `confirm_40_strict_errata.json` in the Halo submission for the exhaustive comparisons, exclusions and grading caveats.
