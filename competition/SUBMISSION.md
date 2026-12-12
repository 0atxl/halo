# Post-quantum migration and audit with Ministral 3 8B

Track: ft-mistral · Team lead: @0atxl · Intended public fork branch: `work`

Best-use tracks: nebius, firecrawl, lovable

Base model [mistralai/Ministral-3-8B-Instruct-2512-BF16](https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512-BF16)

We trained language-layer LoRA on 1,395 examples with replay to preserve general skills, then used DPO on 227 pairs. We selected SFT epoch 2 and DPO epoch 1 on `dev_48`. Train and merge with `bash pqc/reproduce_training.sh`.

**Locked test_160 pass rate rose from 0.1896 to 0.7271.** One H200, BF16, batch 32 for the test command and 16 for confirmation, seeds 42/43/44, temperature 0.2, top-p 0.95. PQC uses the fixed system prompt. Pairs require both passes per seed. Pinned execution was measured separately.

| Test | Base → Final | Confirmation (40) | Base → Final |
|---|---:|---|---:|
| Decision audit | 0.1000 → 0.7750 | Frozen | 0.2500 → 0.7833 |
| Migration code | 0.2667 → 0.8083 | Two-rule diagnostic | 0.2417 → 0.7333 |
| CBOM audit | 0.1500 → 0.6000 | Three-rule diagnostic | 0.2417 → 0.7333 |
| Adversarial triage | 0.2417 → 0.7250 | Core, frozen | 0.3333 → 0.9167 |
| Core | 0.2157 → 0.7377 | Core, strict | 0.3333 → 0.8750 |
| Unseen formats | 0.0000 → 0.5000 | Unseen, frozen | 0.0556 → 0.3333 |
| Familiar formats | 0.0833 → 0.8333 | Unseen, strict | 0.0000 → 0.1667 |
| Both transfer items | 0.0000 → 0.4167 | Both triage items | 0.0000 → 0.4667 |
| Both triage items | 0.0000 → 0.5667 | Pinned execution | 0.4333 → 0.8667 |
| Pinned execution | 0.2500 → 0.8417 | **Other comparisons** |  |
| Overlap excluded (149) | 0.1902 → 0.7204 | General (100) | 0.9300 → 0.9133 |
| No migration (120) | 0.1639 → 0.7000 | Decisions from SFT | 0.8583 → 0.7750 |

**Limits.** Eleven migration solutions overlap training, including verbatim C in `test_mc_30`. C EVP remains difficult. Strict scoring rejects false `none_kex_migrated` priorities and hybrid labels for pure KEX. Strict unseen confirmation fell from SFT to Final (0.3889 → 0.1667). The third rule penalizes an ambiguous triage label. See [intervals and baselines](../pqc/cards/model_card.md).

```bash
CUDA_VISIBLE_DEVICES=0 python3 pqc/eval_pqc.py --models mistralai/Ministral-3-8B-Instruct-2512-BF16 0atxl/Ministral-3-8B-PQC-Specialist --eval_data pqc/data/test_160.jsonl --general_data pqc/data/general_100.jsonl --output_dir /tmp/pqc_eval_test160 --seeds 42 43 44 --batch_size 32 --temperature 0.2
```

**Credits.** [Halo](https://github.com/whitecircle/halo), Ministral, [NIST, IETF, NSA, Go, OpenSSL and OpenSSH sources](../pqc/scrape_docs.py), [Nebius DeepSeek and Qwen teachers](../pqc/cards/dataset_card.md) and OpenAI `text-embedding-3-large` for auditing. Firecrawl collected the references. The Lovable writeup and timing rehearsal are pending.

## Acknowledgment

- Rules read and accepted by: @0atxl, 2026-12-08
