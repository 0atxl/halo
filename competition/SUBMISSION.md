# Post-quantum migration and audit with Ministral 3 8B

Track: ft-mistral · Team lead: @0atxl · Public fork branch: `work`

Best-use tracks: nebius, firecrawl, lovable

**On locked `test_160`, Final outperformed both Base and Prompted Base** on the static rubric and in separate migration-code execution tests with pinned toolchains. Prompted Base adds a reference sheet to the fixed PQC system prompt.

| Mean pass rate | Base | Prompted Base | Final |
|---|---:|---:|---:|
| `test_160` static | 0.1896 | 0.5521 | **0.7271** |
| `test_160` pinned execution | 0.2500 | 0.3250 | **0.8417** |
| **Post-hoc, migration excluded (120)** | 0.1639 | 0.6056 | **0.7000** |
| Post-hoc, overlap excluded (149) | 0.1902 | 0.5772 | 0.7204 |
| `confirm_40` frozen | 0.2500 | 0.5833 | 0.7833 |
| `confirm_40` two-rule diagnostic | 0.2417 | 0.5417 | 0.7333 |
| `confirm_40` three-rule diagnostic | 0.2417 | 0.5167 | 0.7333 |
| `confirm_40` pinned execution | 0.4333 | 0.5000 | 0.8667 |

Eleven migration solutions match training code after normalization, including verbatim C in `test_mc_30`. The post-hoc exclusions cannot establish independence. C EVP remains difficult.

Both confirmation diagnostics are post hoc. The two-rule check rejects false `none_kex_migrated` priorities and hybrid labels for pure KEX. The third rule penalizes an ambiguous triage label even though Prompted Base explained the issue correctly.

We applied LoRA to the language layers of [mistralai/Ministral-3-8B-Instruct-2512-BF16](https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512-BF16). We used 1,395 SFT examples including replay to retain general skills, then 227 DPO pairs. We selected SFT epoch 2 and DPO epoch 1 on `dev_48`. Train and merge with `bash pqc/reproduce_training.sh`.

[Paired intervals](../pqc/cards/model_card.md) do not establish an advantage for Final over SFT. Decision audit fell from 0.8583 to 0.7750 after DPO, and strict unseen confirmation fell from 0.3889 to 0.1667. General accuracy fell from 0.9300 for Base to 0.9133 for Final.

We used one H200 with BF16, seeds 42/43/44, temperature 0.2 and top-p 0.95. Each batch used its highest token limit (batch size 32 for test, 16 for confirmation). A cold anonymous `hopper-1.3.0` H200 rehearsal ran in 9.93 minutes and reproduced 0.1896 vs 0.7271 on `test_160` (0.9267 vs 0.9100 on `general_100`). This command scores Base and Final on the static test and general check.

```bash
CUDA_VISIBLE_DEVICES=0 python3 pqc/eval_pqc.py --models mistralai/Ministral-3-8B-Instruct-2512-BF16 0atxl/Ministral-3-8B-PQC-Specialist --eval_data pqc/data/test_160.jsonl --general_data pqc/data/general_100.jsonl --output_dir /tmp/pqc_eval_test160 --seeds 42 43 44 --batch_size 32 --temperature 0.2
```

**Credits.** [Halo](https://github.com/whitecircle/halo), Ministral, [NIST, IETF, NSA, Go, OpenSSL and OpenSSH sources](../pqc/scrape_docs.py), [Nebius DeepSeek and Qwen teachers](../pqc/cards/dataset_card.md) and OpenAI `text-embedding-3-large` for auditing. Firecrawl collected the references. [Lovable writeup](https://quantum-migration-atlas.lovable.app) and [X post](https://x.com/0atxl/status/2132363697314304339) are live; cold anonymous H200 timing rehearsal completed (9.93 minutes).

## Acknowledgment

- Rules read and accepted by: @0atxl, 2026-12-08
