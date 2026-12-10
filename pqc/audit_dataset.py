#!/usr/bin/env python3
"""Merge verified PQC SFT rows + verified self-distilled general replay rows into Halo
chat format, run multi-stage leakage & near-duplicate deduplication (exact, 8-gram Jaccard,
Nebius Qwen3-Embedding-8B cosine similarity), enforce zero transfer-format leakage, compute
row & assistant-token replay shares, and emit dataset_audit_v1.json + dataset_audit_100_sample.md.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
ENV_PATH = REPO / ".env"
NEBIUS_EMB_URL = "https://api.tokenfactory.nebius.com/v1/embeddings"
EMB_MODEL = "Qwen/Qwen3-Embedding-8B"
TRANSFER_RE = re.compile(r"\b(haproxy|envoy|bouncycastle)\b", flags=re.IGNORECASE)


def load_env_key(name: str = "NEBIUS_API_KEY") -> str:
    if name in os.environ and os.environ[name].strip():
        return os.environ[name].strip()
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == name:
                return v.strip().strip('"').strip("'")
    raise RuntimeError(f"Missing {name} in environment or {ENV_PATH}")


def norm_prompt(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def strip_schema(prompt: str) -> str:
    """Remove shared output-schema instructions so dedup measures scenario/task overlap."""
    out = prompt
    for marker in (
        "Return ONLY a single JSON object",
        "Return ONLY fenced code",
        "Return ONLY a single fenced",
        "Return fenced code block",
    ):
        if marker in out:
            out = out.split(marker, 1)[0]
    return out.strip()


def ngrams_8(text: str) -> set[str]:
    norm = re.sub(r"[^a-z0-9\s]", " ", text.lower())
    toks = norm.split()
    if len(toks) < 8:
        return {" ".join(toks)} if toks else set()
    return {" ".join(toks[i : i + 8]) for i in range(len(toks) - 7)}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def approx_tokens(text: str) -> int:
    # BPE-like lexical + punctuation unit count (closely tracks Mistral SentencePiece counts)
    return len(re.findall(r"\w+|[^\w\s]", text))


def fetch_embeddings_batched(
    api_key: str,
    texts: list[str],
    batch_size: int = 32,
    max_workers: int = 6,
) -> list[list[float]]:
    """Fetch float vectors from Nebius Qwen/Qwen3-Embedding-8B in parallel preserving order."""
    chunks = [(start, [t[:6000] for t in texts[start : start + batch_size]]) for start in range(0, len(texts), batch_size)]
    results_by_start: dict[int, list[list[float]]] = {}

    def run_chunk(item: tuple[int, list[str]]) -> tuple[int, list[list[float]]]:
        start, chunk = item
        payload = json.dumps({"model": EMB_MODEL, "input": chunk}).encode("utf-8")
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        for attempt in range(5):
            req = urllib.request.Request(NEBIUS_EMB_URL, data=payload, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=90) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                rows = sorted(body["data"], key=lambda x: x["index"])
                return start, [r["embedding"] for r in rows]
            except Exception as e:
                if attempt == 4:
                    raise RuntimeError(f"Embedding batch failed at {start}: {e}") from e
                time.sleep((2 ** attempt) + random.uniform(0.2, 0.8))
        raise RuntimeError(f"Embedding batch exhausted at {start}")

    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(run_chunk, c) for c in chunks]
        for fut in concurrent.futures.as_completed(futs):
            st, vecs = fut.result()
            results_by_start[st] = vecs
            done += len(vecs)
            if done % (batch_size * 8) == 0 or done == len(texts):
                print(f"  embedded {done}/{len(texts)} scenario bodies", flush=True)

    all_vecs: list[list[float]] = []
    for start, _ in chunks:
        all_vecs.extend(results_by_start[start])
    return all_vecs


def compile_cosine_helper(td: Path) -> Path:
    """Compile a tiny C float32 cosine helper for sub-second dense N x M similarity matrices."""
    c_code = r"""
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

static void normalize_rows(float *m, int n, int d) {
    for (int i = 0; i < n; i++) {
        double s = 0.0;
        float *row = m + (size_t)i * d;
        for (int j = 0; j < d; j++) s += (double)row[j] * (double)row[j];
        float inv = s > 0.0 ? (float)(1.0 / sqrt(s)) : 0.0f;
        for (int j = 0; j < d; j++) row[j] *= inv;
    }
}

int main(int argc, char **argv) {
    if (argc < 6) return 1;
    int n_train = atoi(argv[1]);
    int n_eval = atoi(argv[2]);
    int d = atoi(argv[3]);
    float tt_thresh = (float)atof(argv[5]);

    FILE *ft = fopen(argv[4], "rb");
    if (!ft) return 2;
    size_t tot = (size_t)(n_train + n_eval) * d;
    float *buf = (float *)malloc(tot * sizeof(float));
    if (!buf) return 3;
    if (fread(buf, sizeof(float), tot, ft) != tot) return 4;
    fclose(ft);

    float *tr = buf;
    float *ev = buf + (size_t)n_train * d;
    normalize_rows(tr, n_train, d);
    normalize_rows(ev, n_eval, d);

    // 1. Write max cosine & argmax eval index per train row
    for (int i = 0; i < n_train; i++) {
        float best = -1.0f;
        int best_j = -1;
        const float *a = tr + (size_t)i * d;
        for (int j = 0; j < n_eval; j++) {
            const float *b = ev + (size_t)j * d;
            float dot = 0.0f;
            for (int k = 0; k < d; k++) dot += a[k] * b[k];
            if (dot > best) { best = dot; best_j = j; }
        }
        printf("E %d %.6f %d\n", i, best, best_j);
    }

    // 2. Greedy train-train dedup above tt_thresh
    unsigned char *dropped = (unsigned char *)calloc(n_train, 1);
    for (int i = 0; i < n_train; i++) {
        if (dropped[i]) continue;
        const float *a = tr + (size_t)i * d;
        for (int j = i + 1; j < n_train; j++) {
            if (dropped[j]) continue;
            const float *b = tr + (size_t)j * d;
            float dot = 0.0f;
            for (int k = 0; k < d; k++) dot += a[k] * b[k];
            if (dot >= tt_thresh) dropped[j] = 1;
        }
    }
    for (int i = 0; i < n_train; i++) {
        if (dropped[i]) printf("D %d\n", i);
    }
    free(dropped);
    free(buf);
    return 0;
}
"""
    c_path = td / "cos.c"
    bin_path = td / "cos"
    c_path.write_text(c_code, encoding="utf-8")
    subprocess.run(["gcc", "-O3", str(c_path), "-o", str(bin_path), "-lm"], check=True)
    return bin_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Dedup, audit, and package Halo SFT training JSONL.")
    parser.add_argument("--pqc_in", default="pqc/.cache/sft_raw/pqc_sft_verified.jsonl")
    parser.add_argument("--replay_in", default="pqc/.cache/sft_raw/general_replay_verified.jsonl")
    parser.add_argument("--out", default="pqc/.cache/sft_final/sft_train_v1.jsonl")
    parser.add_argument("--report_json", default="pqc/reports/dataset_audit_v1.json")
    parser.add_argument("--report_md", default="pqc/reports/dataset_audit_100_sample.md")
    parser.add_argument("--eval_cos_thresh", type=float, default=0.85)
    parser.add_argument("--train_cos_thresh", type=float, default=0.94)
    parser.add_argument("--fallback_train_cos_thresh", type=float, default=0.97)
    parser.add_argument("--jaccard_thresh", type=float, default=0.35)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    api_key = load_env_key("NEBIUS_API_KEY")

    pqc_rows = eval_pqc.load_jsonl(REPO / args.pqc_in)
    replay_rows = eval_pqc.load_jsonl(REPO / args.replay_in)

    dev48 = eval_pqc.load_jsonl(REPO / "pqc/data/dev_48.jsonl")
    test160 = eval_pqc.load_jsonl(REPO / "pqc/data/test_160.jsonl")
    gen100 = eval_pqc.load_jsonl(REPO / "pqc/data/general_100.jsonl")
    eval_all = (
        [{"split": "dev_48", **x} for x in dev48]
        + [{"split": "test_160", **x} for x in test160]
        + [{"split": "general_100", **x} for x in gen100]
    )

    # Combine candidate train rows cleanly before filtering
    combined: list[dict[str, Any]] = []
    for idx, r in enumerate(pqc_rows):
        combined.append({
            "orig_id": r["id"],
            "source": "pqc_nebius_verified",
            "category": f"pqc_{r['axis']}",
            "axis": r["axis"],
            "subtype": r.get("subtype", ""),
            "structured": bool(r.get("structured", True)),
            "compiler_verified": bool(r.get("compiler_verified", False)),
            "use_pqc_system_prompt": (idx % 7 != 0),  # 85.7% fixed system prompt, 14.3% no custom system prompt
            "prompt": r["prompt"],
            "answer": r["answer"],
        })
    for r in replay_rows:
        combined.append({
            "orig_id": r["id"],
            "source": "self_distilled_base_replay",
            "category": r["category"],
            "axis": "general_replay",
            "subtype": r["category"],
            "structured": False,
            "compiler_verified": (r["category"] == "python_code_replay"),
            "use_pqc_system_prompt": False,  # Never inject PQC system prompt onto general replay
            "prompt": r["prompt"],
            "answer": r["answer"],
        })

    # Stage 1 & 2: Exact normalized match (full + body), 8-gram Jaccard >= thresh on scenario body, transfer barrier
    eval_norm_full = {norm_prompt(e["prompt"]): e["split"] for e in eval_all}
    eval_norm_body = {norm_prompt(strip_schema(e["prompt"])): e["split"] for e in eval_all}
    eval_ng_body = [(e["split"], e["id"], ngrams_8(strip_schema(e["prompt"]))) for e in eval_all]

    stage12_kept: list[dict[str, Any]] = []
    drops = Counter()
    max_jac_by_split = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}

    for row in combined:
        full_txt = f"{row['prompt']}\n{row['answer']}"
        if TRANSFER_RE.search(full_txt):
            drops["transfer_barrier"] += 1
            continue
        np_full = norm_prompt(row["prompt"])
        body = strip_schema(row["prompt"])
        np_body = norm_prompt(body)
        if np_full in eval_norm_full:
            drops[f"exact_full_{eval_norm_full[np_full]}"] += 1
            continue
        if np_body in eval_norm_body:
            drops[f"exact_body_{eval_norm_body[np_body]}"] += 1
            continue
        ng = ngrams_8(body)
        dropped_j = False
        for sp, _eid, e_ng in eval_ng_body:
            j = jaccard(ng, e_ng)
            if j > max_jac_by_split[sp]:
                max_jac_by_split[sp] = j
            if j >= args.jaccard_thresh:
                drops[f"jaccard_body_{sp}"] += 1
                dropped_j = True
                break
        if not dropped_j:
            stage12_kept.append(row)

    print(
        f"After Stage 1/2 (exact full/body + 8-gram body<{args.jaccard_thresh} + transfer barrier): "
        f"{len(stage12_kept)}/{len(combined)} kept; drops={dict(drops)}",
        flush=True,
    )

    # Stage 3: Nebius Qwen3-Embedding-8B cosine similarity on scenario bodies vs eval (<0.85) & train-train
    print(f"Fetching {EMB_MODEL} embeddings (batch_size=32, 6 workers) for {len(stage12_kept)} train + {len(eval_all)} eval scenario bodies...", flush=True)
    tr_bodies = [strip_schema(r["prompt"]) for r in stage12_kept]
    ev_bodies = [strip_schema(e["prompt"]) for e in eval_all]
    tr_vecs = fetch_embeddings_batched(api_key, tr_bodies, batch_size=32, max_workers=6)
    ev_vecs = fetch_embeddings_batched(api_key, ev_bodies, batch_size=32, max_workers=6)
    dim = len(tr_vecs[0])
    assert dim == len(ev_vecs[0])

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        cos_bin = compile_cosine_helper(td_path)
        bin_file = td_path / "vecs.bin"
        with bin_file.open("wb") as bf:
            for vec in tr_vecs + ev_vecs:
                bf.write(struct.pack(f"{dim}f", *vec))

        def run_cos(tt_thresh: float) -> tuple[set[int], set[int], dict[str, float], list[tuple[float, str]]]:
            proc = subprocess.run(
                [str(cos_bin), str(len(stage12_kept)), str(len(eval_all)), str(dim), str(bin_file), str(tt_thresh)],
                capture_output=True, text=True, check=True,
            )
            e_drop: set[int] = set()
            t_drop: set[int] = set()
            m_pre = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}
            per_eval: list[tuple[float, str]] = []
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                if parts[0] == "E":
                    ti, sim, ej = int(parts[1]), float(parts[2]), int(parts[3])
                    sp = eval_all[ej]["split"]
                    per_eval.append((sim, sp))
                    if sim > m_pre[sp]:
                        m_pre[sp] = sim
                    if sim >= args.eval_cos_thresh:
                        e_drop.add(ti)
                elif parts[0] == "D":
                    t_drop.add(int(parts[1]))
            return e_drop, t_drop, m_pre, per_eval

        eval_hit_drop, tt_drop_94, max_cos_pre, per_row_max_eval = run_cos(args.train_cos_thresh)
        for ti in eval_hit_drop:
            sp = per_row_max_eval[ti][1]
            drops[f"emb_eval_{sp}"] += 1

        pqc_surviving_eval = sum(1 for idx, r in enumerate(stage12_kept) if idx not in eval_hit_drop and r["source"] == "pqc_nebius_verified")
        pqc_eval_drop_frac = 1.0 - (pqc_surviving_eval / max(len(pqc_rows), 1))
        print(f"After strict eval cosine<{args.eval_cos_thresh}: pqc surviving={pqc_surviving_eval}/{len(pqc_rows)} (eval drop frac={pqc_eval_drop_frac:.1%})", flush=True)

        pqc_after_94 = sum(1 for idx, r in enumerate(stage12_kept) if idx not in eval_hit_drop and idx not in tt_drop_94 and r["source"] == "pqc_nebius_verified")
        used_tt_thresh = args.train_cos_thresh
        tt_drop = tt_drop_94
        if pqc_eval_drop_frac <= 0.25 and pqc_after_94 < 1100:
            _, tt_drop_fb, _, _ = run_cos(args.fallback_train_cos_thresh)
            pqc_after_fb = sum(1 for idx, r in enumerate(stage12_kept) if idx not in eval_hit_drop and idx not in tt_drop_fb and r["source"] == "pqc_nebius_verified")
            print(
                f"Train-train dedup @{args.train_cos_thresh} left {pqc_after_94} PQC rows (<1100); "
                f"applying fallback @{args.fallback_train_cos_thresh} -> {pqc_after_fb} PQC rows (eval_cos strictly <{args.eval_cos_thresh}).",
                flush=True,
            )
            used_tt_thresh = args.fallback_train_cos_thresh
            tt_drop = tt_drop_fb

    max_cos_post = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}
    final_rows: list[dict[str, Any]] = []
    for idx, row in enumerate(stage12_kept):
        if idx in eval_hit_drop:
            continue
        if idx in tt_drop:
            drops[f"emb_train_train_{row['source']}"] += 1
            continue
        sim, sp = per_row_max_eval[idx]
        if sim > max_cos_post[sp]:
            max_cos_post[sp] = sim
        final_rows.append(row)

    # Shuffle deterministically for clean Halo SFT epoch ordering
    rng = random.Random(args.seed)
    rng.shuffle(final_rows)

    # Format Halo messages JSONL & measure exact token/row stats
    formatted_out: list[dict[str, Any]] = []
    pqc_tok = 0
    rep_tok = 0
    pqc_count = 0
    rep_count = 0
    transfer_hits = 0

    for idx, row in enumerate(final_rows):
        msgs = []
        if row["use_pqc_system_prompt"]:
            msgs.append({"role": "system", "content": eval_pqc.DEFAULT_SYSTEM_PROMPT})
        msgs.append({"role": "user", "content": row["prompt"]})
        msgs.append({"role": "assistant", "content": row["answer"]})

        if any(TRANSFER_RE.search(m["content"]) for m in msgs):
            transfer_hits += 1

        atoks = approx_tokens(row["answer"])
        if row["source"] == "self_distilled_base_replay":
            rep_count += 1
            rep_tok += atoks
        else:
            pqc_count += 1
            pqc_tok += atoks

        formatted_out.append({
            "id": f"train_{idx+1:04d}",
            "source": row["source"],
            "category": row["category"],
            "axis": row["axis"],
            "compiler_verified": row["compiler_verified"],
            "messages": msgs,
        })

    assert transfer_hits == 0, f"CRITICAL: transfer-format barrier violated ({transfer_hits} hits)!"

    out_path = REPO / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in formatted_out:
            f.write(json.dumps(row) + "\n")

    n_tot = len(formatted_out)
    tot_tok = pqc_tok + rep_tok
    out_sha = hashlib.sha256(out_path.read_bytes()).hexdigest()

    audit_summary = {
        "final_jsonl": args.out,
        "sha256": out_sha,
        "raw_counts": {"pqc": len(pqc_rows), "replay": len(replay_rows), "total": len(combined)},
        "final_counts": {
            "total": n_tot,
            "pqc": pqc_count,
            "replay": rep_count,
            "replay_row_share": round(rep_count / max(n_tot, 1), 4),
            "by_axis": dict(Counter(r["axis"] for r in formatted_out)),
            "by_category": dict(Counter(r["category"] for r in formatted_out)),
            "compiler_verified_count": sum(1 for r in formatted_out if r["compiler_verified"]),
            "pqc_with_default_system_prompt": sum(
                1 for r in formatted_out if r["source"] != "self_distilled_base_replay" and r["messages"][0]["role"] == "system"
            ),
            "pqc_no_system_prompt_ablation_resilience": sum(
                1 for r in formatted_out if r["source"] != "self_distilled_base_replay" and r["messages"][0]["role"] == "user"
            ),
        },
        "assistant_token_estimates": {
            "pqc_assistant_tokens": pqc_tok,
            "replay_assistant_tokens": rep_tok,
            "total_assistant_tokens": tot_tok,
            "replay_assistant_token_share": round(rep_tok / max(tot_tok, 1), 4),
        },
        "dedup_and_leakage": {
            "dedup_scope": "scenario_body_excluding_shared_output_schema",
            "thresholds": {
                "jaccard_8gram": args.jaccard_thresh,
                "embedding_eval_cosine": args.eval_cos_thresh,
                "embedding_train_train_cosine_used": used_tt_thresh,
                "pqc_surviving_eval_only": pqc_surviving_eval,
                "pqc_surviving_tt_0_94": pqc_after_94,
            },
            "embedding_model": EMB_MODEL,
            "drops_by_reason": dict(drops),
            "max_8gram_jaccard_against_eval": {k: round(v, 4) for k, v in max_jac_by_split.items()},
            "max_cosine_post_filter": {k: round(v, 4) for k, v in max_cos_post.items()},
            "transfer_format_occurrences_final": transfer_hits,
        },
    }

    rjson = REPO / args.report_json
    rjson.parent.mkdir(parents=True, exist_ok=True)
    rjson.write_text(json.dumps(audit_summary, indent=2) + "\n", encoding="utf-8")

    # Build stratified 100-row inspection report
    rng_s = random.Random(args.seed + 99)
    by_ax: dict[str, list[dict[str, Any]]] = {}
    for r in formatted_out:
        by_ax.setdefault(r["axis"], []).append(r)

    sampled: list[dict[str, Any]] = []
    # Proportional quotas totaling 100
    for ax, rows in sorted(by_ax.items()):
        q = max(1, round(100 * len(rows) / max(n_tot, 1)))
        pool = list(rows)
        rng_s.shuffle(pool)
        sampled.extend(pool[:q])
    sampled = sampled[:100]
    used_ids = {x["id"] for x in sampled}
    if len(sampled) < 100:
        rem = [x for x in formatted_out if x["id"] not in used_ids]
        rng_s.shuffle(rem)
        sampled.extend(rem[: 100 - len(sampled)])

    lines = [
        "# PQC SFT Dataset v1 — 100-Row Stratified Audit Sample\n",
        f"- **Final rows:** {n_tot} (`pqc={pqc_count}`, `replay={rep_count}`, replay share=`{audit_summary['final_counts']['replay_row_share']:.1%}` rows / `{audit_summary['assistant_token_estimates']['replay_assistant_token_share']:.1%}` assistant tokens)",
        f"- **Transfer-format leakage hits (`haproxy`/`envoy`/`bouncycastle`):** {transfer_hits}",
        f"- **Max embedding cosine (`{EMB_MODEL}`) vs eval after filter:** `dev_48={max_cos_post['dev_48']:.4f}`, `test_160={max_cos_post['test_160']:.4f}`, `general_100={max_cos_post['general_100']:.4f}`",
        f"- **Drops:** `{json.dumps(dict(drops))}`\n",
        "## Stratified 100-Row Sample\n",
    ]
    for k, r in enumerate(sampled, 1):
        user_msg = next(m["content"] for m in r["messages"] if m["role"] == "user")
        asst_msg = next(m["content"] for m in r["messages"] if m["role"] == "assistant")
        u_prev = re.sub(r"\s+", " ", user_msg)[:140]
        a_prev = re.sub(r"\s+", " ", asst_msg)[:180]
        lines.append(
            f"{k}. **`{r['id']}`** (`{r['axis']}`, source=`{r['source']}`, compiler_verified=`{r['compiler_verified']}`)\n"
            f"   - **User:** {u_prev}...\n"
            f"   - **Assistant:** {a_prev}..."
        )

    rmd = REPO / args.report_md
    rmd.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n=== DATASET AUDIT V1 ===")
    print(json.dumps(audit_summary, indent=2))
    print(f"Wrote {out_path}, {rjson}, {rmd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
