#!/usr/bin/env python3
"""Merge cleaned PQC SFT rows + cleaned self-distilled general replay rows into Halo
chat format, run multi-stage leakage & near-duplicate deduplication:
  Stage 1: Transfer-format barrier + exact normalized full/body match
  Stage 2: 8-gram Jaccard on scenario body (< 0.35)
  Stage 2b: Normalized config-line containment against dev_48 & test_160
  Stage 3: Nebius Qwen3-Embedding-8B cosine similarity (true per-split max < 0.85;
           greedy train-train dedup among eval-clean rows)
  Stage 4: Migration Go rebalancing + Option B replay system-prompt mix & upsampling
  Stage 5: Hard post-build hygiene & leakage assertions + audit JSON / 100-sample MD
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
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import generate_sft  # noqa: E402
import prepare_sft_v2_pools  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
ENV_PATH = REPO / ".env"
EMB_PROVIDERS: dict[str, tuple[str, str, str, int, int]] = {
    "openai": ("OPENAI_API_KEY", "https://api.openai.com/v1/embeddings", "text-embedding-3-large", 64, 4),
    "nebius": ("NEBIUS_API_KEY", "https://api.tokenfactory.nebius.com/v1/embeddings", "Qwen/Qwen3-Embedding-8B", 4, 2),
}
TRANSFER_RE = re.compile(r"\b(haproxy|envoy|bouncycastle)\b", flags=re.IGNORECASE)

SVC_LIST = sorted(generate_sft.SERVICES, key=len, reverse=True)
SVC_RE = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in SVC_LIST) + r")\b", flags=re.IGNORECASE)

CFG_BOILERPLATE = {
    "minprotocol = tlsv1.3",
    "ssl_protocols tlsv1.3",
    "port 22",
    "ciphers aes256-gcm@openssh.com",
    "macs hmac-sha2-512-etm@openssh.com",
    "algorithm: aes-256-gcm",
    "role: payload encryption",
    "algorithm: hmac-sha256",
    "role: integrity mac",
}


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
        "Return ONLY a fenced",
        "Include the fenced",
        "Include the working code",
        "Provide the fenced",
        "Provide the config and",
    ):
        if marker in out:
            out = out.split(marker, 1)[0]
    return out.strip()


def extract_norm_config_lines(prompt: str) -> set[str]:
    """Extract normalized non-boilerplate config/code lines for containment dedup."""
    blocks = re.findall(r"```[A-Za-z0-9_+-]*\s*\n(.*?)```", prompt, flags=re.DOTALL)
    raw_lines: list[str] = []
    for b in blocks:
        raw_lines.extend(b.splitlines())
    for ln in prompt.splitlines():
        if re.match(
            r"^\s*(?:KexAlgorithms|HostKey(?:Algorithms)?|Include|Groups\s*=|CurvePreferences|"
            r"MinVersion|MaxVersion|MinProtocol|ssl_ecdh_curve|ssl_certificate|SignatureAlgorithms|"
            r"Ciphers(?:uites)?|CipherString|MACs|artifact_sig|archive_backup_sig|backup_kex|recovery_cert)\b",
            ln,
            flags=re.IGNORECASE,
        ):
            raw_lines.append(ln)

    lines: set[str] = set()
    for ln in raw_lines:
        s = ln.strip().rstrip(";")
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        # Exclude INI section headers like [system_default_sect] or [ssl_sect]
        if re.match(r"^\[[^\]]+\]$", s):
            continue
        s = re.sub(r"\s+#.*$", "", s)
        s = SVC_RE.sub("<svc>", s)
        s = re.sub(r"\s+", " ", s.lower()).strip()
        if len(s) < 6 or s in ("{", "}") or s in CFG_BOILERPLATE:
            continue
        if s.startswith("package ") or s.startswith("import "):
            continue
        lines.add(s)
    return lines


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
    return len(re.findall(r"\w+|[^\w\s]", text))


def fetch_embeddings_batched(
    api_key: str,
    url: str,
    model: str,
    texts: list[str],
    batch_size: int = 64,
    max_workers: int = 4,
) -> list[list[float]]:
    """Fetch float vectors from an OpenAI-compatible /v1/embeddings API in parallel preserving order."""
    chunks = [(start, [t[:2500] for t in texts[start : start + batch_size]]) for start in range(0, len(texts), batch_size)]
    results_by_start: dict[int, list[list[float]]] = {}

    def run_chunk(item: tuple[int, list[str]]) -> tuple[int, list[list[float]]]:
        start, chunk = item
        payload = json.dumps({"model": model, "input": chunk}).encode("utf-8")
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        for attempt in range(4):
            req = urllib.request.Request(url, data=payload, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                rows = sorted(body["data"], key=lambda x: x["index"])
                return start, [r["embedding"] for r in rows]
            except Exception as e:
                print(f"  [warn] embedding batch {start} attempt {attempt+1} failed: {str(e)[:120]}", flush=True)
                if attempt == 3:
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
            if done % 128 == 0 or done == len(texts):
                print(f"  embedded {done}/{len(texts)} scenario bodies", flush=True)

    all_vecs: list[list[float]] = []
    for start, _ in chunks:
        all_vecs.extend(results_by_start[start])
    return all_vecs


def compile_cosine_helper(td: Path) -> Path:
    """Compile a C float32 cosine helper computing true per-split max cosine + train-train dedup."""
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
    if (argc < 9) return 1;
    int n_train = atoi(argv[1]);
    int n_dev = atoi(argv[2]);
    int n_test = atoi(argv[3]);
    int n_gen = atoi(argv[4]);
    int d = atoi(argv[5]);
    float eval_thresh = (float)atof(argv[7]);
    float tt_thresh = (float)atof(argv[8]);

    int n_eval = n_dev + n_test + n_gen;
    FILE *ft = fopen(argv[6], "rb");
    if (!ft) return 2;
    size_t tot = (size_t)(n_train + n_eval) * d;
    float *buf = (float *)malloc(tot * sizeof(float));
    if (!buf) return 3;
    if (fread(buf, sizeof(float), tot, ft) != tot) return 4;
    fclose(ft);

    float *tr = buf;
    float *ev_dev = buf + (size_t)n_train * d;
    float *ev_test = ev_dev + (size_t)n_dev * d;
    float *ev_gen = ev_test + (size_t)n_test * d;
    normalize_rows(tr, n_train, d);
    normalize_rows(ev_dev, n_eval, d);

    unsigned char *eval_drop = (unsigned char *)calloc(n_train, 1);

    // 1. True per-split max cosine for every candidate train row
    for (int i = 0; i < n_train; i++) {
        const float *a = tr + (size_t)i * d;
        float mdev = -1.0f, mtest = -1.0f, mgen = -1.0f;
        for (int j = 0; j < n_dev; j++) {
            const float *b = ev_dev + (size_t)j * d;
            float dot = 0.0f;
            for (int k = 0; k < d; k++) dot += a[k] * b[k];
            if (dot > mdev) mdev = dot;
        }
        for (int j = 0; j < n_test; j++) {
            const float *b = ev_test + (size_t)j * d;
            float dot = 0.0f;
            for (int k = 0; k < d; k++) dot += a[k] * b[k];
            if (dot > mtest) mtest = dot;
        }
        for (int j = 0; j < n_gen; j++) {
            const float *b = ev_gen + (size_t)j * d;
            float dot = 0.0f;
            for (int k = 0; k < d; k++) dot += a[k] * b[k];
            if (dot > mgen) mgen = dot;
        }
        if (mdev >= eval_thresh || mtest >= eval_thresh || mgen >= eval_thresh) {
            eval_drop[i] = 1;
        }
        printf("E %d %.6f %.6f %.6f\n", i, mdev, mtest, mgen);
    }

    // 2. Greedy train-train dedup ONLY among eval-surviving rows
    unsigned char *tt_drop = (unsigned char *)calloc(n_train, 1);
    for (int i = 0; i < n_train; i++) {
        if (eval_drop[i] || tt_drop[i]) continue;
        const float *a = tr + (size_t)i * d;
        for (int j = i + 1; j < n_train; j++) {
            if (eval_drop[j] || tt_drop[j]) continue;
            const float *b = tr + (size_t)j * d;
            float dot = 0.0f;
            for (int k = 0; k < d; k++) dot += a[k] * b[k];
            if (dot >= tt_thresh) tt_drop[j] = 1;
        }
    }
    for (int i = 0; i < n_train; i++) {
        if (eval_drop[i]) printf("V %d\n", i);
        else if (tt_drop[i]) printf("D %d\n", i);
    }
    free(eval_drop);
    free(tt_drop);
    free(buf);
    return 0;
}
"""
    c_path = td / "cos.c"
    bin_path = td / "cos"
    c_path.write_text(c_code, encoding="utf-8")
    subprocess.run(["gcc", "-O3", str(c_path), "-o", str(bin_path), "-lm"], check=True)
    return bin_path


def stratified_go_rebalance(rows: list[dict[str, Any]], max_go_mc: int, seed: int) -> tuple[list[dict[str, Any]], int]:
    """Cap Go migration_code rows while evenly preserving all Go subtypes and all OpenSSL/OpenSSH rows."""
    go_rows = [r for r in rows if r["axis"] == "migration_code" and r.get("subtype", "").startswith("go_")]
    other_rows = [r for r in rows if not (r["axis"] == "migration_code" and r.get("subtype", "").startswith("go_"))]
    if len(go_rows) <= max_go_mc:
        return rows, 0

    rng = random.Random(seed + 17)
    by_sub: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in go_rows:
        by_sub[r.get("subtype", "go_other")].append(r)
    for sub_list in by_sub.values():
        # Prefer diverse topup/v1 evenly after shuffle
        rng.shuffle(sub_list)

    kept_go: list[dict[str, Any]] = []
    subs = sorted(by_sub.keys())
    while len(kept_go) < max_go_mc:
        progressed = False
        for s in subs:
            if by_sub[s] and len(kept_go) < max_go_mc:
                kept_go.append(by_sub[s].pop())
                progressed = True
        if not progressed:
            break
    dropped_go = len(go_rows) - len(kept_go)
    return other_rows + kept_go, dropped_go


def assign_and_upsample_replay(
    pqc_rows: list[dict[str, Any]],
    replay_rows: list[dict[str, Any]],
    replay_sys_frac: float,
    target_tok_share: float,
    max_dup: int,
    seed: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Assign balanced DEFAULT_SYSTEM_PROMPT coverage to replay and cleanly upsample up to max_dup
    until replay assistant token share meets target_tok_share.
    """
    rng = random.Random(seed + 31)
    by_cat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in replay_rows:
        by_cat[r["category"]].append(dict(r))

    assigned_unique: list[dict[str, Any]] = []
    for cat in sorted(by_cat.keys()):
        grp = by_cat[cat]
        rng.shuffle(grp)
        n_sys = round(len(grp) * replay_sys_frac)
        for j, item in enumerate(grp):
            item["use_pqc_system_prompt"] = (j < n_sys)
            item["replay_copy_idx"] = 1
            assigned_unique.append(item)

    pqc_tok = sum(approx_tokens(r["answer"]) for r in pqc_rows)
    rep_tok = sum(approx_tokens(r["answer"]) for r in assigned_unique)
    out_replay = list(assigned_unique)

    # Prioritize prose + Python + CS MCQ + math evenly when adding optional 2nd copies
    cat_order = ["general_prose_replay", "python_code_replay", "general_cs_mcq_replay", "general_math_replay"]
    extra_copies = 0
    if max_dup >= 2 and assigned_unique:
        for copy_num in range(2, max_dup + 1):
            pools = {c: [r for r in assigned_unique if r["category"] == c] for c in sorted(by_cat.keys())}
            for c in pools:
                rng.shuffle(pools[c])
            ordered_cats = [c for c in cat_order if c in pools] + [c for c in sorted(pools) if c not in cat_order]
            while (rep_tok / max(pqc_tok + rep_tok, 1)) < target_tok_share:
                added_round = False
                for c in ordered_cats:
                    if pools[c]:
                        src = pools[c].pop()
                        dup = dict(src)
                        dup["use_pqc_system_prompt"] = not src["use_pqc_system_prompt"]
                        dup["replay_copy_idx"] = copy_num
                        out_replay.append(dup)
                        rep_tok += approx_tokens(dup["answer"])
                        extra_copies += 1
                        added_round = True
                        if (rep_tok / max(pqc_tok + rep_tok, 1)) >= target_tok_share:
                            break
                if not added_round:
                    break

    return out_replay, {
        "unique_replay_rows": len(assigned_unique),
        "upsampled_extra_copies": extra_copies,
        "final_replay_rows": len(out_replay),
        "replay_with_system_prompt": sum(1 for r in out_replay if r["use_pqc_system_prompt"]),
        "replay_without_system_prompt": sum(1 for r in out_replay if not r["use_pqc_system_prompt"]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Dedup, audit, rebalance, and package Halo SFT v2 training JSONL.")
    parser.add_argument("--pqc_in", default="pqc/.cache/sft_raw/pqc_sft_v2_clean.jsonl")
    parser.add_argument("--replay_in", default="pqc/.cache/sft_raw/general_replay_v2_clean.jsonl")
    parser.add_argument("--out", default="pqc/.cache/sft_final/sft_train_v2.jsonl")
    parser.add_argument("--report_json", default="pqc/reports/dataset_audit_v2.json")
    parser.add_argument("--report_md", default="pqc/reports/dataset_audit_v2_100_sample.md")
    parser.add_argument("--eval_cos_thresh", type=float, default=0.85)
    parser.add_argument("--train_cos_thresh", type=float, default=0.94)
    parser.add_argument("--fallback_train_cos_thresh", type=float, default=0.965)
    parser.add_argument("--jaccard_thresh", type=float, default=0.35)
    parser.add_argument("--config_contain_thresh", type=float, default=0.60)
    parser.add_argument("--max_go_mc", type=int, default=250)
    parser.add_argument("--replay_sys_frac", type=float, default=0.35)
    parser.add_argument("--target_replay_tok_share", type=float, default=0.11)
    parser.add_argument("--max_replay_dup", type=int, default=2)
    parser.add_argument("--emb_provider", choices=["openai", "nebius"], default="openai")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    env_key, emb_url, emb_model, emb_bs, emb_workers = EMB_PROVIDERS[args.emb_provider]
    api_key = load_env_key(env_key)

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
    n_dev, n_test, n_gen = len(dev48), len(test160), len(gen100)

    combined: list[dict[str, Any]] = []
    # Put v2_topup before v1_cleaned so newer diverse prompts win greedy train-train dedup
    pqc_sorted = sorted(pqc_rows, key=lambda r: (0 if r.get("pool_origin") == "v2_topup" else 1))
    for idx, r in enumerate(pqc_sorted):
        combined.append({
            "orig_id": r["id"],
            "source": "pqc_nebius_verified",
            "pool_origin": r.get("pool_origin", "v2"),
            "category": f"pqc_{r['axis']}",
            "axis": r["axis"],
            "subtype": r.get("subtype", ""),
            "structured": bool(r.get("structured", True)),
            "compiler_verified": bool(r.get("compiler_verified", False)),
            "use_pqc_system_prompt": (idx % 7 != 0),
            "prompt": r["prompt"],
            "answer": r["answer"],
        })
    for r in replay_rows:
        combined.append({
            "orig_id": r["id"],
            "source": "self_distilled_base_replay",
            "pool_origin": "replay_clean",
            "category": r["category"],
            "axis": "general_replay",
            "subtype": r["category"],
            "structured": False,
            "compiler_verified": (r["category"] == "python_code_replay"),
            "use_pqc_system_prompt": False,
            "prompt": r["prompt"],
            "answer": r["answer"],
        })

    # Precompute Stage 1, Stage 2, and Stage 2b reference structures
    eval_norm_full = {norm_prompt(e["prompt"]): e["split"] for e in eval_all}
    eval_norm_body = {norm_prompt(strip_schema(e["prompt"])): e["split"] for e in eval_all}
    eval_ng_body = [(e["split"], e["id"], ngrams_8(strip_schema(e["prompt"]))) for e in eval_all]

    eval_cfg_sigs: list[tuple[str, str, set[str], tuple[str, ...] | None]] = []
    for sp, rs in (("dev_48", dev48), ("test_160", test160)):
        for e in rs:
            if e["axis"] in ("decision_audit", "cbom_audit"):
                cl = extract_norm_config_lines(e["prompt"])
                if cl:
                    rub = e.get("rubric") or {}
                    kex_set = tuple(rub.get("expected_kex_status", [])) if rub.get("type") == "decision_audit" else None
                    eval_cfg_sigs.append((sp, e["id"], cl, kex_set))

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
        if dropped_j:
            continue

        # Stage 2b: Config-line containment overlap on audit / CBOM prompts
        if row["axis"] in ("decision_audit", "cbom_audit"):
            tcl = extract_norm_config_lines(row["prompt"])
            if tcl:
                obj, _ = eval_pqc.extract_json_object(row["answer"])
                tkex = (obj or {}).get("kex_status")
                dropped_cfg = False
                for sp, _eid, ecl, kex_set in eval_cfg_sigs:
                    inter = tcl & ecl
                    if not inter:
                        continue
                    overlap = len(inter) / min(len(tcl), len(ecl))
                    distinctive = len(inter) >= 2 or any(
                        ("groups =" in x or "include " in x or "ssl_ecdh_curve" in x or "kexalgorithms" in x)
                        for x in inter
                    )
                    same_verdict = (kex_set is None) or (tkex is None) or (tkex in kex_set)
                    if overlap >= args.config_contain_thresh and distinctive and same_verdict:
                        drops[f"config_contain_{sp}"] += 1
                        dropped_cfg = True
                        break
                if dropped_cfg:
                    continue

        stage12_kept.append(row)

    print(
        f"After Stage 1/2/2b (exact + 8-gram<{args.jaccard_thresh} + config containment<{args.config_contain_thresh}): "
        f"{len(stage12_kept)}/{len(combined)} kept; drops={dict(drops)}",
        flush=True,
    )

    # Stage 3: True per-split embedding cosine similarity + eval-clean train-train dedup
    print(f"Fetching {emb_model} ({args.emb_provider}) embeddings for {len(stage12_kept)} train + {len(eval_all)} eval scenario bodies...", flush=True)
    tr_bodies = [strip_schema(r["prompt"]) for r in stage12_kept]
    ev_bodies = [strip_schema(e["prompt"]) for e in eval_all]
    tr_vecs = fetch_embeddings_batched(api_key, emb_url, emb_model, tr_bodies, batch_size=emb_bs, max_workers=emb_workers)
    ev_vecs = fetch_embeddings_batched(api_key, emb_url, emb_model, ev_bodies, batch_size=emb_bs, max_workers=emb_workers)
    dim = len(tr_vecs[0])
    assert dim == len(ev_vecs[0])

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        cos_bin = compile_cosine_helper(td_path)
        bin_file = td_path / "vecs.bin"
        with bin_file.open("wb") as bf:
            for vec in tr_vecs + ev_vecs:
                bf.write(struct.pack(f"{dim}f", *vec))

        def run_cos(tt_thresh: float) -> tuple[set[int], set[int], dict[str, float], list[tuple[float, float, float]]]:
            proc = subprocess.run(
                [
                    str(cos_bin),
                    str(len(stage12_kept)),
                    str(n_dev),
                    str(n_test),
                    str(n_gen),
                    str(dim),
                    str(bin_file),
                    str(args.eval_cos_thresh),
                    str(tt_thresh),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            e_drop: set[int] = set()
            t_drop: set[int] = set()
            m_pre = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}
            per_split: list[tuple[float, float, float]] = [(0.0, 0.0, 0.0)] * len(stage12_kept)
            for line in proc.stdout.splitlines():
                parts = line.split()
                if not parts:
                    continue
                if parts[0] == "E":
                    ti = int(parts[1])
                    sd, st, sg = float(parts[2]), float(parts[3]), float(parts[4])
                    per_split[ti] = (sd, st, sg)
                    m_pre["dev_48"] = max(m_pre["dev_48"], sd)
                    m_pre["test_160"] = max(m_pre["test_160"], st)
                    m_pre["general_100"] = max(m_pre["general_100"], sg)
                elif parts[0] == "V":
                    e_drop.add(int(parts[1]))
                elif parts[0] == "D":
                    t_drop.add(int(parts[1]))
            return e_drop, t_drop, m_pre, per_split

        eval_hit_drop, tt_drop_94, max_cos_pre, per_row_split_sims = run_cos(args.train_cos_thresh)
        for ti in eval_hit_drop:
            sd, st, sg = per_row_split_sims[ti]
            split_lbl = "dev_48" if sd >= st and sd >= sg else ("test_160" if st >= sg else "general_100")
            drops[f"emb_eval_{split_lbl}"] += 1

        pqc_surviving_eval = sum(
            1 for idx, r in enumerate(stage12_kept) if idx not in eval_hit_drop and r["source"] == "pqc_nebius_verified"
        )
        pqc_after_94 = sum(
            1
            for idx, r in enumerate(stage12_kept)
            if idx not in eval_hit_drop and idx not in tt_drop_94 and r["source"] == "pqc_nebius_verified"
        )
        used_tt_thresh = args.train_cos_thresh
        tt_drop = tt_drop_94
        if pqc_after_94 < 1150:
            _, tt_drop_fb, _, _ = run_cos(args.fallback_train_cos_thresh)
            pqc_after_fb = sum(
                1
                for idx, r in enumerate(stage12_kept)
                if idx not in eval_hit_drop and idx not in tt_drop_fb and r["source"] == "pqc_nebius_verified"
            )
            print(
                f"Train-train dedup @{args.train_cos_thresh} left {pqc_after_94} PQC rows (<1150); "
                f"applying fallback @{args.fallback_train_cos_thresh} -> {pqc_after_fb} PQC rows.",
                flush=True,
            )
            used_tt_thresh = args.fallback_train_cos_thresh
            tt_drop = tt_drop_fb

    max_cos_post_true = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}
    surviving_pqc: list[dict[str, Any]] = []
    surviving_replay: list[dict[str, Any]] = []

    for idx, row in enumerate(stage12_kept):
        if idx in eval_hit_drop:
            continue
        if idx in tt_drop:
            drops[f"emb_train_train_{row['source']}"] += 1
            continue
        sd, st, sg = per_row_split_sims[idx]
        max_cos_post_true["dev_48"] = max(max_cos_post_true["dev_48"], sd)
        max_cos_post_true["test_160"] = max(max_cos_post_true["test_160"], st)
        max_cos_post_true["general_100"] = max(max_cos_post_true["general_100"], sg)
        if row["source"] == "self_distilled_base_replay":
            surviving_replay.append(row)
        else:
            surviving_pqc.append(row)

    # Stage 4: Rebalance Go migration_code rows + assign replay system prompts & Option B upsampling
    rebalanced_pqc, dropped_go_rebal = stratified_go_rebalance(surviving_pqc, args.max_go_mc, args.seed)
    if dropped_go_rebal:
        drops["rebalance_go_mc_cap"] += dropped_go_rebal

    final_replay, replay_mix_stats = assign_and_upsample_replay(
        rebalanced_pqc,
        surviving_replay,
        replay_sys_frac=args.replay_sys_frac,
        target_tok_share=args.target_replay_tok_share,
        max_dup=args.max_replay_dup,
        seed=args.seed,
    )

    final_rows = rebalanced_pqc + final_replay
    rng = random.Random(args.seed)
    rng.shuffle(final_rows)

    formatted_out: list[dict[str, Any]] = []
    pqc_tok = 0
    rep_tok = 0
    pqc_count = 0
    rep_count = 0

    for idx, row in enumerate(final_rows):
        msgs = []
        if row["use_pqc_system_prompt"]:
            msgs.append({"role": "system", "content": eval_pqc.DEFAULT_SYSTEM_PROMPT})
        msgs.append({"role": "user", "content": row["prompt"]})
        msgs.append({"role": "assistant", "content": row["answer"]})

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
            "subtype": row.get("subtype", ""),
            "compiler_verified": row["compiler_verified"],
            "messages": msgs,
        })

    # Stage 5: Hard post-build hygiene & leakage assertions
    transfer_hits = sum(1 for r in formatted_out if any(TRANSFER_RE.search(m["content"]) for m in r["messages"]))
    ref_sheet_hits = sum(
        1 for r in formatted_out if any(prepare_sft_v2_pools.REF_SHEET_RE.search(m["content"]) for m in r["messages"])
    )
    sntrup_draft_hits = sum(
        1
        for r in formatted_out
        if prepare_sft_v2_pools.has_sntrup_mislabel(next(m["content"] for m in r["messages"] if m["role"] == "assistant"))
    )
    replay_tag_hits = sum(
        1
        for r in formatted_out
        if prepare_sft_v2_pools.REPLAY_TAG_RE.search(next(m["content"] for m in r["messages"] if m["role"] == "user"))
    )
    hallucination_hits = sum(
        1 for r in formatted_out if eval_pqc.find_hallucinations("\n".join(m["content"] for m in r["messages"]))
    )
    structured_fenced_json_hits = 0
    for r in formatted_out:
        if r["axis"] in ("decision_audit", "cbom_audit", "adversarial_triage"):
            user_txt = next(m["content"] for m in r["messages"] if m["role"] == "user")
            asst_txt = next(m["content"] for m in r["messages"] if m["role"] == "assistant")
            if "Return ONLY a single JSON object" in user_txt and "```" in asst_txt:
                structured_fenced_json_hits += 1

    assert transfer_hits == 0, f"transfer_hits={transfer_hits}"
    assert ref_sheet_hits == 0, f"ref_sheet_hits={ref_sheet_hits}"
    assert sntrup_draft_hits == 0, f"sntrup_draft_hits={sntrup_draft_hits}"
    assert replay_tag_hits == 0, f"replay_tag_hits={replay_tag_hits}"
    assert hallucination_hits == 0, f"hallucination_hits={hallucination_hits}"
    assert structured_fenced_json_hits == 0, f"structured_fenced_json_hits={structured_fenced_json_hits}"
    assert all(v < args.eval_cos_thresh for v in max_cos_post_true.values()), f"Cosine violation: {max_cos_post_true}"

    out_path = REPO / args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in formatted_out:
            f.write(json.dumps(row) + "\n")

    n_tot = len(formatted_out)
    tot_tok = pqc_tok + rep_tok
    out_sha = hashlib.sha256(out_path.read_bytes()).hexdigest()

    mc_rows = [r for r in formatted_out if r["axis"] == "migration_code"]
    mc_sub_counts = Counter(r["subtype"] for r in mc_rows)
    mc_go = sum(v for k, v in mc_sub_counts.items() if k.startswith("go_"))
    mc_openssl = sum(v for k, v in mc_sub_counts.items() if k.startswith("openssl_"))
    mc_openssh = sum(v for k, v in mc_sub_counts.items() if k.startswith("openssh_"))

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
            "migration_code_family_mix": {
                "total": len(mc_rows),
                "go": mc_go,
                "openssl": mc_openssl,
                "openssh": mc_openssh,
                "by_subtype": dict(mc_sub_counts),
            },
            "compiler_verified_count": sum(1 for r in formatted_out if r["compiler_verified"]),
            "pqc_with_default_system_prompt": sum(
                1 for r in formatted_out if r["source"] != "self_distilled_base_replay" and r["messages"][0]["role"] == "system"
            ),
            "pqc_without_system_prompt": sum(
                1 for r in formatted_out if r["source"] != "self_distilled_base_replay" and r["messages"][0]["role"] == "user"
            ),
            "replay_mix_details": replay_mix_stats,
        },
        "assistant_token_estimates": {
            "pqc_assistant_tokens": pqc_tok,
            "replay_assistant_tokens": rep_tok,
            "total_assistant_tokens": tot_tok,
            "replay_assistant_token_share": round(rep_tok / max(tot_tok, 1), 4),
        },
        "dedup_and_leakage": {
            "dedup_scope": "scenario_body_and_normalized_config_lines",
            "thresholds": {
                "jaccard_8gram": args.jaccard_thresh,
                "config_containment": args.config_contain_thresh,
                "embedding_eval_cosine": args.eval_cos_thresh,
                "embedding_train_train_cosine_used": used_tt_thresh,
                "pqc_surviving_eval_only": pqc_surviving_eval,
                "pqc_surviving_tt_0_94": pqc_after_94,
            },
            "embedding_model": emb_model,
            "embedding_provider": args.emb_provider,
            "drops_by_reason": dict(drops),
            "max_8gram_jaccard_against_eval": {k: round(v, 4) for k, v in max_jac_by_split.items()},
            "true_max_cosine_post_filter": {k: round(v, 4) for k, v in max_cos_post_true.items()},
            "hygiene_assertions": {
                "transfer_format_occurrences": transfer_hits,
                "reference_sheet_phrase_hits": ref_sheet_hits,
                "sntrup761_draft_mislabels": sntrup_draft_hits,
                "synthetic_replay_tags": replay_tag_hits,
                "hallucinated_identifiers": hallucination_hits,
                "structured_fenced_json_hits": structured_fenced_json_hits,
            },
        },
    }

    rjson = REPO / args.report_json
    rjson.parent.mkdir(parents=True, exist_ok=True)
    rjson.write_text(json.dumps(audit_summary, indent=2) + "\n", encoding="utf-8")

    # Build stratified 100-row inspection report
    rng_s = random.Random(args.seed + 99)
    by_ax: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in formatted_out:
        by_ax[r["axis"]].append(r)

    sampled: list[dict[str, Any]] = []
    for _ax, rows_ax in sorted(by_ax.items()):
        q = max(1, round(100 * len(rows_ax) / max(n_tot, 1)))
        pool = list(rows_ax)
        rng_s.shuffle(pool)
        sampled.extend(pool[:q])
    sampled = sampled[:100]
    used_ids = {x["id"] for x in sampled}
    if len(sampled) < 100:
        rem = [x for x in formatted_out if x["id"] not in used_ids]
        rng_s.shuffle(rem)
        sampled.extend(rem[: 100 - len(sampled)])

    lines = [
        "# PQC SFT Dataset v2 — 100-Row Stratified Audit Sample\n",
        f"- **Final rows:** {n_tot} (`pqc={pqc_count}`, `replay={rep_count}`, replay share=`{audit_summary['final_counts']['replay_row_share']:.1%}` rows / `{audit_summary['assistant_token_estimates']['replay_assistant_token_share']:.1%}` assistant tokens)",
        f"- **Migration code mix:** `total={len(mc_rows)}` (`go={mc_go}`, `openssl={mc_openssl}`, `openssh={mc_openssh}`)",
        f"- **True max embedding cosine (`{emb_model}`) vs eval after filter:** `dev_48={max_cos_post_true['dev_48']:.4f}`, `test_160={max_cos_post_true['test_160']:.4f}`, `general_100={max_cos_post_true['general_100']:.4f}`",
        f"- **All hygiene checks 0 hits:** transfer={transfer_hits}, ref_sheet={ref_sheet_hits}, sntrup_draft={sntrup_draft_hits}, tags={replay_tag_hits}, hallucinations={hallucination_hits}, fenced_json={structured_fenced_json_hits}",
        f"- **Drops:** `{json.dumps(dict(drops))}`\n",
        "## Stratified 100-Row Sample\n",
    ]
    for k, r in enumerate(sampled, 1):
        user_msg = next(m["content"] for m in r["messages"] if m["role"] == "user")
        asst_msg = next(m["content"] for m in r["messages"] if m["role"] == "assistant")
        u_prev = re.sub(r"\s+", " ", user_msg)[:140]
        a_prev = re.sub(r"\s+", " ", asst_msg)[:180]
        lines.append(
            f"{k}. **`{r['id']}`** (`{r['axis']}`, sub=`{r['subtype']}`, sys=`{r['messages'][0]['role'] == 'system'}`, compiler_verified=`{r['compiler_verified']}`)\n"
            f"   - **User:** {u_prev}...\n"
            f"   - **Assistant:** {a_prev}..."
        )

    rmd = REPO / args.report_md
    rmd.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n=== DATASET AUDIT V2 ===")
    print(json.dumps(audit_summary, indent=2))
    print(f"Wrote {out_path}, {rjson}, {rmd}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
