#!/usr/bin/env python3
"""Audit pqc/data/confirm_40.jsonl prompts + normalized gold code solutions
against sft_train_v2.jsonl and dpo_train_v1.jsonl BEFORE running any model inference.

Checks (pure Python + OpenAI text-embedding-3-large API, zero local compilers):
1. Scenario family uniqueness vs dev_48.jsonl and test_160.jsonl.
2. Prompt overlap (8-gram Jaccard < 0.35 and difflib SequenceMatcher < 0.80).
3. Normalized config-line containment against SFT & DPO training sets.
4. Normalized code/CLI token containment & Jaccard for migration_code gold answers
   against ALL code fences across sft_train_v2.jsonl and dpo_train_v1.jsonl.
5. OpenAI text-embedding-3-large cosine < 0.85 across confirm_40 prompts vs SFT & DPO.
"""

from __future__ import annotations

import difflib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_dataset  # noqa: E402
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
CONFIRM_PATH = REPO / "pqc" / "data" / "confirm_40.jsonl"
CONFIRM_GOLD_PATH = REPO / "pqc" / ".cache" / "confirm_40_gold.jsonl"
SFT_PATH = REPO / "pqc" / ".cache" / "sft_final" / "sft_train_v2.jsonl"
DPO_PATH = REPO / "pqc" / ".cache" / "dpo" / "dpo_train_v1.jsonl"
DEV_48_PATH = REPO / "pqc" / "data" / "dev_48.jsonl"
TEST_160_PATH = REPO / "pqc" / "data" / "test_160.jsonl"
OUT_REPORT = REPO / "pqc" / "reports" / "confirm_40_leakage_audit.json"

EMBED_URL = "https://api.openai.com/v1/embeddings"
EMBED_MODEL = "text-embedding-3-large"

GO_KEYWORDS = {
    "package", "import", "func", "return", "if", "else", "for", "switch", "case", "default",
    "var", "const", "type", "struct", "interface", "nil", "true", "false", "err", "error",
    "byte", "bool", "string", "int", "len", "bytes", "tls", "mlkem", "x509", "fmt", "subtle",
}
KNOWN_API_TOKENS = {
    "mlkem", "generatekey768", "generatekey1024", "newdecapsulationkey768", "newdecapsulationkey1024",
    "newencapsulationkey768", "newencapsulationkey1024", "encapsulationkey", "encapsulate", "decapsulate",
    "bytes", "equal", "constanttimecompare", "config", "versiontls13", "versiontls12",
    "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "curvep256", "curvep384", "x25519",
    "curvepreferences", "minversion", "servername", "rootcas", "certpool", "connectionstate", "curveid",
    "openssl", "genpkey", "algorithm", "pkey", "pkeyutl", "req", "x509", "pubout", "encap", "decap",
    "sign", "verify", "rawin", "sigfile", "secret", "pubkey", "noout", "cmp", "groups", "minprotocol",
    "evp_md_ctx_new", "evp_md_ctx_free", "evp_digestsigninit_ex", "evp_digestsign",
    "evp_pkey_ctx_new_from_pkey", "evp_pkey_ctx_new", "evp_pkey_ctx_free",
    "evp_pkey_encapsulate_init", "evp_pkey_encapsulate", "evp_pkey_decapsulate_init", "evp_pkey_decapsulate",
    "ml", "dsa", "kem", "slh", "shake", "sha2", "44", "65", "87", "768", "1024", "128s", "128f",
}


def extract_fenced_blocks(text: str) -> list[str]:
    return [b.strip() for b in re.findall(r"```[A-Za-z0-9_+-]*\s*\n(.*?)```", text, flags=re.DOTALL) if b.strip()]


def normalize_code_tokens(code: str) -> list[str]:
    """Normalize comments, whitespace, filenames, and user-defined identifiers for structural matching."""
    cleaned = re.sub(r"//[^\n]*", " ", code)
    cleaned = re.sub(r"#[^\n]*", " ", cleaned)
    cleaned = re.sub(r"/\*.*?\*/", " ", cleaned, flags=re.DOTALL)
    # Normalize quoted strings unless they look like standard PQC/TLS names
    def repl_str(m: re.Match[str]) -> str:
        inner = m.group(1)
        if any(k in inner.lower() for k in ("ml-kem", "ml-dsa", "slh-dsa", "tls", "crypto", "x25519")):
            return f" {inner} "
        return " <STR> "
    cleaned = re.sub(r'"([^"]*)"', repl_str, cleaned)
    cleaned = re.sub(r"'([^']*)'", repl_str, cleaned)
    raw_toks = re.findall(r"[A-Za-z_][A-Za-z0-9_-]*|\d+|[{}()\[\].,:;=&!*]+", cleaned)
    out: list[str] = []
    var_map: dict[str, str] = {}
    for tok in raw_toks:
        low = tok.lower()
        if low in GO_KEYWORDS or low in KNOWN_API_TOKENS or not re.match(r"^[A-Za-z_]", tok):
            out.append(low)
        elif re.match(r"^.*\.(pem|pub|crt|key|ct|sig|bin|json|tar|gz)$", low):
            out.append("<file>")
        else:
            if low not in var_map:
                var_map[low] = f"v{len(var_map)}"
            out.append(var_map[low])
    return out


def lcs_similarity(a: list[str], b: list[str]) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio() if a and b else 0.0


def dot_norm(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v))
    return [x / n for x in v] if n > 0 else v


def main() -> int:
    confirm_items = eval_pqc.load_jsonl(CONFIRM_PATH)
    confirm_gold = {r["id"]: r["output"] for r in eval_pqc.load_jsonl(CONFIRM_GOLD_PATH)}
    sft_rows = eval_pqc.load_jsonl(SFT_PATH)
    dpo_rows = eval_pqc.load_jsonl(DPO_PATH)
    dev_fams = {x["scenario_family"] for x in eval_pqc.load_jsonl(DEV_48_PATH)}
    test_fams = {x["scenario_family"] for x in eval_pqc.load_jsonl(TEST_160_PATH)}

    # 1. Family uniqueness
    c_fams = {x["scenario_family"] for x in confirm_items}
    assert len(c_fams) == len(confirm_items)
    assert not (c_fams & dev_fams)
    assert not (c_fams & test_fams)

    # Gather training prompts & code snippets (PQC SFT + DPO)
    train_prompt_records: list[tuple[str, str, str]] = []  # (id, split, body)
    train_code_blocks: list[tuple[str, list[str]]] = []
    for r in sft_rows:
        msgs = r["messages"]
        u = next((m["content"] for m in msgs if m["role"] == "user"), "")
        a = next((m["content"] for m in msgs if m["role"] == "assistant"), "")
        train_prompt_records.append((r["id"], f"sft:{r.get('axis', 'unknown')}", audit_dataset.strip_schema(u)))
        for b in extract_fenced_blocks(a):
            toks = normalize_code_tokens(b)
            if len(toks) >= 8:
                train_code_blocks.append((f"sft:{r['id']}", toks))
    for i, r in enumerate(dpo_rows):
        u = r["prompt"] if isinstance(r.get("prompt"), str) else next((m["content"] for m in r["prompt"] if m["role"] == "user"), "")
        c = r["chosen"] if isinstance(r.get("chosen"), str) else next((m["content"] for m in r["chosen"] if m["role"] == "assistant"), "")
        train_prompt_records.append((r.get("id", f"dpo_{i}"), f"dpo:{r.get('axis', 'unknown')}", audit_dataset.strip_schema(u)))
        for b in extract_fenced_blocks(c):
            toks = normalize_code_tokens(b)
            if len(toks) >= 8:
                train_code_blocks.append((f"dpo:{r.get('id', i)}", toks))

    # 2. Prompt 8-gram Jaccard, difflib ratio, and config-line containment
    max_jacc = {"item": "", "train": "", "val": 0.0}
    max_seq = {"item": "", "train": "", "val": 0.0}
    max_cfg = {"item": "", "train": "", "val": 0.0}
    prompt_violations: list[dict[str, Any]] = []

    train_ngrams = [(tid, audit_dataset.ngrams_8(body)) for tid, _, body in train_prompt_records]
    train_cfgs = [(tid, audit_dataset.extract_norm_config_lines(body)) for tid, _, body in train_prompt_records]
    train_norms = [(tid, audit_dataset.norm_prompt(body)) for tid, _, body in train_prompt_records]

    confirm_bodies: list[str] = []
    for item in confirm_items:
        body = audit_dataset.strip_schema(item["prompt"])
        confirm_bodies.append(body)
        c_ng = audit_dataset.ngrams_8(body)
        c_cfg = audit_dataset.extract_norm_config_lines(body)
        c_norm = audit_dataset.norm_prompt(body)

        best_j = (0.0, "")
        for tid, ng in train_ngrams:
            val = audit_dataset.jaccard(c_ng, ng)
            if val > best_j[0]:
                best_j = (val, tid)
        if best_j[0] > max_jacc["val"]:
            max_jacc = {"item": item["id"], "train": best_j[1], "val": round(best_j[0], 4)}

        best_c = (0.0, "")
        if len(c_cfg) >= 2:
            for tid, tcfg in train_cfgs:
                if len(tcfg) < 2:
                    continue
                inter = len(c_cfg & tcfg)
                if inter:
                    cont = max(inter / len(c_cfg), inter / len(tcfg))
                    if cont > best_c[0]:
                        best_c = (cont, tid)
        if best_c[0] > max_cfg["val"]:
            max_cfg = {"item": item["id"], "train": best_c[1], "val": round(best_c[0], 4)}

        # Quick length-filtered difflib ratio
        best_s = (0.0, "")
        lc = len(c_norm)
        for tid, tnorm in train_norms:
            lt = len(tnorm)
            if min(lc, lt) / max(lc, lt, 1) < 0.55:
                continue
            r_val = difflib.SequenceMatcher(None, c_norm, tnorm).quick_ratio()
            if r_val >= 0.65:
                r_exact = difflib.SequenceMatcher(None, c_norm, tnorm).ratio()
                if r_exact > best_s[0]:
                    best_s = (r_exact, tid)
        if best_s[0] > max_seq["val"]:
            max_seq = {"item": item["id"], "train": best_s[1], "val": round(best_s[0], 4)}

        if best_j[0] >= 0.35 or best_c[0] >= 0.60 or best_s[0] >= 0.80:
            prompt_violations.append({
                "id": item["id"],
                "jaccard8": best_j,
                "config_contain": best_c,
                "seq_ratio": best_s,
            })

    # 3. Migration code normalized token comparison (gold solutions vs train code blocks)
    exact_norm_code_matches: list[dict[str, Any]] = []
    per_mc_code_audit: list[dict[str, Any]] = []
    for item in confirm_items:
        if item["axis"] != "migration_code":
            continue
        blocks = extract_fenced_blocks(confirm_gold[item["id"]])
        c_toks = [tok for b in blocks for tok in normalize_code_tokens(b)]
        best_sim = (0.0, "")
        for tid, t_toks in train_code_blocks:
            if c_toks == t_toks:
                exact_norm_code_matches.append({"item": item["id"], "train": tid, "tokens": len(c_toks)})
            sim = lcs_similarity(c_toks, t_toks)
            if sim > best_sim[0]:
                best_sim = (sim, tid)
        per_mc_code_audit.append({
            "id": item["id"],
            "norm_token_len": len(c_toks),
            "max_norm_lcs_sim": round(best_sim[0], 4),
            "nearest_train": best_sim[1],
        })

    # 4. OpenAI text-embedding-3-large cosine similarity across all confirm_40 prompts vs SFT & DPO prompts
    openai_key = audit_dataset.load_env_key("OPENAI_API_KEY")
    all_texts = confirm_bodies + [b for _, _, b in train_prompt_records]
    print(f"Fetching OpenAI {EMBED_MODEL} embeddings for {len(confirm_bodies)} confirm + {len(train_prompt_records)} train prompts...", flush=True)
    raw_vecs = audit_dataset.fetch_embeddings_batched(openai_key, EMBED_URL, EMBED_MODEL, all_texts, batch_size=128, max_workers=4)
    norm_vecs = [dot_norm(v) for v in raw_vecs]
    c_vecs = norm_vecs[: len(confirm_bodies)]
    t_vecs = norm_vecs[len(confirm_bodies) :]

    per_item_emb: list[dict[str, Any]] = []
    emb_violations: list[dict[str, Any]] = []
    max_cos = {"item": "", "train": "", "cosine": 0.0}
    for idx, c_vec in enumerate(c_vecs):
        item_id = confirm_items[idx]["id"]
        best_cos = (-1.0, "", "")
        for j, t_vec in enumerate(t_vecs):
            cos = sum(a * b for a, b in zip(c_vec, t_vec))
            if cos > best_cos[0]:
                best_cos = (cos, train_prompt_records[j][0], train_prompt_records[j][1])
        rec = {
            "id": item_id,
            "axis": confirm_items[idx]["axis"],
            "max_cosine": round(best_cos[0], 4),
            "nearest_train_id": best_cos[1],
            "nearest_train_split": best_cos[2],
        }
        per_item_emb.append(rec)
        if best_cos[0] > max_cos["cosine"]:
            max_cos = {"item": item_id, "train": f"{best_cos[1]} ({best_cos[2]})", "cosine": round(best_cos[0], 4)}
        if best_cos[0] >= 0.85:
            emb_violations.append(rec)

    report = {
        "confirm_jsonl": str(CONFIRM_PATH.relative_to(REPO)),
        "n_confirm_items": len(confirm_items),
        "n_train_prompts_checked": len(train_prompt_records),
        "n_train_code_blocks_checked": len(train_code_blocks),
        "scenario_family_overlap_dev48_test160": 0,
        "max_8gram_jaccard": max_jacc,
        "max_prompt_seq_ratio": max_seq,
        "max_config_containment": max_cfg,
        "max_embedding_cosine": max_cos,
        "exact_normalized_code_matches": exact_norm_code_matches,
        "prompt_violations": prompt_violations,
        "embedding_violations_ge_0_85": emb_violations,
        "migration_code_normalized_audit": per_mc_code_audit,
        "top5_highest_cosine_items": sorted(per_item_emb, key=lambda x: -x["max_cosine"])[:5],
    }
    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "max_8gram_jaccard": max_jacc,
        "max_prompt_seq_ratio": max_seq,
        "max_config_containment": max_cfg,
        "max_embedding_cosine": max_cos,
        "exact_normalized_code_matches": len(exact_norm_code_matches),
        "prompt_violations": len(prompt_violations),
        "embedding_violations_ge_0_85": len(emb_violations),
        "max_mc_norm_lcs": max(per_mc_code_audit, key=lambda x: x["max_norm_lcs_sim"]),
    }, indent=2))

    assert not prompt_violations, f"Prompt leakage violations: {prompt_violations}"
    assert not exact_norm_code_matches, f"Normalized code duplicates found: {exact_norm_code_matches}"
    assert not emb_violations, f"Embedding violations >= 0.85: {emb_violations}"
    print("CONFIRM_40_AUDIT_CLEAN")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
