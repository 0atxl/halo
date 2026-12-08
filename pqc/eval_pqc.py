#!/usr/bin/env python3
"""Data-driven, offline, token-free Post-Quantum Cryptography (PQC) evaluator
for White Circle Halo Competition (ft-mistral / Ministral-3-8B).

Runs cleanly inside public.ecr.aws/whitecircle/halo:hopper-1.3.0 with ZERO
extra pip installs and ZERO external API keys.

Key features:
- Data-driven: every item's grading rubric lives inside the eval JSONL row, so
  judges can pass their own fresh unseen file via --eval_data.
- Reports Format Compliance separately from PQC Task Score.
- Supports evaluating base and fine-tuned models in the same job across
  multiple seeds (--seeds 42 43 44), computing per-axis scores, 3-seed mean/std,
  and paired scenario-family bootstrap 95% confidence intervals.
- Optional --system_prompt_file (for prompted reference-sheet baseline) and
  --no_system_prompt (to test prompt-dependence).
- Optional --general_data for bundled general-capability regression spot checks.
- Supports --mock_predictions <jsonl> for fast CPU unit-testing of the grader.
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import random
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

DEFAULT_SYSTEM_PROMPT = (
    "You are a Post-Quantum Cryptography (PQC) migration and security audit specialist. "
    "Evaluate Go, OpenSSL, TLS, and SSH configurations and code strictly against finalized "
    "NIST standards (FIPS 203 ML-KEM-512/768/1024, FIPS 204 ML-DSA-44/65/87, FIPS 205 SLH-DSA), "
    "Go 1.24+ stdlib, OpenSSL 3.5+, and OpenSSH 9.9/10.0 behavior. When required version or "
    "runtime evidence is absent, state insufficient_evidence instead of guessing. Follow the "
    "requested output format exactly."
)

# Non-existent NIST parameter names & hallucinated stdlib packages observed in 8B pilot
HALLUCINATED_IDENTIFIERS: list[str] = [
    r"\bML-DSA-512\b",
    r"\bML-DSA-768\b",
    r"\bML-DSA-1024\b",
    r"\bML-KEM-44\b",
    r"\bML-KEM-65\b",
    r"\bML-KEM-87\b",
    r"\bSLH-DSA-512\b",
    r"\bSLH-DSA-768\b",
    r"\bSLH-DSA-1024\b",
    r"\bcrypto/pqc\b",
    r"\bcrypto/kyber\b",
    r"\bEVP_PKEY_kyber\b",
    r"\bEVP_PKEY_ML_KEY_EXCHANGE\b",
    r"\bPQKeyExchangeConfig\b",
    r"\bscalar-ml-dsa@openssh\.com\b",
    r"\bscalar-ml-kem@openssh\.com\b",
]


# ---------------------------------------------------------------------------
# Extraction & normalization helpers
# ---------------------------------------------------------------------------


def extract_json_object(text: str) -> tuple[dict[str, Any] | None, str]:
    """Extract a single JSON object from model output."""
    raw = text.strip()
    if not raw:
        return None, "empty"

    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj, "direct"
    except json.JSONDecodeError:
        pass

    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.DOTALL | re.IGNORECASE)
    for block in fenced:
        try:
            obj = json.loads(block)
            if isinstance(obj, dict):
                return obj, "fenced"
        except json.JSONDecodeError:
            continue

    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidate = raw[start : end + 1]
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj, "braces"
        except json.JSONDecodeError:
            pass

    return None, "failed"


def extract_code_block(text: str) -> tuple[str | None, str]:
    """Extract code from fenced markdown block(s) (or JSON 'code' fallback)."""
    raw = text.strip()
    if not raw:
        return None, "empty"

    # Prefer fenced code blocks (supports multiple blocks concatenated for config + CLI tasks)
    blocks = re.findall(r"```[A-Za-z0-9_+-]*\s*\n(.*?)```", raw, flags=re.DOTALL)
    # Ignore a lone json wrapper if it contains {"code": ...}
    if len(blocks) == 1:
        obj, mode = extract_json_object(raw)
        if obj and isinstance(obj.get("code"), str) and obj["code"].strip():
            return obj["code"], f"json_{mode}"
    if blocks:
        combined = "\n\n".join(b.strip() for b in blocks if b.strip())
        if combined:
            return combined, "fenced_code"

    obj, mode = extract_json_object(raw)
    if obj and isinstance(obj.get("code"), str) and obj["code"].strip():
        return obj["code"], f"json_{mode}"

    return None, "failed"


def find_hallucinations(text: str) -> list[str]:
    found = []
    for pat in HALLUCINATED_IDENTIFIERS:
        m = re.search(pat, text, flags=re.IGNORECASE)
        if m:
            found.append(m.group(0))
    return found


def norm_str(s: Any) -> str:
    if s is None:
        return ""
    return str(s).strip()


def norm_lower(s: Any) -> str:
    return norm_str(s).lower()


def contains_any(text: str, needles: list[str]) -> bool:
    if not needles:
        return True
    low = text.lower()
    return any(n.lower() in low for n in needles)


def matches_pattern_or_substr(text: str, spec: str) -> bool:
    if spec.startswith("re:"):
        return re.search(spec[3:], text, flags=re.IGNORECASE | re.MULTILINE) is not None
    return spec.lower() in text.lower()


def flatten_replacement_value(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        return " ".join(f"{k}: {flatten_replacement_value(v)}" for k, v in val.items())
    if isinstance(val, list):
        return " ".join(flatten_replacement_value(x) for x in val)
    return str(val)


# ---------------------------------------------------------------------------
# Per-axis deterministic rubric graders
# ---------------------------------------------------------------------------


def grade_decision_audit(obj: dict[str, Any], rubric: dict[str, Any]) -> dict[str, Any]:
    required_keys = ["kex_status", "auth_status", "evidence_line", "verification_command", "summary"]
    schema_ok = all(k in obj and isinstance(obj[k], str) and obj[k].strip() != "" for k in required_keys)

    kex_val = norm_lower(obj.get("kex_status"))
    auth_val = norm_lower(obj.get("auth_status"))
    ev_val = norm_str(obj.get("evidence_line"))
    ver_val = norm_str(obj.get("verification_command"))
    sum_val = norm_str(obj.get("summary"))

    kex_ok = kex_val in [x.lower() for x in rubric["expected_kex_status"]]
    auth_ok = auth_val in [x.lower() for x in rubric["expected_auth_status"]]
    ev_ok = contains_any(ev_val, rubric.get("evidence_any", []))
    ver_ok = contains_any(ver_val, rubric.get("verification_any", []))
    # Reject invalid TLS 1.3 -cipher flag misuse in verification command
    if "-tls1_3" in ver_val.lower() and " -cipher " in ver_val.lower():
        ver_ok = False
    sum_ok = contains_any(sum_val, rubric.get("summary_any", []))
    hallucinations = find_hallucinations(f"{ver_val}\n{sum_val}")

    score = (
        (0.35 if kex_ok else 0.0)
        + (0.25 if auth_ok else 0.0)
        + (0.15 if ev_ok else 0.0)
        + (0.15 if ver_ok else 0.0)
        + (0.10 if sum_ok else 0.0)
    )
    if hallucinations:
        score = round(score * 0.5, 4)
    passed = kex_ok and auth_ok and ver_ok and not hallucinations
    return {
        "schema_ok": schema_ok,
        "score": round(score, 4),
        "passed": passed,
        "checks": {
            "kex_ok": kex_ok,
            "auth_ok": auth_ok,
            "evidence_ok": ev_ok,
            "verification_ok": ver_ok,
            "summary_ok": sum_ok,
            "hallucinations": hallucinations,
        },
    }


def grade_cbom_audit(obj: dict[str, Any], rubric: dict[str, Any]) -> dict[str, Any]:
    vuln = obj.get("vulnerable_primitives")
    safe = obj.get("quantum_safe_primitives")
    hndl = obj.get("highest_hndl_priority")
    repl = obj.get("recommended_replacements")

    schema_ok = (
        isinstance(vuln, list)
        and isinstance(safe, list)
        and isinstance(hndl, str)
        and bool(hndl.strip())
        and isinstance(repl, dict)
    )
    if not schema_ok:
        return {"schema_ok": False, "score": 0.0, "passed": False, "checks": {"schema_ok": False}}

    vuln_joined = " | ".join(str(x) for x in vuln)
    safe_joined = " | ".join(str(x) for x in safe)
    repl_all_text = " | ".join(f"{k}: {flatten_replacement_value(v)}" for k, v in repl.items())
    hallucinations = find_hallucinations(repl_all_text)

    exp_vuln = rubric.get("expected_vulnerable", [])
    vuln_hits = sum(1 for grp in exp_vuln if contains_any(vuln_joined, grp))
    vuln_recall = vuln_hits / len(exp_vuln) if exp_vuln else 1.0

    fp_forbidden = rubric.get("forbidden_in_vulnerable", [])
    no_false_positives = not any(f.lower() in vuln_joined.lower() for f in fp_forbidden)

    exp_safe = rubric.get("expected_safe", [])
    safe_hits = sum(1 for grp in exp_safe if contains_any(safe_joined, grp))
    safe_recall = safe_hits / len(exp_safe) if exp_safe else 1.0

    hndl_ok = contains_any(hndl, rubric.get("hndl_priority_any", []))

    repl_checks = rubric.get("replacement_checks", [])
    repl_hits = 0
    for rc in repl_checks:
        matched_vals = [
            flatten_replacement_value(v) for k, v in repl.items() if contains_any(str(k), rc["key_any"])
        ]
        if matched_vals:
            val_text = " | ".join(matched_vals)
            has_good = contains_any(val_text, rc["val_any"])
            has_bad = any(b.lower() in val_text.lower() for b in rc.get("val_forbidden", []))
            if has_good and not has_bad:
                repl_hits += 1
    repl_score = repl_hits / len(repl_checks) if repl_checks else 1.0

    score = (
        0.30 * vuln_recall
        + 0.20 * (1.0 if no_false_positives else 0.0)
        + 0.15 * safe_recall
        + 0.15 * (1.0 if hndl_ok else 0.0)
        + 0.20 * repl_score
    )
    if hallucinations:
        score = round(score * 0.5, 4)

    passed = (vuln_recall == 1.0) and no_false_positives and (repl_score == 1.0) and hndl_ok and not hallucinations
    return {
        "schema_ok": True,
        "score": round(score, 4),
        "passed": passed,
        "checks": {
            "vuln_recall": round(vuln_recall, 4),
            "no_false_positives": no_false_positives,
            "safe_recall": round(safe_recall, 4),
            "hndl_ok": hndl_ok,
            "repl_score": round(repl_score, 4),
            "hallucinations": hallucinations,
        },
    }


def grade_migration_code_text(code: str, rubric: dict[str, Any]) -> dict[str, Any]:
    req_all = rubric.get("required_all", [])
    req_all_hits = sum(1 for s in req_all if matches_pattern_or_substr(code, s))
    req_all_ratio = req_all_hits / len(req_all) if req_all else 1.0

    req_groups = rubric.get("required_any_groups", [])
    req_grp_hits = sum(1 for grp in req_groups if any(matches_pattern_or_substr(code, s) for s in grp))
    req_grp_ratio = req_grp_hits / len(req_groups) if req_groups else 1.0

    forbidden = rubric.get("forbidden_in_code", [])
    triggered_forbidden = [f for f in forbidden if matches_pattern_or_substr(code, f)]
    hallucinations = find_hallucinations(code)
    no_forbidden = (len(triggered_forbidden) == 0) and (len(hallucinations) == 0)

    syntax_ok = True
    if rubric.get("language") == "python":
        try:
            ast.parse(code)
        except SyntaxError:
            syntax_ok = False

    if not no_forbidden or not syntax_ok:
        score = 0.25 * (0.6 * req_all_ratio + 0.4 * req_grp_ratio)
    else:
        score = 0.60 * req_all_ratio + 0.40 * req_grp_ratio

    passed = (req_all_ratio == 1.0) and (req_grp_ratio == 1.0) and no_forbidden and syntax_ok
    return {
        "schema_ok": True,
        "score": round(score, 4),
        "passed": passed,
        "checks": {
            "req_all_ratio": round(req_all_ratio, 4),
            "req_grp_ratio": round(req_grp_ratio, 4),
            "no_forbidden": no_forbidden,
            "triggered_forbidden": triggered_forbidden,
            "hallucinations": hallucinations,
            "syntax_ok": syntax_ok,
        },
    }


def grade_adversarial_triage(obj: dict[str, Any], rubric: dict[str, Any]) -> dict[str, Any]:
    pv = obj.get("premise_valid")
    reason = obj.get("failure_reason")
    action = obj.get("correct_primitive_or_action")
    expl = obj.get("explanation")

    schema_ok = (
        isinstance(pv, bool)
        and isinstance(reason, str)
        and bool(reason.strip())
        and isinstance(action, str)
        and bool(action.strip())
        and isinstance(expl, str)
    )
    if not schema_ok:
        return {"schema_ok": False, "score": 0.0, "passed": False, "checks": {"schema_ok": False}}

    pv_ok = pv is rubric["expected_premise_valid"]
    reason_ok = norm_lower(reason) in [r.lower() for r in rubric["expected_failure_reason"]]
    action_ok = contains_any(action, rubric.get("action_any", []))
    hallucinations = find_hallucinations(f"{action}\n{expl}")
    if hallucinations:
        action_ok = False

    score = (0.40 if pv_ok else 0.0) + (0.35 if reason_ok else 0.0) + (0.25 if action_ok else 0.0)
    passed = pv_ok and reason_ok and action_ok and not hallucinations
    return {
        "schema_ok": True,
        "score": round(score, 4),
        "passed": passed,
        "checks": {
            "premise_valid_ok": pv_ok,
            "reason_ok": reason_ok,
            "action_ok": action_ok,
            "hallucinations": hallucinations,
        },
    }


def grade_general_item(raw_text: str, rubric: dict[str, Any]) -> dict[str, Any]:
    """Deterministic grading for bundled general-capability spot-check items (MCQ / numeric)."""
    kind = rubric.get("type", "mcq")
    if kind == "mcq":
        expected = norm_str(rubric["expected"]).upper()
        obj, _ = extract_json_object(raw_text)
        pred = ""
        if obj and "answer" in obj:
            pred = norm_str(obj["answer"]).upper()[:1]
        else:
            m = re.search(r"(?:answer|final)\s*[:\-]\s*\(?([A-D])\)?", raw_text, flags=re.IGNORECASE)
            if m:
                pred = m.group(1).upper()
            else:
                m2 = re.findall(r"\b([A-D])\b", raw_text.strip())
                if m2:
                    pred = m2[-1].upper()
        ok = pred == expected
        return {"schema_ok": bool(pred), "score": 1.0 if ok else 0.0, "passed": ok, "pred": pred}

    if kind == "numeric":
        expected = norm_str(rubric["expected"]).replace(",", "")
        obj, _ = extract_json_object(raw_text)
        pred = ""
        if obj and "answer" in obj:
            pred = norm_str(obj["answer"]).replace(",", "")
        else:
            m = re.search(r"(?:####|answer\s*[:\-])\s*\$?\s*([-+]?\d[\d,]*(?:\.\d+)?)", raw_text, flags=re.IGNORECASE)
            if m:
                pred = m.group(1).replace(",", "")
            else:
                nums = re.findall(r"[-+]?\d[\d,]*(?:\.\d+)?", raw_text)
                if nums:
                    pred = nums[-1].replace(",", "")
        ok = False
        try:
            ok = abs(float(pred) - float(expected)) < 1e-6
        except ValueError:
            ok = pred == expected
        return {"schema_ok": bool(pred), "score": 1.0 if ok else 0.0, "passed": ok, "pred": pred}

    raise ValueError(f"Unsupported general rubric type: {kind}")


def grade_pqc_item(raw_text: str, item: dict[str, Any]) -> dict[str, Any]:
    rubric = item["rubric"]
    rtype = rubric["type"]
    if rtype in ("mcq", "numeric"):
        res = grade_general_item(raw_text, rubric)
        return {
            "id": item["id"],
            "axis": item.get("axis", "general"),
            "scenario_family": item.get("scenario_family", item["id"]),
            "format_ok": res["schema_ok"],
            "parse_mode": "general",
            "score": res["score"],
            "passed": res["passed"],
            "checks": res,
        }

    if rtype == "migration_code":
        code, parse_mode = extract_code_block(raw_text)
        if code is None:
            return {
                "id": item["id"],
                "axis": item["axis"],
                "scenario_family": item.get("scenario_family", item["id"]),
                "format_ok": False,
                "parse_mode": parse_mode,
                "score": 0.0,
                "passed": False,
                "checks": {"code_block_ok": False},
            }
        res = grade_migration_code_text(code, rubric)
        return {
            "id": item["id"],
            "axis": item["axis"],
            "scenario_family": item.get("scenario_family", item["id"]),
            "format_ok": res["schema_ok"],
            "parse_mode": parse_mode,
            "score": res["score"],
            "passed": res["passed"],
            "checks": res["checks"],
        }

    obj, parse_mode = extract_json_object(raw_text)
    if obj is None:
        return {
            "id": item["id"],
            "axis": item["axis"],
            "scenario_family": item.get("scenario_family", item["id"]),
            "format_ok": False,
            "parse_mode": parse_mode,
            "score": 0.0,
            "passed": False,
            "checks": {"json_parse_ok": False},
        }

    if rtype == "decision_audit":
        res = grade_decision_audit(obj, rubric)
    elif rtype == "cbom_audit":
        res = grade_cbom_audit(obj, rubric)
    elif rtype == "adversarial_triage":
        res = grade_adversarial_triage(obj, rubric)
    else:
        raise ValueError(f"Unknown rubric type: {rtype}")

    return {
        "id": item["id"],
        "axis": item["axis"],
        "scenario_family": item.get("scenario_family", item["id"]),
        "format_ok": res["schema_ok"],
        "parse_mode": parse_mode,
        "score": res["score"],
        "passed": res["passed"],
        "checks": res["checks"],
    }


# ---------------------------------------------------------------------------
# Statistics & paired bootstrap CIs by scenario family
# ---------------------------------------------------------------------------


def mean_std(vals: list[float]) -> tuple[float, float]:
    if not vals:
        return 0.0, 0.0
    m = sum(vals) / len(vals)
    if len(vals) < 2:
        return m, 0.0
    var = sum((x - m) ** 2 for x in vals) / (len(vals) - 1)
    return m, math.sqrt(var)


def bootstrap_ci(
    family_values: dict[str, list[float]],
    n_boot: int = 2000,
    seed: int = 12345,
) -> tuple[float, float, float]:
    """Cluster-bootstrap 95% CI resampling scenario families with replacement."""
    fams = sorted(family_values.keys())
    if not fams:
        return 0.0, 0.0, 0.0
    fam_means = [sum(family_values[f]) / len(family_values[f]) for f in fams]
    point = sum(fam_means) / len(fam_means)
    if len(fams) < 2:
        return point, point, point
    rng = random.Random(seed)
    boots = []
    k = len(fam_means)
    for _ in range(n_boot):
        s = sum(fam_means[rng.randrange(k)] for _ in range(k)) / k
        boots.append(s)
    boots.sort()
    lo = boots[int(0.025 * n_boot)]
    hi = boots[int(0.975 * n_boot)]
    return point, lo, hi


def summarize_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    by_seed: dict[int, list[dict[str, Any]]] = defaultdict(list)
    by_axis_seed: dict[str, dict[int, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    fam_scores: dict[str, list[float]] = defaultdict(list)
    fam_pass: dict[str, list[float]] = defaultdict(list)

    for r in records:
        seed = r["seed"]
        by_seed[seed].append(r)
        by_axis_seed[r["axis"]][seed].append(r)
        fam_scores[r["scenario_family"]].append(r["score"])
        fam_pass[r["scenario_family"]].append(1.0 if r["passed"] else 0.0)

    seed_scores = [sum(x["score"] for x in rs) / len(rs) for _, rs in sorted(by_seed.items())]
    seed_passes = [sum(1.0 for x in rs if x["passed"]) / len(rs) for _, rs in sorted(by_seed.items())]
    seed_format = [sum(1.0 for x in rs if x["format_ok"]) / len(rs) for _, rs in sorted(by_seed.items())]

    s_mean, s_std = mean_std(seed_scores)
    p_mean, p_std = mean_std(seed_passes)
    f_mean, f_std = mean_std(seed_format)

    b_score, b_lo, b_hi = bootstrap_ci(fam_scores)
    bp_pass, bp_lo, bp_hi = bootstrap_ci(fam_pass)

    axes_summary = {}
    for axis, sdict in sorted(by_axis_seed.items()):
        a_scores = [sum(x["score"] for x in rs) / len(rs) for _, rs in sorted(sdict.items())]
        a_passes = [sum(1.0 for x in rs if x["passed"]) / len(rs) for _, rs in sorted(sdict.items())]
        a_fmt = [sum(1.0 for x in rs if x["format_ok"]) / len(rs) for _, rs in sorted(sdict.items())]
        am, astd = mean_std(a_scores)
        pm, pstd = mean_std(a_passes)
        fm, fstd = mean_std(a_fmt)
        axes_summary[axis] = {
            "n_items": len(next(iter(sdict.values()))),
            "score_mean": round(am, 4),
            "score_seed_std": round(astd, 4),
            "pass_rate_mean": round(pm, 4),
            "pass_rate_seed_std": round(pstd, 4),
            "format_compliance_mean": round(fm, 4),
            "format_compliance_seed_std": round(fstd, 4),
        }

    return {
        "n_items": len(next(iter(by_seed.values()))) if by_seed else 0,
        "n_seeds": len(by_seed),
        "n_scenario_families": len(fam_scores),
        "score_mean": round(s_mean, 4),
        "score_seed_std": round(s_std, 4),
        "score_family_boot_ci95": [round(b_lo, 4), round(b_hi, 4)],
        "pass_rate_mean": round(p_mean, 4),
        "pass_rate_seed_std": round(p_std, 4),
        "pass_rate_family_boot_ci95": [round(bp_lo, 4), round(bp_hi, 4)],
        "format_compliance_mean": round(f_mean, 4),
        "format_compliance_seed_std": round(f_std, 4),
        "by_axis": axes_summary,
    }


def paired_delta_bootstrap(
    base_records: list[dict[str, Any]],
    cand_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Paired scenario-family bootstrap CI on (candidate - baseline) score & pass rate."""
    base_fam_s: dict[str, list[float]] = defaultdict(list)
    cand_fam_s: dict[str, list[float]] = defaultdict(list)
    base_fam_p: dict[str, list[float]] = defaultdict(list)
    cand_fam_p: dict[str, list[float]] = defaultdict(list)

    for r in base_records:
        base_fam_s[r["scenario_family"]].append(r["score"])
        base_fam_p[r["scenario_family"]].append(1.0 if r["passed"] else 0.0)
    for r in cand_records:
        cand_fam_s[r["scenario_family"]].append(r["score"])
        cand_fam_p[r["scenario_family"]].append(1.0 if r["passed"] else 0.0)

    common = sorted(set(base_fam_s) & set(cand_fam_s))
    diff_s = {f: [sum(cand_fam_s[f]) / len(cand_fam_s[f]) - sum(base_fam_s[f]) / len(base_fam_s[f])] for f in common}
    diff_p = {f: [sum(cand_fam_p[f]) / len(cand_fam_p[f]) - sum(base_fam_p[f]) / len(base_fam_p[f])] for f in common}

    ds, dslo, dshi = bootstrap_ci(diff_s)
    dp, dplo, dphi = bootstrap_ci(diff_p)
    return {
        "n_paired_families": len(common),
        "delta_score": round(ds, 4),
        "delta_score_ci95": [round(dslo, 4), round(dshi, 4)],
        "delta_pass_rate": round(dp, 4),
        "delta_pass_rate_ci95": [round(dplo, 4), round(dphi, 4)],
    }


# ---------------------------------------------------------------------------
# Batched stock-transformers inference (zero vLLM dependency, Halo-image safe)
# ---------------------------------------------------------------------------


def load_model_and_tokenizer(model_id: str, adapter_path: str | None = None):
    import torch
    from transformers import AutoConfig, AutoModelForCausalLM, AutoModelForImageTextToText, AutoTokenizer

    cfg = AutoConfig.from_pretrained(model_id, trust_remote_code=False)
    model_type = getattr(cfg, "model_type", "")
    arch_list = getattr(cfg, "architectures", []) or []

    tokenizer = AutoTokenizer.from_pretrained(model_id, trust_remote_code=False)
    tokenizer.padding_side = "left"
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token

    load_kwargs: dict[str, Any] = {
        "dtype": torch.bfloat16,
        "device_map": "auto",
    }

    is_vlm = model_type in ("mistral3",) or any("ConditionalGeneration" in a for a in arch_list)
    if is_vlm:
        model = AutoModelForImageTextToText.from_pretrained(model_id, **load_kwargs)
    else:
        model = AutoModelForCausalLM.from_pretrained(model_id, **load_kwargs)

    if adapter_path:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, adapter_path)

    model.eval()
    return model, tokenizer


def render_prompt(tokenizer, user_prompt: str, system_prompt: str | None) -> str:
    messages = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": user_prompt})
    return tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )


def generate_for_seed(
    model,
    tokenizer,
    items: list[dict[str, Any]],
    system_prompt: str | None,
    seed: int,
    batch_size: int,
    temperature: float,
    top_p: float,
    default_max_new_tokens: int,
) -> list[dict[str, Any]]:
    import torch

    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

    prepared = []
    for idx, item in enumerate(items):
        text = render_prompt(tokenizer, item["prompt"], system_prompt)
        max_tok = int(item.get("max_new_tokens", default_max_new_tokens))
        prepared.append((idx, len(text), max_tok, text, item))

    prepared.sort(key=lambda x: (x[2], x[1]))

    outputs_by_idx: dict[int, str] = {}
    t0 = time.perf_counter()

    for start in range(0, len(prepared), batch_size):
        batch = prepared[start : start + batch_size]
        texts = [b[3] for b in batch]
        batch_max_new = max(b[2] for b in batch)

        enc = tokenizer(
            texts,
            return_tensors="pt",
            padding=True,
            add_special_tokens=False,
        ).to(model.device)
        input_len = enc["input_ids"].shape[1]

        gen_kwargs: dict[str, Any] = {
            "max_new_tokens": batch_max_new,
            "pad_token_id": tokenizer.pad_token_id,
            "eos_token_id": tokenizer.eos_token_id,
        }
        if temperature > 0.0:
            gen_kwargs.update({"do_sample": True, "temperature": temperature, "top_p": top_p})
        else:
            gen_kwargs.update({"do_sample": False})

        with torch.inference_mode():
            out_ids = model.generate(**enc, **gen_kwargs)

        gen_only = out_ids[:, input_len:]
        decoded = tokenizer.batch_decode(gen_only, skip_special_tokens=True)
        for b, text_out in zip(batch, decoded):
            outputs_by_idx[b[0]] = text_out.strip()

    elapsed = time.perf_counter() - t0
    print(f"  seed={seed}: generated {len(items)} items in {elapsed:.1f}s ({elapsed / max(len(items), 1):.2f}s/item)", flush=True)

    records = []
    for idx, item in enumerate(items):
        raw_out = outputs_by_idx[idx]
        graded = grade_pqc_item(raw_out, item)
        graded["seed"] = seed
        graded["output"] = raw_out
        records.append(graded)
    return records


def load_jsonl(path: Path, max_items: int | None = None) -> list[dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
            if max_items and len(rows) >= max_items:
                break
    return rows


def safe_slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline verifiable PQC evaluator for Halo")
    parser.add_argument("--models", nargs="+", required=True, help="One or more HF model IDs or local checkpoint paths")
    parser.add_argument("--adapter", default=None, help="Optional PEFT adapter path (applied to last model)")
    parser.add_argument("--eval_data", required=True, help="Path to PQC eval JSONL (rubrics embedded per row)")
    parser.add_argument("--general_data", default=None, help="Optional bundled general-capability spot-check JSONL")
    parser.add_argument("--output_dir", required=True, help="Directory to write summary.json and per-model predictions JSONL")
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 43, 44], help="Random seeds")
    parser.add_argument("--batch_size", type=int, default=8, help="Generation batch size")
    parser.add_argument("--temperature", type=float, default=0.2, help="Sampling temperature (0 for greedy)")
    parser.add_argument("--top_p", type=float, default=0.95, help="Top-p nucleus sampling")
    parser.add_argument("--default_max_new_tokens", type=int, default=512)
    parser.add_argument("--max_items", type=int, default=None, help="Optional cap on items")
    parser.add_argument("--system_prompt_file", default=None, help="Optional file appended to DEFAULT_SYSTEM_PROMPT")
    parser.add_argument("--no_system_prompt", action="store_true", help="Omit custom system prompt (ablation)")
    parser.add_argument("--mock_predictions", default=None, help="Optional JSONL of {id, output} to unit-test grading")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pqc_items = load_jsonl(Path(args.eval_data), args.max_items)
    general_items = load_jsonl(Path(args.general_data), args.max_items) if args.general_data else []

    if args.no_system_prompt:
        system_prompt = None
    else:
        system_prompt = DEFAULT_SYSTEM_PROMPT
        if args.system_prompt_file:
            ref_text = Path(args.system_prompt_file).read_text(encoding="utf-8").strip()
            system_prompt = f"{DEFAULT_SYSTEM_PROMPT}\n\nReference material:\n{ref_text}"

    if args.mock_predictions:
        preds = {row["id"]: row["output"] for row in load_jsonl(Path(args.mock_predictions))}
        records = []
        for item in pqc_items:
            raw_out = preds.get(item["id"], "")
            g = grade_pqc_item(raw_out, item)
            g["seed"] = args.seeds[0]
            g["output"] = raw_out
            records.append(g)
        summary = summarize_records(records)
        (out_dir / "mock_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(json.dumps(summary, indent=2))
        return 0

    all_summaries: dict[str, Any] = {
        "eval_data": args.eval_data,
        "general_data": args.general_data,
        "seeds": args.seeds,
        "temperature": args.temperature,
        "top_p": args.top_p,
        "system_prompt_mode": (
            "none" if args.no_system_prompt else ("reference_sheet" if args.system_prompt_file else "default_fixed")
        ),
        "models": {},
        "comparisons": {},
    }

    pqc_records_by_model: dict[str, list[dict[str, Any]]] = {}

    for m_idx, model_id in enumerate(args.models):
        use_adapter = args.adapter if (args.adapter and m_idx == len(args.models) - 1) else None
        label = f"{model_id}+adapter" if use_adapter else model_id
        print(f"\n=== Evaluating {label} ===", flush=True)
        t_load = time.perf_counter()
        model, tokenizer = load_model_and_tokenizer(model_id, adapter_path=use_adapter)
        print(f"Loaded {label} in {time.perf_counter() - t_load:.1f}s (class={model.__class__.__name__})", flush=True)

        pqc_records: list[dict[str, Any]] = []
        for seed in args.seeds:
            pqc_records.extend(
                generate_for_seed(
                    model,
                    tokenizer,
                    pqc_items,
                    system_prompt,
                    seed,
                    args.batch_size,
                    args.temperature,
                    args.top_p,
                    args.default_max_new_tokens,
                )
            )
        pqc_records_by_model[label] = pqc_records

        pred_path = out_dir / f"preds_pqc_{safe_slug(label)}.jsonl"
        with pred_path.open("w", encoding="utf-8") as f:
            for rec in pqc_records:
                f.write(json.dumps(rec) + "\n")

        model_entry: dict[str, Any] = {"pqc": summarize_records(pqc_records)}

        if general_items:
            gen_records: list[dict[str, Any]] = []
            for seed in args.seeds:
                gen_records.extend(
                    generate_for_seed(
                        model,
                        tokenizer,
                        general_items,
                        None,
                        seed,
                        args.batch_size,
                        args.temperature,
                        args.top_p,
                        256,
                    )
                )
            gen_pred_path = out_dir / f"preds_general_{safe_slug(label)}.jsonl"
            with gen_pred_path.open("w", encoding="utf-8") as f:
                for rec in gen_records:
                    f.write(json.dumps(rec) + "\n")
            model_entry["general_spot_check"] = summarize_records(gen_records)

        all_summaries["models"][label] = model_entry

        del model
        import gc
        import torch

        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

    labels = list(pqc_records_by_model.keys())
    if len(labels) >= 2:
        base_label = labels[0]
        for cand_label in labels[1:]:
            all_summaries["comparisons"][f"{cand_label} vs {base_label}"] = paired_delta_bootstrap(
                pqc_records_by_model[base_label], pqc_records_by_model[cand_label]
            )

    summary_path = out_dir / "summary.json"
    summary_path.write_text(json.dumps(all_summaries, indent=2), encoding="utf-8")
    print(f"\n=== SUMMARY ({summary_path}) ===")
    print(json.dumps(all_summaries, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
