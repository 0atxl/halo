#!/usr/bin/env python3
"""Fact-seeded, compiler/verifier-gated Nebius Token Factory SFT data generator.

Sources ONLY verified primary material:
  - pqc/ground_truth.json
  - pqc/reference_sheet.md
  - pqc/.cache/docs/*.md (Firecrawl-scraped official NIST/Go/OpenSSL/OpenSSH/ONCD/NSA docs)

NEVER reads dev_48.jsonl or test_160.jsonl, and strictly excludes held-out transfer formats
(HAProxy, Envoy, Java/BouncyCastle) from all prompts and answers.

Every candidate row passes:
  1. Schema / code-fence validation + eval_pqc deterministic rubric grading (for structured rows)
  2. Hallucinated identifier & draft-name-in-code guardrails
  3. Primary-fact guardrails (Go 1.24 CurveID vs 1.25+, ML-DSA-44 = Cat 2, no ML-KEM-512 in Go stdlib, etc.)
  4. Real local toolchain compilation & execution via verify_code_exec (Go 1.27, OpenSSL 4.1.1, GCC)
     with 1 repair retry using DeepSeek-V4-Pro-0813 on failure.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_dev_48  # noqa: E402
import eval_pqc  # noqa: E402
import verify_code_exec  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
REF_SHEET_PATH = REPO / "pqc" / "reference_sheet.md"
GROUND_TRUTH_PATH = REPO / "pqc" / "ground_truth.json"
DOCS_DIR = REPO / "pqc" / ".cache" / "docs"
ENV_PATH = REPO / ".env"

NEBIUS_CHAT_URL = "https://api.tokenfactory.nebius.com/v1/chat/completions"

TEACHERS: list[tuple[str, dict[str, Any]]] = [
    ("deepseek-ai/DeepSeek-V4.1-Flash-1017-fast", {"reasoning_effort": "none"}),
    ("Qwen/Qwen3.8-27B", {"chat_template_kwargs": {"enable_thinking": False}}),
]
REPAIR_TEACHER: tuple[str, dict[str, Any]] = (
    "deepseek-ai/DeepSeek-V4-Pro-0813",
    {"reasoning_effort": "none"},
)

TRANSFER_BARRIER_RE = re.compile(r"\b(haproxy|envoy|bouncycastle)\b", flags=re.IGNORECASE)

SERVICES = [
    "payments-ingress", "ledger-sync", "auth-token-broker", "telemetry-collector",
    "vault-seal-proxy", "billing-webhook", "edge-tls-terminator", "audit-log-relay",
    "cluster-etcd-bridge", "partner-api-gateway", "firmware-signer", "session-ticket-svc",
    "kms-envelope-daemon", "identity-idp", "metrics-shipper", "orders-grpc-server",
    "artifact-notary", "ssh-bastion-eu", "sftp-dropzone", "zero-trust-tunnel",
    "compliance-archiver", "core-routing-proxy", "policy-evaluator", "webhook-dispatcher",
]

DA_SCHEMA = build_dev_48.DA_SCHEMA
CBOM_SCHEMA = build_dev_48.CBOM_SCHEMA
AT_SCHEMA = build_dev_48.AT_SCHEMA


# ---------------------------------------------------------------------------
# Env, doc excerpts & Nebius API client
# ---------------------------------------------------------------------------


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


def load_doc_excerpts() -> dict[str, str]:
    """Load concise grounded excerpts from Firecrawl-scraped docs & ground_truth."""
    excerpts: dict[str, str] = {}
    targets = {
        "go_tls": ("go_1_25_release.md", 1600),
        "go_1_26": ("go_1_26_release.md", 1600),
        "go_mlkem": ("go_mlkem.md", 1800),
        "openssl_mig": ("openssl_3_5_migration.md", 2200),
        "openssl_mldsa": ("openssl_mldsa.md", 1800),
        "openssl_mlkem": ("openssl_mlkem.md", 1500),
        "openssl_slhdsa": ("openssl_slhdsa.md", 1500),
        "openssh_10": ("openssh_10_0.md", 1600),
        "cnsa": ("nsa_cnsa_2_0_faq.md", 1800),
        "fips204": ("nist_fips_204.md", 1400),
        "whitehouse": ("whitehouse_2026_12_statement.md", 1400),
    }
    for key, (fname, limit) in targets.items():
        p = DOCS_DIR / fname
        if p.exists():
            txt = p.read_text(encoding="utf-8", errors="ignore")
            excerpts[key] = txt[:limit]
    return excerpts


def call_nebius_chat(
    api_key: str,
    model: str,
    extra_params: dict[str, Any],
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.45,
    max_tokens: int = 1100,
    max_retries: int = 4,
) -> str:
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
        **extra_params,
    }
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    for attempt in range(max_retries):
        req = urllib.request.Request(NEBIUS_CHAT_URL, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            content = body["choices"][0]["message"].get("content") or ""
            if content.strip():
                return content.strip()
            raise RuntimeError("empty_model_content")
        except urllib.error.HTTPError as e:
            code = e.code
            if code in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                time.sleep((2 ** attempt) + random.uniform(0.2, 0.8))
                continue
            err_txt = e.read().decode("utf-8", errors="ignore")[:220]
            raise RuntimeError(f"HTTP_{code}: {err_txt}") from e
        except Exception as e:
            if attempt < max_retries - 1:
                time.sleep((2 ** attempt) + random.uniform(0.2, 0.8))
                continue
            raise RuntimeError(f"API_ERR: {str(e)[:180]}") from e
    raise RuntimeError("exhausted_retries")


# ---------------------------------------------------------------------------
# Factual & safety guardrails (beyond eval_pqc.py)
# ---------------------------------------------------------------------------


def check_fact_guardrails(prompt: str, answer: str, meta: dict[str, Any]) -> tuple[bool, str]:
    combined = f"{prompt}\n{answer}"
    if TRANSFER_BARRIER_RE.search(combined):
        return False, "transfer_format_leakage"

    low = answer.lower()
    # ML-DSA-44 wrong category check
    if re.search(r"\bml-dsa-44\b[^.\n]{0,55}\b(?:category|level|cat)\s*[135]\b", low):
        return False, "wrong_mldsa44_category"
    if re.search(r"\bml-dsa-65\b[^.\n]{0,55}\b(?:category|level|cat)\s*[1245]\b", low):
        return False, "wrong_mldsa65_category"
    if re.search(r"\bml-kem-768\b[^.\n]{0,55}\b(?:category|level|cat)\s*[1245]\b", low):
        return False, "wrong_mlkem768_category"

    # Hallucinated Go stdlib ML-KEM-512 or crypto/mldsa claims
    if re.search(r"mlkem\.(?:GenerateKey512|NewDecapsulationKey512|NewEncapsulationKey512|EncapsulationKeySize512)", answer):
        return False, "hallucinated_go_mlkem512"
    if re.search(r"\bcrypto/mldsa\b|\bcrypto/slhdsa\b", answer):
        return False, "hallucinated_go_stdlib_sig_pkg"

    # Global hallucinated identifiers from eval_pqc
    hal = eval_pqc.find_hallucinations(answer)
    if hal:
        return False, f"hallucination:{hal[0]}"

    # Version-specific checks from task metadata
    go_ver = meta.get("go_version")
    if go_ver == "1.24":
        # On Go 1.24, must NOT recommend conn.ConnectionState().CurveID as available in Go 1.24
        if meta.get("forbid_curveid_in_go124") and re.search(r"ConnectionState\(\)\.CurveID", answer):
            if "1.25" not in answer and "does not exist" not in low and "unavailable" not in low and "added in go 1.25" not in low:
                return False, "claimed_curveid_works_in_go124"

    # Reject leaked reference-sheet citations and sntrup761 draft mislabels
    if re.search(r"\b(?:reference\s+sheet|verified\s+reference|provided\s+reference)\b", low):
        return False, "leaked_reference_sheet_phrase"
    if re.search(
        r"sntrup761[^.\n]{0,160}\b(?:draft|legacy\s+name|former\s+name|old\s+name|deprecated\s+name|precursor|renamed\s+to\s+ml-kem)\b"
        r"|\b(?:draft|legacy\s+name|former\s+name|old\s+name|deprecated\s+name)\b[^.\n]{0,120}sntrup761",
        low,
    ):
        return False, "mislabelled_sntrup761_as_draft"

    # Forbid recommending legacy draft names as target in new code/advice
    for grp in meta.get("forbidden_substrings", []):
        if grp.lower() in low:
            return False, f"forbidden_sub:{grp}"

    for grp in meta.get("required_any_freeform", []):
        if not any(s.lower() in low for s in grp):
            return False, f"missing_required_concept:{grp[0]}"

    if len(answer.strip()) < meta.get("min_chars", 40):
        return False, "answer_too_short"
    if meta.get("max_chars") and len(answer.strip()) > int(meta["max_chars"]):
        return False, "answer_too_long"
    return True, "ok"


# ---------------------------------------------------------------------------
# Task blueprint generators (~2,400+ distinct candidates -> yield >= 1,750 verified)
# ---------------------------------------------------------------------------


def make_migration_code_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """Generate diverse, compiler-checkable migration_code task specs (~40% of dataset)."""
    tasks: list[dict[str, Any]] = []

    subtypes = [
        "go_mlkem768_roundtrip",
        "go_mlkem1024_roundtrip",
        "go_mlkem_seed_reload",
        "go_mlkem_raw_peer_encap",
        "go_mlkem_dispatch_both",
        "go_tls124_default_or_explicit",
        "go_tls125_connstate_verify",
        "go_tls126_secp_hybrids",
        "go_tls_http_mtls",
        "openssl_cli_mlkem",
        "openssl_cli_mldsa",
        "openssl_cli_slhdsa",
        "openssl_cli_x509_mldsa",
        "openssl_c_digest_sign_null",
        "openssl_c_oneshot_fetch",
        "openssl_c_mlkem_kem",
        "openssl_tls_groups",
        "openssh_kex",
    ]
    weights = [3, 3, 2, 2, 2, 3, 3, 3, 2, 2, 3, 2, 2, 2, 2, 2, 2, 2]

    wrappers = [
        "We are hardening `{svc}` for post-quantum readiness.",
        "Engineering ticket for `{svc}` requires migrating to standardized NIST PQC.",
        "Implement a production helper for `{svc}` following FIPS 203/204/205.",
        "Prepare a verified code change for the `{svc}` repository.",
        "Refactor `{svc}` cryptographic glue code without deprecated drafts.",
    ]

    for i in range(n):
        sub = rng.choices(subtypes, weights=weights, k=1)[0]
        svc = rng.choice(SERVICES)
        pkg_name = re.sub(r"[^a-z]", "", svc)[:10] + f"pqc{rng.randint(1,9)}"
        fn_suffix = f"{rng.choice(['Sync', 'Vault', 'Edge', 'Session', 'Audit', 'Gateway', 'Token', 'Mesh'])}{rng.randint(10,99)}"
        wrap = rng.choice(wrappers).format(svc=svc)
        is_structured = (i % 5 != 0)  # 80% strict fenced code + Notes:, 20% natural code + concise explanation

        task: dict[str, Any] = {
            "seed_idx": i,
            "axis": "migration_code",
            "subtype": sub,
            "structured": is_structured,
            "doc_topic": "go_mlkem" if sub.startswith("go_mlkem") else ("go_tls" if sub.startswith("go_tls") else ("openssh_10" if sub == "openssh_kex" else "openssl_mig")),
        }

        if sub == "go_mlkem768_roundtrip":
            fn = f"Exchange768{fn_suffix}"
            prompt = (
                f"{wrap}\nWrite a standalone Go package (`package {pkg_name}`) function `{fn}() ([]byte, []byte, error)` "
                f"importing `crypto/mlkem` that generates a 768 keypair, obtains its encapsulation key, calls `Encapsulate()` "
                f"(sharedKey first, ciphertext second), decapsulates ciphertext, and returns both shared secrets and `err`."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/mlkem", "mlkem.GenerateKey768()", ".EncapsulationKey()", ".Encapsulate()", ".Decapsulate(", f"func {fn}("],
                "required_any_groups": [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
                "forbidden_in_code": ["Kyber", "kyber", "mlkem.Encapsulate(", "ciphertext, sharedKey :="],
                "encapsulate_order_check": True,
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_mlkem1024_roundtrip":
            fn = f"Exchange1024{fn_suffix}"
            prompt = (
                f"{wrap}\nFor CNSA-aligned key establishment, write a standalone Go (`package {pkg_name}`) function "
                f"`{fn}() (ss1, ss2 []byte, err error)` using `crypto/mlkem` (`mlkem.GenerateKey1024()`, `Encapsulate()`, `Decapsulate()`)."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/mlkem", "mlkem.GenerateKey1024()", ".EncapsulationKey()", ".Encapsulate()", ".Decapsulate(", f"func {fn}("],
                "required_any_groups": [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
                "forbidden_in_code": ["Kyber", "kyber", "mlkem.Encapsulate(", "GenerateKey512"],
                "encapsulate_order_check": True,
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_mlkem_seed_reload":
            lvl = rng.choice(["768", "1024"])
            fn = f"RestoreSeed{lvl}{fn_suffix}"
            prompt = (
                f"{wrap}\nWrite a Go (`package {pkg_name}`) function `{fn}(seed []byte) ([]byte, error)` using `crypto/mlkem` "
                f"that reconstructs a `*mlkem.DecapsulationKey{lvl}` via `mlkem.NewDecapsulationKey{lvl}(seed)` and returns its encapsulation key bytes (`.EncapsulationKey().Bytes()`)."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/mlkem", f"mlkem.NewDecapsulationKey{lvl}(", ".EncapsulationKey()", ".Bytes()", f"func {fn}("],
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "NewDecapsulationKey512"],
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_mlkem_raw_peer_encap":
            lvl = rng.choice(["768", "1024"])
            kbytes = "1184" if lvl == "768" else "1568"
            fn = f"EncapRaw{lvl}{fn_suffix}"
            prompt = (
                f"{wrap}\nWrite a Go (`package {pkg_name}`) function `{fn}(pubBytes []byte) (shared, ct []byte, err error)` "
                f"that parses a {kbytes}-byte ML-KEM-{lvl} key with `mlkem.NewEncapsulationKey{lvl}(pubBytes)` and runs `Encapsulate()`. "
                f"Do not invent nonexistent `mlkem.Err*` sentinel constants."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/mlkem", f"mlkem.NewEncapsulationKey{lvl}(", ".Encapsulate()", f"func {fn}("],
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "mlkem.Encapsulate("],
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_mlkem_dispatch_both":
            fn = f"DispatchEncap{fn_suffix}"
            prompt = (
                f"{wrap}\nWrite a Go (`package {pkg_name}`) helper `{fn}(ek []byte) ([]byte, []byte, error)` importing `crypto/mlkem` and `fmt` "
                f"that switches on `len(ek)` using `mlkem.EncapsulationKeySize768` (`mlkem.NewEncapsulationKey768`) and `mlkem.EncapsulationKeySize1024` (`mlkem.NewEncapsulationKey1024`), "
                f"calls `Encapsulate()`, and returns a formatted error otherwise."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/mlkem", "fmt", "mlkem.EncapsulationKeySize768", "mlkem.EncapsulationKeySize1024", f"func {fn}("],
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "512"],
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_tls124_default_or_explicit":
            mode = rng.choice(["default_nil", "explicit_hybrid"])
            fn = f"TLSConfig124{fn_suffix}"
            if mode == "default_nil":
                prompt = (
                    f"{wrap}\nTarget Go 1.24. Write a Go (`package {pkg_name}`) function `{fn}(cert tls.Certificate) *tls.Config` "
                    f"using `crypto/tls` enforcing TLS 1.3 minimum and relying on Go 1.24's automatic default `X25519MLKEM768` (keep `CurvePreferences` unset/nil, do NOT reference Go 1.25 `ConnectionState.CurveID`)."
                )
                req_all = ["crypto/tls", "tls.VersionTLS13", f"func {fn}("]
                forb = ["CurveID", "Kyber", "SecP256r1MLKEM768"]
            else:
                prompt = (
                    f"{wrap}\nTarget Go 1.24+. Write a Go (`package {pkg_name}`) function `{fn}() *tls.Config` using `crypto/tls` "
                    f"with `MinVersion: tls.VersionTLS13` and explicit `CurvePreferences` containing `tls.X25519MLKEM768`, `tls.X25519`, and `tls.CurveP256`."
                )
                req_all = ["crypto/tls", "tls.VersionTLS13", "tls.X25519MLKEM768", "tls.X25519", "tls.CurveP256", f"func {fn}("]
                forb = ["Kyber"]
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": req_all, "required_any_groups": [], "forbidden_in_code": forb,
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_tls125_connstate_verify":
            fn = f"CheckConn{fn_suffix}"
            prompt = (
                f"{wrap}\nTarget Go 1.25+. Write a Go (`package {pkg_name}`) function `{fn}(conn *tls.Conn) bool` using `crypto/tls` "
                f"that returns true only when `cs := conn.ConnectionState()` has `cs.Version == tls.VersionTLS13` and `cs.CurveID == tls.X25519MLKEM768`."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/tls", "tls.VersionTLS13", "tls.X25519MLKEM768", "ConnectionState()", ".CurveID", f"func {fn}("],
                "required_any_groups": [], "forbidden_in_code": ["Kyber"],
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_tls126_secp_hybrids":
            cid = rng.choice(["tls.SecP256r1MLKEM768", "tls.SecP384r1MLKEM1024"])
            fb = "tls.CurveP256" if "256" in cid else "tls.CurveP384"
            fn = f"Hybrid126Config{fn_suffix}"
            prompt = (
                f"{wrap}\nTarget Go 1.26+. Write a Go (`package {pkg_name}`) function `{fn}() *tls.Config` using `crypto/tls` "
                f"setting `MinVersion: tls.VersionTLS13` and `CurvePreferences: []tls.CurveID{{{cid}, {fb}}}`."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/tls", "tls.VersionTLS13", cid, fb, f"func {fn}("],
                "required_any_groups": [], "forbidden_in_code": ["Kyber"],
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "go_tls_http_mtls":
            fn = f"BuildTransport{fn_suffix}"
            prompt = (
                f"{wrap}\nWrite a Go 1.25+ (`package {pkg_name}`) function `{fn}(roots *x509.CertPool) *http.Transport` importing "
                f"`crypto/tls`, `crypto/x509`, and `net/http` setting `TLSClientConfig` with `RootCAs: roots`, `MinVersion: tls.VersionTLS13`, "
                f"and `CurvePreferences: []tls.CurveID{{tls.X25519MLKEM768, tls.CurveP256}}`."
            )
            rubric = {
                "type": "migration_code", "language": "go",
                "required_all": ["crypto/tls", "crypto/x509", "net/http", "tls.X25519MLKEM768", "tls.VersionTLS13", f"func {fn}("],
                "required_any_groups": [], "forbidden_in_code": ["Kyber"],
            }
            exec_spec = {"kind": "go_build", "go_mod_ver": "1.26"}

        elif sub == "openssl_cli_mlkem":
            alg = rng.choice(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
            stem = f"{svc.replace('-', '_')}_{i}"
            pem, pub, ct, s1, s2 = f"{stem}.pem", f"{stem}.pub", f"{stem}.ct", f"{stem}_1.ss", f"{stem}_2.ss"
            prompt = (
                f"{wrap}\nGive native OpenSSL 3.5+ shell commands (no `oqs-provider`) to:\n"
                f"1. Generate an `{alg}` private key `{pem}` and extract public key `{pub}`.\n"
                f"2. Encapsulate ciphertext `{ct}` and shared secret `{s1}` using `{pub}` (`openssl pkeyutl -encap`).\n"
                f"3. Decapsulate `{ct}` with `{pem}` into `{s2}` and compare `{s1}` and `{s2}` with `cmp`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-encap", "-secret", "re:openssl\\s+pkeyutl[^\\n]*-decap"],
                "required_any_groups": [["-pubin"]],
                "forbidden_in_code": ["Kyber", "kyber", "oqs-provider", "oqsprovider"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [pem, pub, ct, s1, s2]}

        elif sub == "openssl_cli_mldsa":
            alg = rng.choice(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
            stem = f"key_{i}"
            pem, pub, inf, sigf = f"{stem}.pem", f"{stem}.pub", f"payload_{i}.bin", f"payload_{i}.sig"
            prompt = (
                f"{wrap}\nGive native OpenSSL 3.5+ CLI commands (no `oqs-provider`) to generate `{alg}` key `{pem}` & public key `{pub}`, "
                f"sign `{inf}` to `{sigf}` using `openssl pkeyutl -sign -rawin`, and verify `{sigf}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-sign", "re:openssl\\s+pkeyutl[^\\n]*-verify", "-sigfile"],
                "required_any_groups": [["-rawin", f"-in {inf}"]],
                "forbidden_in_code": ["Dilithium", "oqs-provider", "openssl dgst"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {inf: f"sample-{svc}-{i}"}, "expected_files": [pem, pub, sigf]}

        elif sub == "openssl_cli_slhdsa":
            alg = rng.choice(["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHAKE-128s"])
            pem, pub, inf, sigf = f"slh_{i}.pem", f"slh_{i}.pub", f"img_{i}.bin", f"img_{i}.sig"
            prompt = (
                f"{wrap}\nGive native OpenSSL 3.5+ commands to generate an `{alg}` key `{pem}` / `{pub}`, "
                f"sign firmware image `{inf}` -> `{sigf}`, and verify the signature."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-sign", "re:openssl\\s+pkeyutl[^\\n]*-verify", "-sigfile"],
                "required_any_groups": [["-rawin"]],
                "forbidden_in_code": ["SPHINCS", "oqs-provider", "openssl dgst"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {inf: f"fw-{i}"}, "expected_files": [pem, pub, sigf]}

        elif sub == "openssl_cli_x509_mldsa":
            alg = rng.choice(["ML-DSA-65", "ML-DSA-87"])
            keyf, crtf = f"srv_{i}.key", f"srv_{i}.crt"
            prompt = (
                f"{wrap}\nProvide native OpenSSL 3.5+ commands to generate an `{alg}` key `{keyf}`, issue a self-signed TLS cert "
                f"`{crtf}` (`-subj \"/CN={svc}.local\" -days 365`), and verify it with `openssl verify -CAfile {crtf} {crtf}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+req[^\\n]*-x509", "re:openssl\\s+verify[^\\n]*-CAfile"],
                "required_any_groups": [],
                "forbidden_in_code": ["Dilithium", "oqs-provider"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [keyf, crtf]}

        elif sub == "openssl_c_digest_sign_null":
            alg, siglen = rng.choice([("ML-DSA-44", 2420), ("ML-DSA-65", 3309), ("ML-DSA-87", 4627), ("SLH-DSA-SHA2-128s", 7856)])
            prompt = (
                f"{wrap}\nWrite an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `{alg}`, `const unsigned char *msg`, `size_t msglen`, "
                f"`unsigned char *sig`, `size_t siglen` are already declared) calling `EVP_MD_CTX_new`, `EVP_DigestSignInit_ex` with `NULL` mdname, "
                f"`EVP_DigestSign`, and `EVP_MD_CTX_free` (do NOT pass `\"SHA256\"` or write `int main`)."
            )
            rubric = {
                "type": "migration_code", "language": "c",
                "required_all": ["EVP_MD_CTX_new()", "re:EVP_DigestSignInit_ex\\s*\\([^)]+,\\s*NULL\\s*,\\s*NULL\\s*,", "re:EVP_DigestSign\\s*\\(", "EVP_MD_CTX_free("],
                "required_any_groups": [],
                "forbidden_in_code": ['"SHA256"', '"SHA-256"', '"SHA512"', "EVP_sha256", "Dilithium", "SPHINCS"],
            }
            exec_spec = {"kind": "openssl_c_evp", "mode": "sign", "alg": alg, "expected_siglen": siglen}

        elif sub == "openssl_c_oneshot_fetch":
            alg, siglen = rng.choice([("ML-DSA-44", 2420), ("ML-DSA-65", 3309), ("ML-DSA-87", 4627)])
            prompt = (
                f"{wrap}\nWrite an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `{alg}`, `msg`, `msglen`, `sig`, `siglen` exist) "
                f"using the modern one-shot API: `EVP_PKEY_CTX_new_from_pkey`, `EVP_SIGNATURE_fetch(NULL, \"{alg}\", NULL)`, "
                f"`EVP_PKEY_sign_message_init`, `EVP_PKEY_sign`, and freeing `EVP_SIGNATURE` + `EVP_PKEY_CTX` (do NOT write `int main`)."
            )
            rubric = {
                "type": "migration_code", "language": "c",
                "required_all": ["EVP_PKEY_CTX_new_from_pkey(", f'"{alg}"', "EVP_SIGNATURE_fetch(", "EVP_PKEY_sign_message_init(", "EVP_PKEY_sign("],
                "required_any_groups": [],
                "forbidden_in_code": ['"SHA256"', "EVP_MD_CTX", "Dilithium"],
            }
            exec_spec = {"kind": "openssl_c_evp", "mode": "sign", "alg": alg, "expected_siglen": siglen}

        elif sub == "openssl_c_mlkem_kem":
            alg, ctlen = rng.choice([("ML-KEM-512", 768), ("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)])
            prompt = (
                f"{wrap}\nWrite an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `{alg}`, `ct`, `ctlen`, `ss1`, `ss1len`, `ss2`, `ss2len` exist) "
                f"performing both encapsulation and decapsulation via `EVP_PKEY_encapsulate_init` / `EVP_PKEY_encapsulate` and "
                f"`EVP_PKEY_decapsulate_init` / `EVP_PKEY_decapsulate` (do NOT write `int main`)."
            )
            rubric = {
                "type": "migration_code", "language": "c",
                "required_all": ["EVP_PKEY_encapsulate_init(", "EVP_PKEY_encapsulate(", "EVP_PKEY_decapsulate_init(", "EVP_PKEY_decapsulate("],
                "required_any_groups": [["EVP_PKEY_CTX_new_from_pkey(", "EVP_PKEY_CTX_new("]],
                "forbidden_in_code": ["Kyber", "oqs"],
            }
            exec_spec = {"kind": "openssl_c_evp", "mode": "kem", "alg": alg, "expected_ctlen": ctlen}

        elif sub == "openssl_tls_groups":
            host = f"{svc}.corp.example:443"
            grp = rng.choice(["X25519MLKEM768:X25519:P-256", "SecP256r1MLKEM768:P-256:X25519", "SecP384r1MLKEM1024:P-384"])
            g_first = grp.split(":")[0]
            prompt = (
                f"{wrap}\nProvide an OpenSSL 3.5+ `Groups = {grp}` config snippet and an `openssl s_client` command to verify `{host}` (include `-brief`)."
            )
            rubric = {
                "type": "migration_code", "language": "config",
                "required_all": [f"re:^\\s*Groups\\s*=\\s*[^\\n]*\\b{re.escape(g_first)}\\b", "openssl s_client", host],
                "required_any_groups": [["-brief", "-tls1_3"]],
                "forbidden_in_code": ["Kyber", " -cipher "],
            }
            exec_spec = {"kind": "openssl_tls_config", "target_host": host, "require_sclient": True}

        else:  # openssh_kex
            kex = rng.choice([
                "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
                "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256",
                "mlkem768x25519-sha256,ecdh-sha2-nistp384",
            ])
            prompt = (
                f"{wrap}\nWrite an OpenSSH 9.9+/10.0 `sshd_config` `KexAlgorithms` directive prioritizing `mlkem768x25519-sha256` "
                f"(using `{kex}`), along with `sshd -T` and `ssh -vvv` commands to verify negotiation on `{svc}`."
            )
            rubric = {
                "type": "migration_code", "language": "config",
                "required_all": ["re:KexAlgorithms\\s+[^\\n]*mlkem768x25519-sha256", "sshd -T", "ssh -vvv"],
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "X25519Kyber768"],
            }
            exec_spec = {"kind": "openssh_config"}

        if is_structured:
            prompt += "\n\nReturn ONLY fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        else:
            prompt += "\n\nInclude the working code/commands inside a fenced block followed by a concise engineering explanation."

        task["prompt"] = prompt
        task["rubric"] = rubric
        task["exec_spec"] = exec_spec
        task["meta"] = {
            "min_chars": 60,
            "go_version": "1.24" if "Go 1.24." in prompt else None,
            "forbid_curveid_in_go124": ("Go 1.24." in prompt),
        }
        tasks.append(task)
    return tasks


DA_OPENINGS: list[str] = [
    "Audit the PQC readiness of service `{svc}`:",
    "Review the TLS/SSH deployment for `{svc}` and assess its post-quantum readiness:",
    "Evaluate post-quantum key exchange and authentication readiness for `{svc}`:",
    "Inspect this configuration from `{svc}` and report its PQC status:",
    "Perform a post-quantum cryptography readiness check on `{svc}`:",
    "Determine the PQC migration posture for service `{svc}` from the evidence below:",
    "Assess key exchange and signature PQC status for `{svc}`:",
    "Analyze this production configuration for `{svc}` against current PQC standards:",
    "Check whether `{svc}` negotiates standardized PQC key exchange and PQC authentication:",
    "Examine the configuration snippet for `{svc}` and classify its PQC status:",
]


def make_decision_audit_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """Generate diverse decision_audit tasks (~25% of dataset: ~70% JSON, ~30% free-form)."""
    tasks: list[dict[str, Any]] = []
    scenarios = [
        ("go124_nil", "Go 1.24.3", "migrated_hybrid", "vulnerable_classical", True),
        ("go124_tlsmlkem0", "Go 1.24.5", "vulnerable_classical", "vulnerable_classical", True),
        ("go124_explicit_classical", "Go 1.24.2", "vulnerable_classical", "vulnerable_classical", True),
        ("go125_empty_curveprefs", "Go 1.25.1", "migrated_hybrid", "vulnerable_classical", False),
        ("go125_max_tls12", "Go 1.25.3", "vulnerable_classical", "vulnerable_classical", False),
        ("go126_default", "Go 1.26.0", "migrated_hybrid", "vulnerable_classical", False),
        ("go126_tlssecpmlkem0", "Go 1.26.2", "migrated_hybrid", "vulnerable_classical", False),
        ("go123_old", "Go 1.23.6", "vulnerable_classical", "vulnerable_classical", True),
        ("go_unknown_ver", "Go", "insufficient_evidence", "vulnerable_classical", False),
        ("go_hidden_env", "Go 1.25.0", "insufficient_evidence", "vulnerable_classical", False),
        ("openssl35_default", "OpenSSL 3.5.1", "migrated_hybrid", "vulnerable_classical", False),
        ("openssl35_mldsa65", "OpenSSL 3.5.2", "migrated_hybrid", "migrated_pqc", False),
        ("openssl35_minus_mlkem", "OpenSSL 3.5.0", "vulnerable_classical", "vulnerable_classical", False),
        ("openssl35_draft_kyber", "OpenSSL 3.5.1", "vulnerable_legacy_draft", "vulnerable_classical", False),
        ("openssl30_old", "OpenSSL 3.0.14", "vulnerable_classical", "vulnerable_classical", False),
        ("openssl_unversioned", "OpenSSL", "insufficient_evidence", "insufficient_evidence", False),
        ("openssh10_default", "OpenSSH 10.0p1", "migrated_hybrid", "vulnerable_classical", False),
        ("openssh10_override", "OpenSSH 10.0p1", "vulnerable_classical", "vulnerable_classical", False),
        ("openssh10_plus_fb", "OpenSSH 10.0p1", "migrated_hybrid", "vulnerable_classical", False),
        ("openssh_unversioned", "OpenSSH", "insufficient_evidence", "vulnerable_classical", False),
    ]

    for i in range(n):
        stype, ver, exp_kex, exp_auth, forbid_cid_124 = scenarios[i % len(scenarios)]
        svc = rng.choice(SERVICES)
        cert_var = rng.choice(["rsa2048Cert", "rsa3072Cert", "ecdsaP256Cert", "ecdsaP384Cert", "ed25519Cert"])
        host_key = rng.choice(["ssh_host_ed25519_key", "ssh_host_rsa_key", "ssh_host_ecdsa_key"])
        structured = (i % 10 < 7)

        if stype == "go124_nil":
            cfg_txt = f"Runtime: `{ver}` (no `GODEBUG` overrides)\nFile: `{svc}/tls.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["CurvePreferences", "1.24", cert_var, "MinVersion"]
            ver_any = ["openssl s_client", "tshark", "wireshark", "tcpdump"]
            ver_forb = ["ConnectionState().CurveID", "state.CurveID"]
            sum_any = ["X25519MLKEM768", "default", "classical"]
        elif stype == "go124_tlsmlkem0":
            cfg_txt = f"Runtime: `{ver}` with `GODEBUG=tlsmlkem=0`\nFile: `{svc}/tls.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["tlsmlkem=0", "GODEBUG", cert_var]
            ver_any = ["openssl s_client", "tshark", "tcpdump"]
            ver_forb = ["ConnectionState().CurveID", "state.CurveID"]
            sum_any = ["tlsmlkem=0", "disable", "classical"]
        elif stype == "go124_explicit_classical":
            cfg_txt = f"Runtime: `{ver}` (no `GODEBUG`)\nFile: `{svc}/server.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{{tls.X25519, tls.CurveP256}}, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["CurvePreferences", "X25519", cert_var]
            ver_any = ["openssl s_client", "tshark"]
            ver_forb = ["ConnectionState().CurveID", "state.CurveID"]
            sum_any = ["disable", "X25519MLKEM768", "classical"]
        elif stype == "go125_empty_curveprefs":
            cfg_txt = f"Runtime: `{ver}` (no `GODEBUG`)\nFile: `{svc}/listener.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{{}}, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["CurvePreferences", "1.25", cert_var]
            ver_any = ["ConnectionState", "CurveID", "openssl s_client"]
            ver_forb = []
            sum_any = ["X25519MLKEM768", "default", "classical"]
        elif stype == "go125_max_tls12":
            cfg_txt = f"Runtime: `{ver}` (no `GODEBUG`)\nFile: `{svc}/legacy.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["VersionTLS12", "MaxVersion", cert_var]
            ver_any = ["openssl s_client", "ConnectionState", "CurveID"]
            ver_forb = []
            sum_any = ["TLS 1.2", "VersionTLS12", "TLS 1.3"]
        elif stype == "go126_default":
            cfg_txt = f"Runtime: `{ver}` (no `GODEBUG`)\nFile: `{svc}/edge.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["1.26", "MinVersion", cert_var]
            ver_any = ["ConnectionState", "CurveID", "openssl s_client"]
            ver_forb = []
            sum_any = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "hybrid"]
        elif stype == "go126_tlssecpmlkem0":
            cfg_txt = f"Runtime: `{ver}`, env `GODEBUG=tlssecpmlkem=0`\nFile: `{svc}/edge.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["tlssecpmlkem=0", "1.26", cert_var]
            ver_any = ["ConnectionState", "CurveID", "openssl s_client"]
            ver_forb = []
            sum_any = ["X25519MLKEM768", "tlssecpmlkem=0", "SecP256r1MLKEM768"]
        elif stype == "go123_old":
            cfg_txt = f"Runtime: `{ver}` (no `GODEBUG`)\nFile: `{svc}/old.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["1.23", cert_var]
            ver_any = ["go version", "openssl s_client", "tshark"]
            ver_forb = ["ConnectionState().CurveID", "state.CurveID"]
            sum_any = ["1.23", "1.24", "classical"]
        elif stype == "go_unknown_ver":
            cfg_txt = f"File: `{svc}/tls.go` (toolchain version & `go.mod` omitted)\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["MinVersion", cert_var, "CurvePreferences"]
            ver_any = ["go version", "openssl s_client"]
            ver_forb = []
            sum_any = ["version", "insufficient", "1.24"]
        elif stype == "go_hidden_env":
            cfg_txt = f"Runtime: `Go 1.25.0`, container injects `GODEBUG` from omitted Kubernetes Secret `runtime-flags-{i}`\nFile: `{svc}/app.go`\n```go\ncfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{{cert_var}}}}}\n```"
            ev_any = ["runtime-flags", "GODEBUG", cert_var]
            ver_any = ["GODEBUG", "ConnectionState", "openssl s_client", "env"]
            ver_forb = []
            sum_any = ["GODEBUG", "insufficient", "tlsmlkem"]
        elif stype == "openssl35_default":
            cfg_txt = f"Runtime: `{ver}`\nFile: `{svc}/tls.conf`\n```ini\nMinProtocol = TLSv1.3\nGroups = DEFAULT\nCertificate = /pki/{svc}-ecdsa-p256.pem\n```"
            ev_any = ["DEFAULT", "3.5", "ecdsa-p256"]
            ver_any = ["openssl s_client"]
            ver_forb = []
            sum_any = ["X25519MLKEM768", "DEFAULT", "ECDSA"]
        elif stype == "openssl35_mldsa65":
            cfg_txt = f"Runtime: `{ver}`\nFile: `{svc}/mtls.conf`\n```ini\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:SecP256r1MLKEM768\nSignatureAlgorithms = ML-DSA-65\nCertificate = /pki/{svc}-mldsa65.crt\n```"
            ev_any = ["X25519MLKEM768", "ML-DSA-65"]
            ver_any = ["openssl s_client"]
            ver_forb = []
            sum_any = ["ML-DSA-65", "hybrid", "X25519MLKEM768"]
        elif stype == "openssl35_minus_mlkem":
            cfg_txt = f"Runtime: `{ver}`\nFile: `{svc}/hardened.conf`\n```ini\nMinProtocol = TLSv1.3\nGroups = DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768:-SecP384r1MLKEM1024\nCertificate = /pki/{svc}-rsa2048.crt\n```"
            ev_any = ["-X25519MLKEM768", "rsa2048"]
            ver_any = ["openssl s_client"]
            ver_forb = []
            sum_any = ["remove", "classical", "X25519MLKEM768"]
        elif stype == "openssl35_draft_kyber":
            cfg_txt = f"Runtime: `{ver}` + NGINX\nFile: `{svc}/nginx.conf`\n```nginx\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519Kyber768Draft00:X25519;\nssl_certificate /pki/ecdsa-p256.crt;\n```"
            ev_any = ["X25519Kyber768Draft00", "ecdsa-p256"]
            ver_any = ["openssl s_client"]
            ver_forb = []
            sum_any = ["draft", "X25519MLKEM768", "Kyber"]
        elif stype == "openssl30_old":
            cfg_txt = f"Runtime: `OpenSSL 3.0.14` (stock distro package, no `oqs-provider`)\nFile: `{svc}/nginx.conf`\n```nginx\nssl_protocols TLSv1.3;\nssl_certificate /pki/rsa2048.pem;\n```"
            ev_any = ["3.0.14", "rsa2048"]
            ver_any = ["openssl version", "openssl list", "openssl s_client"]
            ver_forb = []
            sum_any = ["3.0", "3.5", "classical"]
        elif stype == "openssl_unversioned":
            cfg_txt = f"File: `{svc}/proxy.conf` (OpenSSL version omitted, cert key type hidden)\n```ini\nMinProtocol = TLSv1.3\nCertificate = /pki/service.pem\n```"
            ev_any = ["service.pem", "MinProtocol"]
            ver_any = ["openssl version", "openssl x509", "openssl s_client"]
            ver_forb = []
            sum_any = ["version", "insufficient", "certificate"]
        elif stype == "openssh10_default":
            cfg_txt = f"Runtime: `{ver}` (no `KexAlgorithms` line)\nFile: `{svc}/sshd_config`\n```text\nPort 22\nHostKey /etc/ssh/{host_key}\n```"
            ev_any = ["10.0", host_key]
            ver_any = ["sshd -T", "ssh -vvv"]
            ver_forb = []
            sum_any = ["mlkem768x25519-sha256", "default", "classical"]
        elif stype == "openssh10_override":
            cfg_txt = f"Runtime: `{ver}`\nFile: `{svc}/sshd_config`\n```text\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nHostKey /etc/ssh/{host_key}\n```"
            ev_any = ["curve25519-sha256", host_key]
            ver_any = ["sshd -T", "ssh -vvv"]
            ver_forb = []
            sum_any = ["override", "classical", "mlkem768x25519-sha256"]
        elif stype == "openssh10_plus_fb":
            cfg_txt = f"Runtime: `{ver}`\nFile: `{svc}/sshd_config`\n```text\nKexAlgorithms +diffie-hellman-group16-sha512\nHostKey /etc/ssh/{host_key}\n```"
            ev_any = ["+diffie-hellman-group16-sha512", host_key]
            ver_any = ["sshd -T", "ssh -vvv"]
            ver_forb = []
            sum_any = ["mlkem768x25519-sha256", "default", "+"]
        else:  # openssh_unversioned
            cfg_txt = f"File: `{svc}/sshd_config` (OpenSSH version omitted, `Include /etc/ssh/sshd_config.d/*.conf` present)\n```text\nInclude /etc/ssh/sshd_config.d/*.conf\nHostKey /etc/ssh/{host_key}\n```"
            ev_any = ["Include", host_key]
            ver_any = ["ssh -V", "sshd -T", "ssh -vvv"]
            ver_forb = []
            sum_any = ["version", "insufficient", "Include"]

        prompt = f"{rng.choice(DA_OPENINGS).format(svc=svc)}\n\n{cfg_txt}"
        if structured:
            prompt += f"\n\n{DA_SCHEMA}"
        else:
            prompt += (
                "\n\nProvide a concise PQC security audit covering: (1) key exchange status and why, "
                "(2) certificate/host authentication status, and (3) exact command or code check to verify live negotiation."
            )

        tasks.append({
            "seed_idx": i,
            "axis": "decision_audit",
            "subtype": stype,
            "structured": structured,
            "doc_topic": "openssh_10" if stype.startswith("openssh") else ("openssl_mig" if stype.startswith("openssl") else "go_tls"),
            "prompt": prompt,
            "rubric": {
                "type": "decision_audit",
                "expected_kex_status": [exp_kex],
                "expected_auth_status": [exp_auth],
                "evidence_any": ev_any,
                "verification_any": ver_any,
                "verification_forbidden": ver_forb,
                "summary_any": sum_any,
            },
            "meta": {
                "min_chars": 90,
                "go_version": "1.24" if forbid_cid_124 and ver.startswith("Go 1.24") else None,
                "forbid_curveid_in_go124": forbid_cid_124 and ver.startswith("Go 1.24"),
                "required_any_freeform": [sum_any, ver_any] if not structured else [],
            },
        })
    return tasks


def make_cbom_audit_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """Generate diverse cbom_audit tasks (~20% of dataset; strictly NO HAProxy/Envoy/BouncyCastle)."""
    tasks: list[dict[str, Any]] = []
    # Mix of templates across Go, OpenSSL INI, OpenSSH, NGINX, K8s YAML, TOML inventories
    archetypes = [
        "tls_klass_mixed_go",
        "two_role_rsa",
        "hybrid_migrated_cert_left",
        "sig_only_no_kex",
        "cnsa2_cat5_target",
        "openssh_hybrid_hostkey",
        "legacy_draft_mixed",
        "k8s_toml_backup_kex",
    ]

    for i in range(n):
        arch = archetypes[i % len(archetypes)]
        svc = rng.choice(SERVICES)
        structured = (i % 10 < 7)

        if arch == "tls_klass_mixed_go":
            kex = rng.choice(["X25519", "ECDH P-256", "FFDHE-2048"])
            sig = rng.choice(["ECDSA-P256", "RSA-2048", "Ed25519"])
            sym = rng.choice(["AES-256-GCM", "ChaCha20-Poly1305"])
            hsh = rng.choice(["SHA-256", "SHA-384", "SHA-512"])
            inv = (f"Format: `go` (`{svc}/crypto_manifest.txt`)\n"
                   f"- Key exchange: `{kex}`\n- Authentication cert: `{sig}`\n- Record AEAD: `{sym}`\n- Hash: `{hsh}`")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [[kex.split()[0]], [sig]],
                "expected_safe": [[sym], [hsh]],
                "forbidden_in_vulnerable": [sym.split("-")[0], hsh],
                "forbidden_in_safe": [kex.split()[0], sig],
                "hndl_priority_any": [kex.split()[0], "key", "KEX"],
                "hndl_priority_forbidden": [sym.split("-")[0], hsh, "none"],
                "replacement_checks": [
                    {"key_any": [kex.split()[0]], "val_any": ["ML-KEM", "X25519MLKEM768", "SecP256r1MLKEM768"], "val_forbidden": ["Kyber"]},
                    {"key_any": [sig], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
                ],
            }
            ff_req = [[kex.split()[0]], [sig], ["ML-KEM", "X25519MLKEM768"], ["ML-DSA"]]
        elif arch == "two_role_rsa":
            rsa_sz = rng.choice(["RSA-2048", "RSA-3072", "RSA-4096"])
            inv = (f"Format: `yaml` (`{svc}/cbom.yaml`)\n"
                   f"assets:\n  - id: svc_envelope_kex\n    algorithm: {rsa_sz} OAEP\n    role: ephemeral session key wrapping\n"
                   f"  - id: svc_api_token_sig\n    algorithm: {rsa_sz} PSS\n    role: access token signing\n"
                   f"  - id: svc_payload_aead\n    algorithm: AES-256-GCM\n    role: payload encryption\n"
                   f"  - id: svc_mac\n    algorithm: HMAC-SHA256\n    role: integrity MAC")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [["svc_envelope_kex", "OAEP"], ["svc_api_token_sig", "PSS"]],
                "expected_safe": [["AES-256-GCM", "svc_payload_aead"], ["HMAC-SHA256", "svc_mac"]],
                "forbidden_in_vulnerable": ["AES-256-GCM", "HMAC-SHA256"],
                "forbidden_in_safe": ["svc_envelope_kex", "svc_api_token_sig"],
                "hndl_priority_any": ["svc_envelope_kex", "OAEP", "wrapping"],
                "hndl_priority_forbidden": ["svc_api_token_sig", "AES", "HMAC"],
                "replacement_checks": [
                    {"key_any": ["svc_envelope_kex", "OAEP", "wrapping"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber", "ML-DSA"]},
                    {"key_any": ["svc_api_token_sig", "PSS", "signing"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
                ],
            }
            ff_req = [["ML-KEM"], ["ML-DSA"], ["svc_envelope_kex"]]
        elif arch == "hybrid_migrated_cert_left":
            hyb = rng.choice(["X25519MLKEM768", "SecP256r1MLKEM768"])
            sig = rng.choice(["ECDSA-P256", "RSA-2048", "ECDSA-P384"])
            inv = (f"Format: `nginx` (`{svc}/nginx.conf`)\n```nginx\nssl_protocols TLSv1.3;\nssl_ecdh_curve {hyb};\n"
                   f"ssl_ciphersuites TLS_CHACHA20_POLY1305_SHA256;\nssl_certificate /pki/{sig.lower()}.crt;\n```")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [[sig]],
                "expected_safe": [[hyb], ["CHACHA20", "ChaCha20-Poly1305"], ["SHA256", "SHA-256"]],
                "forbidden_in_vulnerable": [hyb, "CHACHA20", "SHA256"],
                "forbidden_in_safe": [sig],
                "hndl_priority_any": ["none_kex_migrated", "none", "low"],
                "hndl_priority_forbidden": ["CHACHA20", hyb],
                "replacement_checks": [
                    {"key_any": [sig], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
                ],
            }
            ff_req = [[hyb], [sig], ["ML-DSA"]]
        elif arch == "sig_only_no_kex":
            sig = rng.choice(["Ed25519", "ECDSA-P256", "RSA-3072"])
            inv = (f"Format: `toml` (`{svc}/signing.toml` - no key exchange or encryption)\n"
                   f"artifact_sig = \"{sig}\"\narchive_backup_sig = \"SLH-DSA-SHA2-128s\"\ndigest = \"SHA3-256\"\n")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [[sig]],
                "expected_safe": [["SLH-DSA"], ["SHA3-256"]],
                "forbidden_in_vulnerable": ["SLH-DSA", "SHA3"],
                "forbidden_in_safe": [sig],
                "hndl_priority_any": ["low_no_public_key_kex", "none", "low"],
                "hndl_priority_forbidden": ["SLH-DSA", "SHA3"],
                "replacement_checks": [
                    {"key_any": [sig], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
                ],
            }
            ff_req = [[sig], ["SLH-DSA"], ["ML-DSA"]]
        elif arch == "cnsa2_cat5_target":
            inv = (f"Format: `openssl` INI (`{svc}/cnsa2.conf`, must satisfy NSA CNSA 2.0 Category 5)\n"
                   f"```ini\nMinProtocol = TLSv1.3\nGroups = P-384\nCiphersuites = TLS_AES_256_GCM_SHA384\nCertificate = /pki/ecdsa-p384.pem\n```")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [["P-384", "ECDHE"], ["ECDSA"]],
                "expected_safe": [["AES256-GCM", "AES-256-GCM", "AES_256_GCM"], ["SHA384", "SHA-384"]],
                "forbidden_in_vulnerable": ["AES", "SHA384"],
                "forbidden_in_safe": ["P-384", "ECDHE", "ECDSA"],
                "hndl_priority_any": ["P-384", "ECDHE", "key"],
                "hndl_priority_forbidden": ["AES", "SHA384"],
                "replacement_checks": [
                    {"key_any": ["P-384", "ECDHE"], "val_any": ["ML-KEM-1024", "SecP384r1MLKEM1024"], "val_forbidden": ["512", "Kyber"]},
                    {"key_any": ["ECDSA"], "val_any": ["ML-DSA-87"], "val_forbidden": ["44", "Dilithium"]},
                ],
            }
            ff_req = [["ML-KEM-1024", "SecP384r1MLKEM1024"], ["ML-DSA-87"]]
        elif arch == "openssh_hybrid_hostkey":
            hkey = rng.choice(["ssh-ed25519", "rsa-sha2-512", "ecdsa-sha2-nistp256"])
            inv = (f"Format: `sshd_config` (`{svc}/sshd_config`)\n```text\n"
                   f"KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms {hkey}\n"
                   f"Ciphers aes256-gcm@openssh.com\nMACs hmac-sha2-512-etm@openssh.com\n```")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [[hkey]],
                "expected_safe": [["mlkem768x25519-sha256"], ["aes256-gcm"], ["hmac-sha2-512"]],
                "forbidden_in_vulnerable": ["mlkem768x25519", "aes256-gcm", "hmac-sha2"],
                "forbidden_in_safe": [hkey],
                "hndl_priority_any": ["none_kex_migrated", "none", "low"],
                "hndl_priority_forbidden": ["aes256-gcm"],
                "replacement_checks": [
                    {"key_any": [hkey, "HostKey"], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["Dilithium"]},
                ],
            }
            ff_req = [["mlkem768x25519-sha256"], [hkey], ["ML-DSA"]]
        elif arch == "legacy_draft_mixed":
            inv = (f"Format: `json` (`{svc}/cbom.json`)\n```json\n"
                   f"{{\"kex\": \"X25519Kyber768Draft00\", \"auth\": \"Dilithium3\", \"aead\": \"AES-256-GCM\", \"kdf\": \"HKDF-SHA384\"}}\n```")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [["Kyber", "Draft00"], ["Dilithium3"]],
                "expected_safe": [["AES-256-GCM"], ["HKDF-SHA384"]],
                "forbidden_in_vulnerable": ["AES", "HKDF"],
                "forbidden_in_safe": ["Kyber", "Dilithium"],
                "hndl_priority_any": ["Kyber", "Draft00", "kex"],
                "hndl_priority_forbidden": ["AES", "HKDF"],
                "replacement_checks": [
                    {"key_any": ["Kyber", "Draft00", "kex"], "val_any": ["X25519MLKEM768", "ML-KEM-768"], "val_forbidden": ["Kyber", "Draft"]},
                    {"key_any": ["Dilithium"], "val_any": ["ML-DSA-65"], "val_forbidden": ["Dilithium"]},
                ],
            }
            ff_req = [["X25519MLKEM768", "ML-KEM-768"], ["ML-DSA-65"]]
        else:  # k8s_toml_backup_kex
            inv = (f"Format: `yaml` (`{svc}/backup-policy.yaml`)\n"
                   f"backup_kex: ECDHE-X25519\nbackup_dek: AES-256-GCM\nmanifest_mac: HMAC-SHA384\nrecovery_cert: RSA-2048")
            rubric = {
                "type": "cbom_audit",
                "expected_vulnerable": [["ECDHE-X25519", "X25519"], ["RSA-2048"]],
                "expected_safe": [["AES-256-GCM"], ["HMAC-SHA384"]],
                "forbidden_in_vulnerable": ["AES", "HMAC"],
                "forbidden_in_safe": ["X25519", "RSA"],
                "hndl_priority_any": ["X25519", "ECDHE", "kex"],
                "hndl_priority_forbidden": ["AES", "HMAC"],
                "replacement_checks": [
                    {"key_any": ["X25519", "ECDHE"], "val_any": ["ML-KEM", "X25519MLKEM768"], "val_forbidden": ["Kyber"]},
                    {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
                ],
            }
            ff_req = [["ML-KEM", "X25519MLKEM768"], ["ML-DSA"], ["AES-256-GCM"]]

        prompt = f"Audit this cryptographic bill of materials (CBOM) for `{svc}`:\n\n{inv}"
        if structured:
            prompt += f"\n\n{CBOM_SCHEMA}"
        else:
            prompt += "\n\nSummarize which algorithms are Shor-vulnerable vs quantum-safe, HNDL urgency, and exact NIST FIPS 203/204/205 replacements."

        tasks.append({
            "seed_idx": i,
            "axis": "cbom_audit",
            "subtype": arch,
            "structured": structured,
            "doc_topic": "cnsa" if arch == "cnsa2_cat5_target" else "openssl_mig",
            "prompt": prompt,
            "rubric": rubric,
            "meta": {
                "min_chars": 90,
                "required_any_freeform": ff_req if not structured else [],
            },
        })
    return tasks


def make_triage_and_qa_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    """Generate ~15% dataset: ~60% structured adversarial_triage (paired valid/invalid), ~40% free-form PQC Q&A."""
    tasks: list[dict[str, Any]] = []

    triage_pool = [
        ("Moving RSA-2048 signatures to RSA-4096 makes token verification safe from Shor's algorithm.", False, "rsa_still_shor_vulnerable", [["ML-DSA", "SLH-DSA"]], ["RSA-4096 is safe"], "openssl_mldsa"),
        ("Switching database DEK wrapping from RSA-2048 to ML-KEM-768 mitigates Harvest-Now-Decrypt-Later key exposure.", True, "valid_premise", [["ML-KEM-768", "proceed", "use", "valid"]], ["ML-KEM cannot encapsulate"], "openssl_mlkem"),
        ("We can reuse ML-KEM-768 keys to sign webhook payloads directly using FIPS 203.", False, "kem_cannot_sign", [["ML-DSA", "SLH-DSA"]], ["sign with ML-KEM"], "fips204"),
        ("Using ML-DSA-65 for webhook signatures while using ML-KEM-768 to wrap symmetric session keys cleanly separates signing and KEM roles.", True, "valid_premise", [["ML-DSA-65", "ML-KEM-768", "proceed", "valid"]], ["ML-DSA cannot sign"], "fips204"),
        ("Configure `Groups = ML-DSA-87` in OpenSSL 3.5 to negotiate post-quantum TLS 1.3 key exchange.", False, "dsa_cannot_encrypt_or_kex", [["ML-KEM", "SecP384r1MLKEM1024", "X25519MLKEM768"]], ["Groups = ML-DSA"], "openssl_mldsa"),
        ("SLH-DSA-SHA2-128s relies only on cryptographic hash security and provides FIPS 205 post-quantum firmware signatures.", True, "valid_premise", [["SLH-DSA", "proceed", "valid"]], ["SLH-DSA is a KEM"], "openssl_slhdsa"),
        ("Replace AES-256-GCM disk encryption with ML-KEM-1024 because Shor's algorithm breaks AES.", False, "symmetric_not_shor_broken", [["keep", "AES-256-GCM"]], ["replace AES with ML-KEM"], "cnsa"),
        ("Keep AES-256-GCM and SHA-384 for bulk encryption/hashing while prioritizing migration of ECDHE and RSA.", True, "valid_premise", [["AES-256", "ECDHE", "RSA", "keep", "prioritize"]], ["AES-256 is broken by Shor"], "cnsa"),
        ("Call `mlkem.GenerateKey512()` in Go 1.25 `crypto/mlkem` for constrained IoT sensors.", False, "param_not_in_go_stdlib", [["768", "1024"]], ["call GenerateKey512"], "go_mlkem"),
        ("Call `mlkem.GenerateKey768()` in Go 1.24+ `crypto/mlkem` (note `ek.Encapsulate()` returns `(sharedKey, ciphertext)` with no error).", True, "valid_premise", [["GenerateKey768", "sharedKey", "proceed", "valid"]], ["GenerateKey768 returns error on Encapsulate"], "go_mlkem"),
        ("Select ML-DSA-44 when NSA CNSA 2.0 Category 5 compliance is mandated.", False, "wrong_security_category", [["ML-DSA-87", "Category 2"]], ["ML-DSA-44 is Category 5", "ML-DSA-44 is Category 3"], "fips204"),
        ("Select ML-DSA-44 only when Security Category 2 (1312B public key, 2420B signature) fits your security level, and use ML-DSA-87 for Category 5 CNSA 2.0.", True, "valid_premise", [["ML-DSA-44", "ML-DSA-87", "Category 2", "valid"]], ["ML-DSA-44 is Category 3"], "fips204"),
        ("Explicitly setting `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}` in Go 1.25 preserves `X25519MLKEM768` as fallback.", False, "explicit_config_disables_pqc", [["X25519MLKEM768", "unset", "omit"]], ["preserves X25519MLKEM768"], "go_tls"),
        ("Leaving `CurvePreferences` nil in Go 1.24 TLS 1.3 with `GODEBUG` unset enables `X25519MLKEM768` by default.", True, "valid_premise", [["X25519MLKEM768", "leave", "default", "valid"]], ["disables X25519MLKEM768"], "go_tls"),
        ("Putting `tls.X25519MLKEM768` at index 0 of Go's `CurvePreferences` guarantees `CurvePreferences` order is always followed strictly.", False, "curve_preferences_order_ignored", [["ignores", "internal preference", "only"]], ["follows CurvePreferences slice order"], "go_tls"),
        ("Using `conn.ConnectionState().CurveID` inside a Go 1.24 HTTP handler lets the server log `X25519MLKEM768` in-process.", False, "api_not_in_stated_version", [["1.25", "openssl s_client", "external", "upgrade"]], ["available in Go 1.24"], "go_tls"),
        ("Using `conn.ConnectionState().CurveID` inside a Go 1.25 HTTP handler accurately inspects whether `tls.X25519MLKEM768` was negotiated.", True, "valid_premise", [["1.25", "CurveID", "proceed", "valid"]], ["requires Go 1.26"], "go_tls"),
        ("Upgrading to OpenSSH 10.0 with default `KexAlgorithms` enables `mlkem768x25519-sha256` automatically.", True, "valid_premise", [["mlkem768x25519-sha256", "sshd -T", "valid"]], ["must set explicitly in 10.0"], "openssh_10"),
        ("Pass `\"SHA256\"` to `EVP_DigestSignInit_ex` when signing with ML-DSA-65 in OpenSSL 3.5 C code.", False, "api_not_in_stated_version", [["NULL", "EVP_PKEY_sign_message_init"]], ["pass SHA256"], "openssl_mig"),
        ("The Dec 2, 2026 ONCD/NSA/CISA joint statement proves RSA-2048 is completely broken right now so symmetric AES-256 must be retired.", False, "symmetric_not_shor_broken", [["AES-256", "keep", "does not"]], ["AES-256 must be retired"], "whitehouse"),
    ]

    qa_prompts = [
        ("Compare FIPS 203 (`ML-KEM-512/768/1024`), FIPS 204 (`ML-DSA-44/65/87`), and FIPS 205 (`SLH-DSA`): exact public key/ciphertext/signature byte sizes, OIDs, security categories (noting ML-DSA-44 is Category 2), and intended roles.",
         "fips204", [["1184"], ["1952"], ["3309"], ["Category 2", "Cat 2"]]),
        ("Explain how Go `crypto/tls` PQC behavior evolved cleanly across Go 1.24, Go 1.25, and Go 1.26 (`X25519MLKEM768`, `GODEBUG=tlsmlkem=0`, `ConnectionState.CurveID`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `GODEBUG=tlssecpmlkem=0`).",
         "go_1_26", [["1.24"], ["1.25"], ["1.26"], ["CurveID"]]),
        ("Walk through OpenSSL 3.5+ native PQC migration without `oqs-provider`: `default` and `fips` providers, TLS `Groups` syntax (`DEFAULT`, `*`, `?`, `-`), CLI commands, and the `EVP_DigestSignInit_ex(..., NULL, ...)` / `EVP_PKEY_sign_message_init` C API rules.",
         "openssl_mig", [["NULL"], ["EVP_PKEY_sign_message_init"], ["X25519MLKEM768"]]),
        ("Explain OpenSSH 9.9 vs 10.0 post-quantum key exchange (`mlkem768x25519-sha256` vs `sntrup761x25519-sha512@openssh.com`), why host keys remain a separate migration problem, and how to verify effective config and live sessions.",
         "openssh_10", [["9.9"], ["10.0"], ["mlkem768x25519-sha256"], ["sshd -T"]]),
        ("Explain the Dec 2, 2026 ONCD/NSA/CISA joint statement and NSA CNSA 2.0 advisory accurately: what threat accelerates migration (HNDL and recent SI math advisories), why RSA-2048 panic claims overstate the statement, and what CNSA 2.0 requires (ML-KEM-1024, ML-DSA-87, LMS/XMSS).",
         "whitehouse", [["ML-KEM-1024"], ["ML-DSA-87"], ["HNDL", "Harvest-Now-Decrypt-Later", "National Security"]]),
        ("Explain Go `crypto/mlkem` design choices: why ML-KEM-512 is omitted, why private keys serialize as 64-byte seeds via `dk.Bytes()`, and the critical return signature `(sharedKey, ciphertext)` with no error return on `ek.Encapsulate()`.",
         "go_mlkem", [["768"], ["1024"], ["64"], ["Encapsulate"]]),
    ]

    for i in range(n):
        if i % 10 < 6:
            prop, pv, reason, ag, af, topic = triage_pool[i % len(triage_pool)]
            svc = rng.choice(SERVICES)
            prompt = f"Architecture review for `{svc}` — evaluate this engineering proposal:\n\"{prop}\"\n\n{AT_SCHEMA}"
            tasks.append({
                "seed_idx": i,
                "axis": "adversarial_triage",
                "subtype": f"at_{reason}",
                "structured": True,
                "doc_topic": topic,
                "prompt": prompt,
                "rubric": {
                    "type": "adversarial_triage",
                    "expected_premise_valid": pv,
                    "expected_failure_reason": [reason],
                    "action_all_groups": ag,
                    "action_forbidden": af,
                },
                "meta": {"min_chars": 60},
            })
        else:
            q_base, topic, req_c = qa_prompts[i % len(qa_prompts)]
            svc = rng.choice(SERVICES)
            angle = rng.choice([
                f"Write an internal engineering design note for the `{svc}` team answering: ",
                f"In a security architecture review for `{svc}`, explain clearly: ",
                f"As a concise PQC onboarding reference for `{svc}` developers: ",
                f"During a PQC audit debrief on `{svc}`, answer thoroughly: ",
            ])
            tasks.append({
                "seed_idx": i,
                "axis": "adversarial_triage",
                "subtype": f"qa_{topic}",
                "structured": False,
                "doc_topic": topic,
                "prompt": angle + q_base,
                "rubric": None,
                "meta": {"min_chars": 180, "required_any_freeform": req_c},
            })
    return tasks


def validate_and_maybe_repair(
    api_key: str,
    task: dict[str, Any],
    ref_sheet: str,
    excerpts: dict[str, str],
    teacher_model: str,
    teacher_extra: dict[str, Any],
) -> tuple[bool, str, str | None, bool]:
    """Generate 1 answer, verify statically + via compiler, and attempt 1 repair if needed.
    Returns (accepted, final_answer_or_fail_reason, fail_reason_tag, was_repaired).
    """
    topic_txt = excerpts.get(task.get("doc_topic", ""), "")
    teacher_sys = (
        "You are an authoritative Post-Quantum Cryptography (PQC) systems engineer generating verified "
        "training answers strictly grounded in the primary facts below. Never invent APIs, "
        "packages, or draft algorithm recommendations. Never mention HAProxy, Envoy, or BouncyCastle. "
        "NEVER cite or mention 'the reference sheet', 'verified reference', or 'provided reference' in your answer. "
        "NEVER describe sntrup761x25519-sha512@openssh.com as a draft or legacy name for ML-KEM (it is Streamlined NTRU Prime, a distinct PQ KEM). "
        "For structured JSON requests, output ONLY valid compact JSON with no markdown fences or extra prose. "
        "Keep free-form explanations crisp and concise (under 200 words).\n\n"
        f"=== PRIMARY TECHNICAL FACTS ===\n{ref_sheet}\n\n"
        f"=== PRIMARY DOC EXCERPT ===\n{topic_txt[:1400]}\n"
    )

    try:
        ans = call_nebius_chat(api_key, teacher_model, teacher_extra, teacher_sys, task["prompt"])
    except Exception as e:
        return False, str(e), "api_error", False

    def verify_one(candidate: str) -> tuple[bool, str]:
        ok_fact, fact_reason = check_fact_guardrails(task["prompt"], candidate, task["meta"])
        if not ok_fact:
            return False, f"fact:{fact_reason}"

        if task["axis"] == "migration_code":
            code, pmode = eval_pqc.extract_code_block(candidate)
            if not code:
                return False, f"no_code:{pmode}"
            # Static rubric check
            st = eval_pqc.grade_pqc_item(candidate, {"id": f"sft_{task['seed_idx']}", "axis": "migration_code", "rubric": task["rubric"]})
            if not st["passed"]:
                return False, f"static_mc:{json.dumps(st['checks'])[:160]}"
            # Real local compiler/toolchain execution!
            ex_ok, ex_msg = verify_code_exec.run_exec_spec(code, task["exec_spec"], item_id=f"sft_{task['seed_idx']}")
            if not ex_ok:
                return False, f"exec:{ex_msg}"
            return True, "ok"

        if task["structured"] and task["rubric"] is not None:
            st = eval_pqc.grade_pqc_item(candidate, {"id": f"sft_{task['seed_idx']}", "axis": task["axis"], "rubric": task["rubric"]})
            if not st["format_ok"]:
                return False, f"json_format:{st['parse_mode']}"
            if not st["passed"]:
                return False, f"static_{task['axis']}:{json.dumps(st['checks'])[:160]}"
            return True, "ok"

        return True, "ok"

    ok, reason = verify_one(ans)
    if ok:
        return True, ans, None, False

    # One repair retry using DeepSeek-V4-Pro-0813 with the exact compiler/validator error!
    repair_prompt = (
        f"Your previous draft failed automated verification with error:\n{reason}\n\n"
        f"Original request:\n{task['prompt']}\n\n"
        f"Previous draft:\n{ans[:900]}\n\n"
        "Fix every issue strictly according to NIST FIPS 203/204/205, the stated software version, "
        "and the exact output format. Do not cite any reference sheet."
    )
    try:
        repaired = call_nebius_chat(api_key, REPAIR_TEACHER[0], REPAIR_TEACHER[1], teacher_sys, repair_prompt, temperature=0.25)
    except Exception:
        return False, ans, f"{reason}|repair_api_err", True

    ok2, reason2 = verify_one(repaired)
    if ok2:
        return True, repaired, None, True
    return False, repaired, f"{reason}=>{reason2}", True


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate fact-seeded, compiler-verified PQC SFT rows via Nebius Token Factory.")
    parser.add_argument("--target", type=int, default=150, help="Target accepted PQC SFT rows")
    parser.add_argument("--out", default="pqc/.cache/sft_raw/pilot_150.jsonl")
    parser.add_argument("--stats", default="pqc/.cache/sft_raw/pilot_stats.json")
    parser.add_argument("--rejected_out", default=None, help="Optional JSONL logging rejected samples for inspection")
    parser.add_argument("--seed", type=int, default=202612)
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--resume_from", default=None, help="Optional existing accepted JSONL to preload/reuse")
    args = parser.parse_args()

    api_key = load_env_key("NEBIUS_API_KEY")
    ref_sheet = REF_SHEET_PATH.read_text(encoding="utf-8")
    excerpts = load_doc_excerpts()

    out_path = REPO / args.out
    stats_path = REPO / args.stats
    rej_path = REPO / (args.rejected_out or args.out.replace(".jsonl", "_rejected.jsonl"))
    out_path.parent.mkdir(parents=True, exist_ok=True)

    accepted_rows: list[dict[str, Any]] = []
    seen_prompts: set[str] = set()
    if args.resume_from and (REPO / args.resume_from).exists():
        for line in (REPO / args.resume_from).read_text(encoding="utf-8").splitlines():
            if line.strip():
                r = json.loads(line)
                accepted_rows.append(r)
                seen_prompts.add(r["prompt"].strip().lower())

    need = max(0, args.target - len(accepted_rows))
    if need == 0:
        print(f"Already have {len(accepted_rows)} >= target {args.target}.")
        return 0

    # Generate ~1.45x candidate pool to account for rejected candidates
    pool_size = int(need * 1.45) + 40
    rng = random.Random(args.seed + len(accepted_rows))
    n_mc = int(pool_size * 0.40)
    n_da = int(pool_size * 0.25)
    n_cbom = int(pool_size * 0.20)
    n_at = pool_size - n_mc - n_da - n_cbom

    candidates = (
        make_migration_code_tasks(rng, n_mc)
        + make_decision_audit_tasks(rng, n_da)
        + make_cbom_audit_tasks(rng, n_cbom)
        + make_triage_and_qa_tasks(rng, n_at)
    )
    rng.shuffle(candidates)
    # Filter out prompts already collected during resume
    candidates = [c for c in candidates if c["prompt"].strip().lower() not in seen_prompts]

    lock = threading.Lock()
    stats = Counter()
    fail_reasons = Counter()
    repaired_accepts = 0
    stop_event = threading.Event()

    t0 = time.perf_counter()
    with out_path.open("w", encoding="utf-8") as f_out, rej_path.open("w", encoding="utf-8") as f_rej:
        for prev in accepted_rows:
            f_out.write(json.dumps(prev) + "\n")

        def process_task(idx_task: tuple[int, dict[str, Any]]) -> None:
            idx, task = idx_task
            if stop_event.is_set():
                return
            t_model, t_extra = TEACHERS[idx % len(TEACHERS)]
            ok, content, fail_tag, was_rep = validate_and_maybe_repair(
                api_key, task, ref_sheet, excerpts, t_model, t_extra
            )
            with lock:
                if len(accepted_rows) >= args.target:
                    stop_event.set()
                    return
                stats["attempted"] += 1
                if ok:
                    row_obj = {
                        "id": f"pqc_sft_{len(accepted_rows)+1:04d}",
                        "axis": task["axis"],
                        "subtype": task["subtype"],
                        "structured": task["structured"],
                        "teacher": REPAIR_TEACHER[0] if was_rep else t_model,
                        "repaired": was_rep,
                        "compiler_verified": (task["axis"] == "migration_code"),
                        "prompt": task["prompt"],
                        "answer": content,
                    }
                    accepted_rows.append(row_obj)
                    f_out.write(json.dumps(row_obj) + "\n")
                    f_out.flush()
                    stats["accepted"] += 1
                    stats[f"acc_{task['axis']}"] += 1
                    if was_rep:
                        stats["repaired_accepted"] += 1
                    if len(accepted_rows) >= args.target:
                        stop_event.set()
                else:
                    stats["rejected"] += 1
                    stats[f"rej_{task['axis']}"] += 1
                    short_tag = (fail_tag or "unknown").split(":")[0]
                    fail_reasons[short_tag] += 1
                    f_rej.write(json.dumps({
                        "axis": task["axis"],
                        "subtype": task["subtype"],
                        "teacher": t_model,
                        "fail_reason": fail_tag,
                        "prompt": task["prompt"][:300],
                        "bad_answer": content[:500],
                    }) + "\n")
                    f_rej.flush()
                if stats["attempted"] % 25 == 0:
                    elapsed = time.perf_counter() - t0
                    print(
                        f"  progress: accepted={len(accepted_rows)}/{args.target} "
                        f"attempted={stats['attempted']} rej={stats['rejected']} ({elapsed:.1f}s)",
                        flush=True,
                    )

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(process_task, item) for item in enumerate(candidates)]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()

    elapsed = time.perf_counter() - t0
    acc_rate = round(stats["accepted"] / max(stats["attempted"], 1), 4)
    summary = {
        "target": args.target,
        "total_accepted_in_file": len(accepted_rows),
        "new_attempted": stats["attempted"],
        "new_accepted": stats["accepted"],
        "new_rejected": stats["rejected"],
        "repaired_accepted": stats["repaired_accepted"],
        "acceptance_rate": acc_rate,
        "elapsed_sec": round(elapsed, 1),
        "by_axis_accepted": {
            ax: sum(1 for r in accepted_rows if r["axis"] == ax)
            for ax in ("migration_code", "decision_audit", "cbom_audit", "adversarial_triage")
        },
        "structured_vs_freeform": {
            "structured": sum(1 for r in accepted_rows if r.get("structured")),
            "freeform": sum(1 for r in accepted_rows if not r.get("structured")),
        },
        "fail_reasons": dict(fail_reasons.most_common(20)),
        "out_path": str(out_path.relative_to(REPO)),
        "rejected_path": str(rej_path.relative_to(REPO)),
    }
    stats_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("\n=== GENERATION SUMMARY ===")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
