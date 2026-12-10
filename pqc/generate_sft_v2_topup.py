#!/usr/bin/env python3
"""Targeted Phase A top-up generator for sft_train_v2.jsonl.

Generates diverse, locally compiled/executed OpenSSL (CLI, C EVP ML-KEM/ML-DSA/SLH-DSA,
TLS Groups), OpenSSH, and concise replacement audit/CBOM/triage rows to:
  1. Rebalance migration_code away from 79% Go toward OpenSSL (~40%) and OpenSSH (~10%).
  2. Fill the 0-row C ML-KEM coverage gap safely (accepting EVP_PKEY_CTX_new or _new_from_pkey).
  3. Provide clean concise replacements for v1 rows dropped due to ref-sheet leaks,
     sntrup761 draft mislabels, or verbose essays exceeding eval token budgets.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import random
import re
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import generate_sft  # noqa: E402

REPO = Path(__file__).resolve().parent.parent

DOMAINS = [
    "payments-eu.internal", "vault-core.corp", "auth-edge.prod.net", "ledger-sync.internal",
    "gateway-us.corp", "notary-pki.internal", "telemetry-ingest.prod", "bastion-eu.internal",
    "orders-rpc.svc.local", "artifact-store.corp", "billing-hook.internal", "cluster-control.local",
]

CLI_SCENARIOS = [
    "staging deployment", "automated CI release pipeline", "rotatable TLS workload identity",
    "offline hardware-backed signing prep", "service-to-service attestation bundle",
    "compliance readiness drill", "zero-trust ingress provisioning", "package repository metadata",
    "internal mTLS bootstrap", "disaster-recovery backup manifest",
]


def make_openssl_c_mlkem_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    algs = [("ML-KEM-512", 768), ("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)]
    contexts = [
        "ephemeral envelope key transport",
        "FIPS 203 shared-secret establishment",
        "inter-service session key negotiation",
        "key-wrapping layer modernization",
        "CNSA-aligned KEM handshake helper",
        "hybrid-capable backend KEM module",
    ]
    var_styles = [
        ("ctx_enc / ctx_dec", "Use distinct encapsulation and decapsulation `EVP_PKEY_CTX` pointers cleanly freed after each phase."),
        ("ectx / dctx", "Pass `NULL` parameter arrays to `EVP_PKEY_encapsulate_init` and `EVP_PKEY_decapsulate_init`."),
        ("kctx_tx / kctx_rx", "Allocate context via `EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)` or `EVP_PKEY_CTX_new(pkey, NULL)` and check return values."),
        ("send_ctx / recv_ctx", "Populate `ct`/`ctlen` plus `ss1`/`ss1len` on encapsulate, then `ss2`/`ss2len` on decapsulate."),
    ]
    for i in range(n):
        alg, ctlen = algs[i % len(algs)]
        svc = generate_sft.SERVICES[(i * 3) % len(generate_sft.SERVICES)]
        ctx_desc = contexts[i % len(contexts)]
        vname, vhint = var_styles[(i // 3) % len(var_styles)]
        structured = (i % 5 != 0)
        prompt = (
            f"We are updating `{svc}` ({ctx_desc}) to OpenSSL 3.5+ native `{alg}` in C.\n"
            f"Write C statements ONLY (no `#include` lines, no function wrapper, and no `int main`), assuming "
            f"`EVP_PKEY *pkey` (for `{alg}`), `unsigned char ct[4096]`, `size_t ctlen`, `unsigned char ss1[64]`, "
            f"`size_t ss1len`, `unsigned char ss2[64]`, and `size_t ss2len` are already declared in scope.\n"
            f"Perform both encapsulation and decapsulation using `EVP_PKEY_encapsulate_init` / `EVP_PKEY_encapsulate` "
            f"and `EVP_PKEY_decapsulate_init` / `EVP_PKEY_decapsulate` ({vname}). {vhint}"
        )
        prompt += (
            "\n\nReturn ONLY a fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            if structured
            else "\n\nInclude the fenced ```c statements followed by a concise explanation (under 150 words)."
        )
        tasks.append({
            "seed_idx": 10000 + i,
            "axis": "migration_code",
            "subtype": "openssl_c_mlkem_kem",
            "structured": structured,
            "doc_topic": "openssl_mlkem",
            "prompt": prompt,
            "rubric": {
                "type": "migration_code",
                "language": "c",
                "required_all": [
                    "EVP_PKEY_encapsulate_init(",
                    "EVP_PKEY_encapsulate(",
                    "EVP_PKEY_decapsulate_init(",
                    "EVP_PKEY_decapsulate(",
                ],
                "required_any_groups": [["EVP_PKEY_CTX_new_from_pkey(", "EVP_PKEY_CTX_new("]],
                "forbidden_in_code": ["Kyber", "kyber", "oqs", "#include", "int main"],
            },
            "exec_spec": {"kind": "openssl_c_evp", "mode": "kem", "alg": alg, "expected_ctlen": ctlen},
            "meta": {"min_chars": 80, "max_chars": 1950},
        })
    return tasks


def make_openssl_c_sig_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    algs_mldsa = [("ML-DSA-44", 2420), ("ML-DSA-65", 3309), ("ML-DSA-87", 4627)]
    algs_all = algs_mldsa + [("SLH-DSA-SHA2-128s", 7856), ("SLH-DSA-SHA2-128f", 17088)]
    half = n // 2
    for i in range(half):
        alg, siglen = algs_all[i % len(algs_all)]
        svc = generate_sft.SERVICES[(i * 5 + 1) % len(generate_sft.SERVICES)]
        scen = CLI_SCENARIOS[i % len(CLI_SCENARIOS)]
        structured = (i % 5 != 0)
        prompt = (
            f"For `{svc}` ({scen}), replace classical RSA/ECDSA signing with `{alg}` using OpenSSL 3.5+ `EVP_DigestSignInit_ex`.\n"
            f"Write C statements ONLY (no `#include`, no wrapper function, no `int main`), assuming `EVP_PKEY *pkey` for `{alg}`, "
            f"`const unsigned char *msg`, `size_t msglen`, `unsigned char *sig`, and `size_t siglen` are already declared.\n"
            f"Use `EVP_MD_CTX_new()`, `EVP_DigestSignInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey, NULL)` (never pass a pre-hash digest like `\"SHA256\"`), "
            f"`EVP_DigestSign(...)`, and `EVP_MD_CTX_free(mdctx)`."
        )
        prompt += (
            "\n\nReturn ONLY a fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            if structured
            else "\n\nInclude the fenced ```c statements followed by a concise engineering note (under 150 words)."
        )
        tasks.append({
            "seed_idx": 11000 + i,
            "axis": "migration_code",
            "subtype": "openssl_c_digest_sign_null",
            "structured": structured,
            "doc_topic": "openssl_mldsa" if "ML-DSA" in alg else "openssl_slhdsa",
            "prompt": prompt,
            "rubric": {
                "type": "migration_code",
                "language": "c",
                "required_all": [
                    "EVP_MD_CTX_new()",
                    "re:EVP_DigestSignInit_ex\\s*\\([^)]+,\\s*NULL\\s*,\\s*NULL\\s*,",
                    "re:EVP_DigestSign\\s*\\(",
                    "EVP_MD_CTX_free(",
                ],
                "required_any_groups": [],
                "forbidden_in_code": ['"SHA256"', '"SHA-256"', '"SHA512"', "EVP_sha256", "Dilithium", "SPHINCS", "#include", "int main"],
            },
            "exec_spec": {"kind": "openssl_c_evp", "mode": "sign", "alg": alg, "expected_siglen": siglen},
            "meta": {"min_chars": 80, "max_chars": 1950},
        })

    for i in range(n - half):
        alg, siglen = algs_mldsa[i % len(algs_mldsa)]
        svc = generate_sft.SERVICES[(i * 7 + 2) % len(generate_sft.SERVICES)]
        scen = CLI_SCENARIOS[(i + 3) % len(CLI_SCENARIOS)]
        structured = (i % 5 != 0)
        prompt = (
            f"Implement pure PQ signing for `{svc}` ({scen}) in OpenSSL 3.5+ C for `{alg}` via the one-shot signature fetch API.\n"
            f"Write C statements ONLY (no `#include`, no wrapper function, no `int main`), assuming `EVP_PKEY *pkey` for `{alg}`, "
            f"`const unsigned char *msg`, `size_t msglen`, `unsigned char *sig`, and `size_t siglen` exist.\n"
            f"Call `EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)`, `EVP_SIGNATURE_fetch(NULL, \"{alg}\", NULL)`, "
            f"`EVP_PKEY_sign_message_init(...)`, `EVP_PKEY_sign(...)`, and free both handles."
        )
        prompt += (
            "\n\nReturn ONLY a fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            if structured
            else "\n\nInclude the fenced ```c statements followed by a brief summary (under 150 words)."
        )
        tasks.append({
            "seed_idx": 11500 + i,
            "axis": "migration_code",
            "subtype": "openssl_c_oneshot_fetch",
            "structured": structured,
            "doc_topic": "openssl_mldsa",
            "prompt": prompt,
            "rubric": {
                "type": "migration_code",
                "language": "c",
                "required_all": [
                    "EVP_PKEY_CTX_new_from_pkey(",
                    f'"{alg}"',
                    "EVP_SIGNATURE_fetch(",
                    "EVP_PKEY_sign_message_init(",
                    "EVP_PKEY_sign(",
                ],
                "required_any_groups": [],
                "forbidden_in_code": ['"SHA256"', "EVP_MD_CTX", "Dilithium", "#include", "int main"],
            },
            "exec_spec": {"kind": "openssl_c_evp", "mode": "sign", "alg": alg, "expected_siglen": siglen},
            "meta": {"min_chars": 80, "max_chars": 1950},
        })
    return tasks


def make_openssl_cli_and_tls_tasks(rng: random.Random, n_cli: int, n_tls: int) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    cli_kinds = [
        "openssl_cli_mlkem",
        "openssl_cli_mldsa",
        "openssl_cli_slhdsa",
        "openssl_cli_x509_mldsa",
        "openssl_cli_ca_csr_mldsa",
        "openssl_cli_pkey_inspect",
    ]
    for i in range(n_cli):
        sub = cli_kinds[i % len(cli_kinds)]
        svc = generate_sft.SERVICES[(i * 3 + 2) % len(generate_sft.SERVICES)]
        scen = CLI_SCENARIOS[i % len(CLI_SCENARIOS)]
        tag = f"{svc.replace('-', '_')}_{i}"
        structured = (i % 5 != 0)

        if sub == "openssl_cli_mlkem":
            alg = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"][(i // 6) % 3]
            priv, pub, ct, s1, s2 = f"{tag}_kem.key", f"{tag}_kem.pub", f"{tag}.ct", f"{tag}_a.ss", f"{tag}_b.ss"
            prompt = (
                f"During `{scen}` for `{svc}`, write native OpenSSL 3.5+ shell commands (without `oqs-provider`) to:\n"
                f"1) Create `{alg}` key `{priv}` and derive public `{pub}`;\n"
                f"2) Encapsulate ciphertext `{ct}` and initiator secret `{s1}` via `openssl pkeyutl -encap` (`-pubin -inkey {pub}`);\n"
                f"3) Decapsulate `{ct}` using `{priv}` into `{s2}` and confirm equality with `cmp -s {s1} {s2}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-encap", "-secret", "re:openssl\\s+pkeyutl[^\\n]*-decap"],
                "required_any_groups": [["-pubin"]],
                "forbidden_in_code": ["Kyber", "kyber", "oqs-provider", "oqsprovider", "-pkeyopt"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [priv, pub, ct, s1, s2]}
            topic = "openssl_mlkem"

        elif sub == "openssl_cli_mldsa":
            alg = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"][(i // 6) % 3]
            priv, pub, msgf, sigf = f"{tag}_dsa.pem", f"{tag}_dsa.pub", f"artifact_{i}.bin", f"artifact_{i}.sig"
            prompt = (
                f"As part of `{scen}` on `{svc}`, give native OpenSSL 3.5+ CLI commands (no `oqs-provider`, no `openssl dgst`) to "
                f"generate `{alg}` signing key `{priv}` and `{pub}`, pure-sign `{msgf}` into `{sigf}` with `openssl pkeyutl -sign -rawin`, "
                f"and verify `{sigf}` using `-pubin -inkey {pub}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-sign", "re:openssl\\s+pkeyutl[^\\n]*-verify", "-sigfile"],
                "required_any_groups": [["-rawin"]],
                "forbidden_in_code": ["Dilithium", "oqs-provider", "openssl dgst", "-pkeyopt"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {msgf: f"release-bundle-{svc}-{i}"}, "expected_files": [priv, pub, sigf]}
            topic = "openssl_mldsa"

        elif sub == "openssl_cli_slhdsa":
            alg = ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHA2-192s"][(i // 6) % 4]
            priv, pub, fwf, sigf = f"{tag}_slh.key", f"{tag}_slh.pub", f"firmware_{i}.img", f"firmware_{i}.sig"
            prompt = (
                f"For stateless hash-based release signing in `{svc}` (`{scen}`), write native OpenSSL 3.5+ shell commands to "
                f"generate `{alg}` key `{priv}` + `{pub}`, sign `{fwf}` -> `{sigf}` with `openssl pkeyutl -sign -rawin`, and verify `{sigf}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-sign", "re:openssl\\s+pkeyutl[^\\n]*-verify", "-sigfile"],
                "required_any_groups": [["-rawin"]],
                "forbidden_in_code": ["SPHINCS", "oqs-provider", "openssl dgst", "openssl slh-dsa"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {fwf: f"firmware-image-{i}"}, "expected_files": [priv, pub, sigf]}
            topic = "openssl_slhdsa"

        elif sub == "openssl_cli_x509_mldsa":
            alg = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"][(i // 6) % 3]
            keyf, crtf = f"tls_{i}.key", f"tls_{i}.crt"
            dom = DOMAINS[i % len(DOMAINS)]
            prompt = (
                f"Provision an internal TLS leaf certificate for `{dom}` (`{svc}`, `{scen}`) using OpenSSL 3.5+ native `{alg}`:\n"
                f"generate `{keyf}`, self-sign `{crtf}` (`-subj \"/CN={dom}\" -days 365`) with `openssl req -new -x509`, "
                f"and verify the chain via `openssl verify -CAfile {crtf} {crtf}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+req[^\\n]*-x509", "re:openssl\\s+verify[^\\n]*-CAfile"],
                "required_any_groups": [],
                "forbidden_in_code": ["Dilithium", "oqs-provider"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [keyf, crtf]}
            topic = "openssl_mldsa"

        elif sub == "openssl_cli_ca_csr_mldsa":
            ca_alg = "ML-DSA-87" if (i % 2 == 0) else "ML-DSA-65"
            leaf_alg = "ML-DSA-65" if (i % 2 == 0) else "ML-DSA-44"
            ca_key, ca_crt = f"ca_{i}.key", f"ca_{i}.crt"
            lf_key, lf_csr, lf_crt = f"leaf_{i}.key", f"leaf_{i}.csr", f"leaf_{i}.crt"
            dom = DOMAINS[(i + 2) % len(DOMAINS)]
            prompt = (
                f"Bootstrap a two-tier post-quantum PKI for `{svc}` (`{scen}`) with native OpenSSL 3.5+ commands:\n"
                f"1) Generate root key `{ca_key}` (`{ca_alg}`) and self-signed root cert `{ca_crt}` (`/CN={svc}-root-ca`);\n"
                f"2) Generate leaf key `{lf_key}` (`{leaf_alg}`) and CSR `{lf_csr}` (`/CN={dom}`);\n"
                f"3) Sign `{lf_csr}` -> `{lf_crt}` with `openssl x509 -req -CA {ca_crt} -CAkey {ca_key} -CAcreateserial -days 90` "
                f"and validate with `openssl verify -CAfile {ca_crt} {lf_crt}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [
                    f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(ca_alg)}",
                    f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(leaf_alg)}",
                    "re:openssl\\s+x509[^\\n]*-req",
                    "re:openssl\\s+verify[^\\n]*-CAfile",
                ],
                "required_any_groups": [["-CAcreateserial"]],
                "forbidden_in_code": ["Dilithium", "oqs-provider"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [ca_key, ca_crt, lf_key, lf_csr, lf_crt]}
            topic = "openssl_mldsa"

        else:  # openssl_cli_pkey_inspect
            alg = ["ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "SLH-DSA-SHA2-128f"][(i // 6) % 4]
            priv, pub, dump = f"insp_{i}.pem", f"insp_{i}.pub", f"insp_{i}.txt"
            prompt = (
                f"Automate a key generation and parameter audit check for `{svc}` (`{scen}`) in native OpenSSL 3.5+:\n"
                f"generate `{alg}` private key `{priv}`, extract `{pub}` via `openssl pkey -pubout`, "
                f"and write human-readable key metadata via `openssl pkey -in {priv} -text -noout > {dump}`."
            )
            rubric = {
                "type": "migration_code", "language": "shell",
                "required_all": [
                    f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}",
                    "re:openssl\\s+pkey[^\\n]*-pubout",
                    "re:openssl\\s+pkey[^\\n]*-text",
                ],
                "required_any_groups": [["-noout"]],
                "forbidden_in_code": ["Kyber", "Dilithium", "SPHINCS", "oqs-provider"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [priv, pub, dump]}
            topic = "openssl_mig"

        prompt += (
            "\n\nReturn ONLY a fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            if structured
            else "\n\nProvide the fenced ```bash commands and a brief verification note (under 140 words)."
        )
        tasks.append({
            "seed_idx": 12000 + i,
            "axis": "migration_code",
            "subtype": sub,
            "structured": structured,
            "doc_topic": topic,
            "prompt": prompt,
            "rubric": rubric,
            "exec_spec": exec_spec,
            "meta": {"min_chars": 60, "max_chars": 1950},
        })

    group_specs = [
        ("X25519MLKEM768:X25519:P-256", "X25519MLKEM768", "balanced hybrid default with X25519 and P-256 classical fallback"),
        ("SecP256r1MLKEM768:P-256:X25519", "SecP256r1MLKEM768", "FIPS-curve hybrid SecP256r1MLKEM768 primary with classical fallbacks"),
        ("SecP384r1MLKEM1024:P-384", "SecP384r1MLKEM1024", "Category-5 CNSA-aligned TLS 1.3 group policy with P-384 fallback"),
        ("*X25519MLKEM768:X25519:P-256", "X25519MLKEM768", "OpenSSL 3.5 `*` keyshare-hint syntax sending X25519MLKEM768 share first"),
        ("X25519MLKEM768:?SecP256r1MLKEM768:X25519", "X25519MLKEM768", "OpenSSL 3.5 `?` optional-group syntax tolerating older OpenSSL builds"),
        ("MLKEM768:X25519MLKEM768:X25519", "MLKEM768", "pure ML-KEM-768 and hybrid X25519MLKEM768 ahead of X25519"),
        ("MLKEM1024:SecP384r1MLKEM1024:P-384", "MLKEM1024", "CNSA-grade pure ML-KEM-1024 plus SecP384r1MLKEM1024"),
    ]
    for j in range(n_tls):
        grp, primary, rationale = group_specs[j % len(group_specs)]
        svc = generate_sft.SERVICES[(j * 4 + 3) % len(generate_sft.SERVICES)]
        dom = DOMAINS[(j * 3 + 1) % len(DOMAINS)]
        port = [443, 8443, 9443][j % 3]
        host = f"{svc}.{dom}:{port}"
        sni = f"{svc}.{dom}"
        structured = (j % 5 != 0)
        prompt = (
            f"Configure OpenSSL 3.5+ TLS 1.3 key-exchange groups for `{svc}` (`{host}`) targeting `{rationale}`.\n"
            f"Provide the `openssl.cnf` `[ssl_sect]` setting `Groups = {grp}` (with classical fallback intact) and an "
            f"`openssl s_client -connect {host} -servername {sni} -groups {primary} -brief </dev/null` verification command."
        )
        prompt += (
            "\n\nReturn ONLY fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
            if structured
            else "\n\nProvide the config and `s_client` command in fenced block(s) with a short explanation (under 140 words)."
        )
        tasks.append({
            "seed_idx": 13000 + j,
            "axis": "migration_code",
            "subtype": "openssl_tls_groups",
            "structured": structured,
            "doc_topic": "openssl_mig",
            "prompt": prompt,
            "rubric": {
                "type": "migration_code",
                "language": "config",
                "required_all": [f"re:^\\s*Groups\\s*=\\s*[^\\n]*\\b{re.escape(primary)}\\b", "openssl s_client", host],
                "required_any_groups": [["-brief", "-tls1_3"]],
                "forbidden_in_code": ["Kyber", "kyber", " -cipher "],
            },
            "exec_spec": {"kind": "openssl_tls_config", "target_host": host, "require_sclient": True},
            "meta": {"min_chars": 70, "max_chars": 1950},
        })
    return tasks


def make_openssh_diverse_tasks(rng: random.Random, n: int) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    policies = [
        ("sshd_config server policy", "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
         "server bastion hardening keeping Streamlined NTRU Prime interoperability (remember sntrup761 is NTRU Prime, NOT an ML-KEM draft)"),
        ("sshd_config strict internal policy", "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256",
         "internal server SSH migration dropping legacy SHA-1 and DH-group14"),
        ("client ~/.ssh/config Host block", "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
         "client-side SSH jump-host policy prioritizing FIPS 203 hybrid KEX"),
        ("sshd_config Match Address subnet override", "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384",
         "subnet-scoped SSH policy ensuring OpenSSH 10.0 default PQ hybrid stays first"),
    ]
    for i in range(n):
        kind_lbl, kex, desc = policies[i % len(policies)]
        svc = generate_sft.SERVICES[(i * 2 + 1) % len(generate_sft.SERVICES)]
        host = DOMAINS[(i * 5) % len(DOMAINS)]
        structured = (i % 5 != 0)
        extra_verify = "ssh -Q kex" if i % 2 == 0 else "sshd -T | grep -i kexalgorithms"
        prompt = (
            f"Hardening `{svc}` (`{host}`): write an OpenSSH 9.9+/10.0 `{kind_lbl}` snippet ({desc}) setting "
            f"`KexAlgorithms {kex}`, followed by `{extra_verify}` and `ssh -vvv` verification commands."
        )
        prompt += (
            "\n\nReturn ONLY fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            if structured
            else "\n\nProvide the fenced config + verification commands and a brief summary (under 140 words)."
        )
        tasks.append({
            "seed_idx": 14000 + i,
            "axis": "migration_code",
            "subtype": "openssh_kex",
            "structured": structured,
            "doc_topic": "openssh_10",
            "prompt": prompt,
            "rubric": {
                "type": "migration_code",
                "language": "config",
                "required_all": ["re:KexAlgorithms\\s+[^\\n]*mlkem768x25519-sha256", "ssh -vvv"],
                "required_any_groups": [["sshd -T", "ssh -Q kex"]],
                "forbidden_in_code": ["Kyber", "X25519Kyber768", "mlkem768x25519-sha512"],
            },
            "exec_spec": {"kind": "openssh_config"},
            "meta": {"min_chars": 70, "max_chars": 1950},
        })
    return tasks


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Phase A balanced OpenSSL/OpenSSH + concise PQC top-up rows.")
    parser.add_argument("--target", type=int, default=420)
    parser.add_argument("--out", default="pqc/.cache/sft_raw/pqc_v2_topup.jsonl")
    parser.add_argument("--stats", default="pqc/.cache/sft_raw/v2_topup_stats.json")
    parser.add_argument("--seed", type=int, default=20261210)
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args()

    api_key = generate_sft.load_env_key("NEBIUS_API_KEY")
    ref_sheet = generate_sft.REF_SHEET_PATH.read_text(encoding="utf-8")
    excerpts = generate_sft.load_doc_excerpts()
    rng = random.Random(args.seed)

    # Candidate breakdown designed to exceed targets comfortably even after verification filters:
    # ~210 OpenSSL + ~65 OpenSSH + ~180 concise audits/CBOM/triage = ~455 -> stop at args.target
    candidates: list[dict[str, Any]] = []
    candidates.extend(make_openssl_c_mlkem_tasks(rng, 45))
    candidates.extend(make_openssl_c_sig_tasks(rng, 60))
    candidates.extend(make_openssl_cli_and_tls_tasks(rng, 90, 45))
    candidates.extend(make_openssh_diverse_tasks(rng, 65))

    # Add concise audit / CBOM / triage replacements with strict max_chars bounds
    da_tasks = generate_sft.make_decision_audit_tasks(rng, 95)
    for t in da_tasks:
        t["seed_idx"] += 20000
        t["meta"]["max_chars"] = 1400
    cbom_tasks = generate_sft.make_cbom_audit_tasks(rng, 75)
    for t in cbom_tasks:
        t["seed_idx"] += 22000
        t["meta"]["max_chars"] = 1800
    at_tasks = generate_sft.make_triage_and_qa_tasks(rng, 55)
    for t in at_tasks:
        t["seed_idx"] += 24000
        t["meta"]["max_chars"] = 1050

    candidates.extend(da_tasks + cbom_tasks + at_tasks)
    # Shuffle carefully, but prioritize migration_code slightly or interleave cleanly so full pool runs evenly
    rng.shuffle(candidates)

    out_path = REPO / args.out
    stats_path = REPO / args.stats
    rej_path = REPO / args.out.replace(".jsonl", "_rejected.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    lock = threading.Lock()
    accepted_rows: list[dict[str, Any]] = []
    stats = Counter()
    fail_reasons = Counter()
    stop_event = threading.Event()
    t0 = time.perf_counter()

    with out_path.open("w", encoding="utf-8") as f_out, rej_path.open("w", encoding="utf-8") as f_rej:
        def process_task(idx_task: tuple[int, dict[str, Any]]) -> None:
            idx, task = idx_task
            if stop_event.is_set():
                return
            t_model, t_extra = generate_sft.TEACHERS[idx % len(generate_sft.TEACHERS)]
            ok, content, fail_tag, was_rep = generate_sft.validate_and_maybe_repair(
                api_key, task, ref_sheet, excerpts, t_model, t_extra
            )
            with lock:
                if len(accepted_rows) >= args.target:
                    stop_event.set()
                    return
                stats["attempted"] += 1
                if ok:
                    row_obj = {
                        "id": f"pqc_v2_{len(accepted_rows)+1:04d}",
                        "axis": task["axis"],
                        "subtype": task["subtype"],
                        "structured": task["structured"],
                        "teacher": generate_sft.REPAIR_TEACHER[0] if was_rep else t_model,
                        "repaired": was_rep,
                        "compiler_verified": (task["axis"] == "migration_code"),
                        "prompt": task["prompt"],
                        "answer": content,
                    }
                    accepted_rows.append(row_obj)
                    f_out.write(json.dumps(row_obj) + "\n")
                    f_out.flush()
                    stats["accepted"] += 1
                    if was_rep:
                        stats["repaired_accepted"] += 1
                    if len(accepted_rows) >= args.target:
                        stop_event.set()
                else:
                    stats["rejected"] += 1
                    short_tag = (fail_tag or "unknown").split(":")[0]
                    fail_reasons[f"{task['subtype']}:{short_tag}"] += 1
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
                        f"  top-up progress: accepted={len(accepted_rows)}/{args.target} "
                        f"attempted={stats['attempted']} rej={stats['rejected']} ({elapsed:.1f}s)",
                        flush=True,
                    )

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(process_task, item) for item in enumerate(candidates)]
            for fut in concurrent.futures.as_completed(futs):
                fut.result()

    elapsed = time.perf_counter() - t0
    summary = {
        "target": args.target,
        "accepted_total": len(accepted_rows),
        "attempted": stats["attempted"],
        "rejected": stats["rejected"],
        "repaired_accepted": stats["repaired_accepted"],
        "acceptance_rate": round(stats["accepted"] / max(stats["attempted"], 1), 4),
        "elapsed_sec": round(elapsed, 1),
        "by_axis": dict(Counter(r["axis"] for r in accepted_rows)),
        "by_subtype": dict(Counter(r["subtype"] for r in accepted_rows)),
        "fail_reasons_top20": dict(fail_reasons.most_common(20)),
        "out_path": str(out_path.relative_to(REPO)),
    }
    stats_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
