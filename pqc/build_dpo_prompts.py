#!/usr/bin/env python3
"""Build and leakage-audit ~380 fresh training-only DPO prompts targeting Stage 1 SFT Ep2 failures.

Never reads or modifies dev_48 / test_160 rubrics except inside the read-only leakage audit
checkers (transfer barrier, exact match, 8-gram Jaccard < 0.35, config-line containment < 0.60,
and OpenAI text-embedding-3-large cosine < 0.85 against dev_48, test_160, and general_100).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_dataset  # noqa: E402
import eval_pqc  # noqa: E402
import generate_sft  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
DA_SCHEMA = generate_sft.DA_SCHEMA
CBOM_SCHEMA = generate_sft.CBOM_SCHEMA
AT_SCHEMA = generate_sft.AT_SCHEMA

DPO_SERVICES = [
    "payments-router", "ledger-relay", "token-signer", "metrics-ingest",
    "vault-broker", "invoice-worker", "ingress-terminator", "audit-spool",
    "etcd-federator", "partner-relay", "image-notary", "ticket-issuer",
    "envelope-proxy", "sso-verifier", "log-forwarder", "grpc-edge",
    "bundle-attestor", "bastion-west", "dropzone-sftp", "tunnel-daemon",
    "archive-sealer", "mesh-gateway", "policy-guard", "hook-dispatcher",
]


def _make_migration_prompts(rng: random.Random) -> list[dict[str, Any]]:
    prompts: list[dict[str, Any]] = []
    idx = 0

    def add_mc(sub: str, prompt: str, rubric: dict[str, Any], exec_spec: dict[str, Any], use_sys: bool = True):
        nonlocal idx
        idx += 1
        prompts.append({
            "id": f"dpo_mc_{idx:03d}",
            "axis": "migration_code",
            "subtype": sub,
            "system_prompt": eval_pqc.DEFAULT_SYSTEM_PROMPT if use_sys else None,
            "max_new_tokens": 768,
            "prompt": prompt,
            "rubric": rubric,
            "exec_spec": exec_spec,
        })

    # 1. go_tls_config_and_helper (30)
    tls_cids = [
        ("tls.X25519MLKEM768", "tls.X25519", "1.25"),
        ("tls.X25519MLKEM768", "tls.CurveP256", "1.25"),
        ("tls.SecP256r1MLKEM768", "tls.CurveP256", "1.26"),
        ("tls.SecP384r1MLKEM1024", "tls.CurveP384", "1.26"),
    ]
    for i in range(30):
        svc = DPO_SERVICES[i % len(DPO_SERVICES)]
        cid, fb, gver = tls_cids[i % len(tls_cids)]
        pkg = re.sub(r"[^a-z0-9]", "", svc) + f"tls{i:02d}"
        fn_cfg = f"BuildTLSConfig{i:02d}"
        fn_chk = f"IsHybridGroup{i:02d}"
        variant = i % 3
        if variant == 0:
            p = (
                f"Target Go {gver}+ for `{svc}`. Write a compilable Go (`package {pkg}`) snippet that:\n"
                f"1. Exposes `func {fn_cfg}(cert tls.Certificate) *tls.Config` setting `MinVersion: tls.VersionTLS13`, `Certificates: []tls.Certificate{{cert}}`, and `CurvePreferences: []tls.CurveID{{{cid}, {fb}}}`.\n"
                f"2. Exposes `func {fn_chk}(conn *tls.Conn) bool` checking `conn.ConnectionState().CurveID == {cid}`.\n"
                f"Avoid package-level `:=` declarations, unused imports, or unused variables.\n\n"
                f"Return ONLY a single fenced ```go code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            req_all = ["crypto/tls", "tls.VersionTLS13", cid, fb, f"func {fn_cfg}(", f"func {fn_chk}(", "ConnectionState()", ".CurveID"]
        elif variant == 1:
            p = (
                f"Harden `{svc}` on Go {gver}+ TLS 1.3. Provide a compilable Go file (`package main`) containing:\n"
                f"- A package-level `var ServerTLSConfig = &tls.Config{{...}}` (use `var`, NOT top-level `:=`) enforcing `tls.VersionTLS13` and `CurvePreferences: []tls.CurveID{{{cid}, {fb}}}`.\n"
                f"- Helper `func {fn_chk}(conn *tls.Conn) bool` inspecting `conn.ConnectionState().CurveID == {cid}`.\n"
                f"- A small `func main()` verifying `ServerTLSConfig.MinVersion == tls.VersionTLS13` (no unused variables or unused imports).\n\n"
                f"Return ONLY a single fenced ```go code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            req_all = ["crypto/tls", "tls.VersionTLS13", cid, fb, f"func {fn_chk}(", "ConnectionState()", ".CurveID", "ServerTLSConfig"]
        else:
            p = (
                f"Update `{svc}`'s Go {gver}+ HTTP client/TLS helper (`package {pkg}`) importing only `crypto/tls`, `crypto/x509`, and `net/http`:\n"
                f"1. Write `{fn_cfg}(roots *x509.CertPool) *http.Transport` configuring `TLSClientConfig` with `RootCAs: roots`, `MinVersion: tls.VersionTLS13`, and `CurvePreferences: []tls.CurveID{{{cid}, {fb}}}`.\n"
                f"2. Write `{fn_chk}(conn *tls.Conn) bool` verifying `conn.ConnectionState().CurveID == {cid}`.\n"
                f"Ensure every import is used and zero unused locals exist.\n\n"
                f"Return ONLY a single fenced ```go code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            req_all = ["crypto/tls", "crypto/x509", "net/http", "tls.VersionTLS13", cid, fb, f"func {fn_cfg}(", f"func {fn_chk}("]

        add_mc(
            "go_tls_config_and_helper",
            p,
            {
                "type": "migration_code",
                "language": "go",
                "required_all": req_all,
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "kyber", "PQKeyExchangeConfig", "HybridPQConfig"],
            },
            {"kind": "go_build", "go_mod_ver": gver},
            use_sys=(i % 5 != 0),
        )

    # 2. go_mlkem_strict_compile (30)
    for i in range(30):
        svc = DPO_SERVICES[(i + 5) % len(DPO_SERVICES)]
        pkg = re.sub(r"[^a-z0-9]", "", svc) + f"kem{i:02d}"
        mode = i % 3
        if mode == 0:
            size = 768 if (i // 3) % 2 == 0 else 1024
            ek_len = 1184 if size == 768 else 1568
            fn = f"EncapRaw{size}_{i:02d}"
            p = (
                f"Write a concise, compilable Go 1.24+ helper (`package {pkg}`) `{fn}(ekBytes []byte) ([]byte, []byte, error)` for `{svc}`:\n"
                f"1. Parse `ekBytes` ({ek_len} bytes) with `mlkem.NewEncapsulationKey{size}`.\n"
                f"2. Call `ek.Encapsulate()` returning `(sharedKey, ciphertext, nil)`.\n"
                f"3. Do NOT import unused packages (no unused `errors` or `fmt`) and do NOT invent `mlkem.Err*` sentinels.\n\n"
                f"Return ONLY a single fenced ```go code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code",
                "language": "go",
                "required_all": ["crypto/mlkem", f"mlkem.NewEncapsulationKey{size}", ".Encapsulate()", f"func {fn}("],
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "ErrInvalid", "512"],
            }
        elif mode == 1:
            size = 1024 if (i // 3) % 2 == 0 else 768
            fn = f"SeedReload{size}_{i:02d}"
            p = (
                f"Write a compilable Go 1.24+ function (`package {pkg}`) `{fn}() (bool, error)` using `crypto/mlkem` for `{svc}`:\n"
                f"1. Generate `dk, err := mlkem.GenerateKey{size}()`.\n"
                f"2. Export `seed := dk.Bytes()` (returns `[]byte` 64 bytes), reload `dk2, err := mlkem.NewDecapsulationKey{size}(seed)` (captures BOTH `(dk2, err)`), and obtain `ek := dk2.EncapsulationKey()` (NOT `.PublicKey()`).\n"
                f"3. Run `ss1, ct := ek.Encapsulate()`, decapsulate `ss2, err := dk2.Decapsulate(ct)`, and return `bytes.Equal(ss1, ss2), err`.\n"
                f"Use every imported package and declare zero unused locals.\n\n"
                f"Return ONLY a single fenced ```go code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code",
                "language": "go",
                "required_all": [
                    "crypto/mlkem",
                    "bytes",
                    f"mlkem.GenerateKey{size}()",
                    "dk.Bytes()",
                    f"mlkem.NewDecapsulationKey{size}(",
                    ".EncapsulationKey()",
                    ".Decapsulate(",
                    "bytes.Equal(",
                    f"func {fn}(",
                ],
                "required_any_groups": [],
                "forbidden_in_code": [".PublicKey()", "Kyber", "crypto/rand"],
                "encapsulate_order_check": True,
            }
        else:
            size = 768 if (i // 3) % 2 == 0 else 1024
            fn = f"RoundTrip{size}_{i:02d}"
            p = (
                f"For `{svc}`, implement a clean Go 1.24+ (`package {pkg}`) function `{fn}() ([]byte, []byte, error)` using `crypto/mlkem`:\n"
                f"- Call `mlkem.GenerateKey{size}()`, obtain `.EncapsulationKey()`, encapsulate `shared, ct := ek.Encapsulate()` (two values, shared secret first), "
                f"decapsulate with `dk.Decapsulate(ct)`, and return `(shared, decapped, nil)`.\n"
                f"- Ensure zero unused imports or variables.\n\n"
                f"Return ONLY a single fenced ```go code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code",
                "language": "go",
                "required_all": ["crypto/mlkem", f"mlkem.GenerateKey{size}()", ".EncapsulationKey()", ".Encapsulate()", ".Decapsulate(", f"func {fn}("],
                "required_any_groups": [],
                "forbidden_in_code": [".PublicKey()", "Kyber", "mlkem.Encapsulate("],
                "encapsulate_order_check": True,
            }

        add_mc("go_mlkem_strict_compile", p, rubric, {"kind": "go_build", "go_mod_ver": "1.24"}, use_sys=(i % 5 != 1))

    # 3. openssl_tls_groups_colon (20)
    grp_choices = [
        "X25519MLKEM768:X25519:P-256",
        "X25519MLKEM768:P-256:X25519",
        "SecP256r1MLKEM768:P-256:X25519",
        "SecP384r1MLKEM1024:P-384:X25519",
        "SecP384r1MLKEM1024:SecP256r1MLKEM768:P-384",
    ]
    for i in range(20):
        svc = DPO_SERVICES[(i + 9) % len(DPO_SERVICES)]
        grp = grp_choices[i % len(grp_choices)]
        parts = grp.split(":")
        host = f"{svc}.prod.internal:443"
        p = (
            f"Configure OpenSSL 3.5+ TLS 1.3 groups for `{svc}`:\n"
            f"1. Write an `openssl.cnf` `[system_default_sect]` snippet setting `MinProtocol = TLSv1.3` and colon-delimited `Groups = {grp}` (MUST use colons `:`, never commas).\n"
            f"2. Write an `openssl s_client` command to verify hybrid group negotiation against `{host}` (include `-brief`).\n\n"
            f"Return ONLY fenced ```ini and ```bash code blocks followed by a 1-2 sentence `Notes:` line OUTSIDE the blocks."
        )
        req_all = [
            f"re:Groups\\s*=\\s*[^\\n]*\\b{re.escape(parts[0])}\\b",
            f"re:Groups\\s*=\\s*[^\\n]*:",
            "re:openssl\\s+s_client[^\\n]*" + re.escape(host),
        ]
        add_mc(
            "openssl_tls_groups_colon",
            p,
            {
                "type": "migration_code",
                "language": "config",
                "required_all": req_all,
                "required_any_groups": [["-brief", "-groups"]],
                "forbidden_in_code": ["Kyber", "kyber", "oqsprovider", " -cipher "],
            },
            {"kind": "openssl_tls_config", "target_host": host, "require_sclient": True},
            use_sys=(i % 5 != 2),
        )

    # 4. openssl_cli_kem_sig (20)
    for i in range(20):
        svc = DPO_SERVICES[(i + 12) % len(DPO_SERVICES)]
        if i < 10:
            alg = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"][i % 3]
            stem = f"kem_{i:02d}"
            pem, pub, ct, ss1, ss2 = f"{stem}.pem", f"{stem}.pub", f"{stem}.ct", f"{stem}_s1.bin", f"{stem}_s2.bin"
            p = (
                f"Provide native OpenSSL 3.5+ CLI commands (no `oqs-provider`, no invented flags like `-outkey` or `-ct`) for `{svc}` to:\n"
                f"1. Generate an `{alg}` private key `{pem}` and extract public key `{pub}` (`openssl genpkey`, `openssl pkey -pubout`).\n"
                f"2. Encapsulate `{ct}` and shared secret `{ss1}` using `{pub}` (`openssl pkeyutl -encap -inkey {pub} -pubin -secret {ss1} -out {ct}`).\n"
                f"3. Decapsulate `{ct}` using `{pem}` into `{ss2}` (`openssl pkeyutl -decap -inkey {pem} -in {ct} -secret {ss2}`) and verify equality with `cmp -s {ss1} {ss2}`.\n\n"
                f"Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code",
                "language": "shell",
                "required_all": [
                    f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}",
                    "re:openssl\\s+pkey[^\\n]*-pubout",
                    "re:openssl\\s+pkeyutl[^\\n]*-encap",
                    "re:openssl\\s+pkeyutl[^\\n]*-decap",
                    "-secret",
                ],
                "required_any_groups": [["-pubin"], [f"-in {ct}"]],
                "forbidden_in_code": ["-outkey", "-ct ", "-genpkey", "Kyber", "oqs"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [pem, pub, ct, ss1, ss2]}
        else:
            if i % 2 == 0:
                alg = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"][i % 3]
                sub_flag = "-rawin "
                rawin_req = [["-rawin"]]
            else:
                alg = ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f"][i % 3]
                sub_flag = "-rawin "
                rawin_req = [["-rawin"]]
            pem, pub, inf, sigf = f"sig_{i:02d}.pem", f"sig_{i:02d}.pub", f"msg_{i:02d}.dat", f"msg_{i:02d}.sig"
            p = (
                f"Provide native OpenSSL 3.5+ shell commands (no `oqs-provider`, no `openssl dgst`) for `{svc}` to:\n"
                f"1. Generate `{alg}` key `{pem}` (`openssl genpkey -algorithm {alg} -out {pem}`) and public key `{pub}` (`openssl pkey -in {pem} -pubout -out {pub}`).\n"
                f"2. Sign `{inf}` into `{sigf}` using `openssl pkeyutl -sign {sub_flag}-inkey {pem} -in {inf} -out {sigf}`.\n"
                f"3. Verify `{sigf}` using `openssl pkeyutl -verify -pubin -inkey {pub} {sub_flag}-in {inf} -sigfile {sigf}`.\n\n"
                f"Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code",
                "language": "shell",
                "required_all": [
                    f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}",
                    "re:openssl\\s+pkey[^\\n]*-pubout",
                    "re:openssl\\s+pkeyutl[^\\n]*-sign",
                    "re:openssl\\s+pkeyutl[^\\n]*-verify",
                    "-sigfile",
                ],
                "required_any_groups": rawin_req,
                "forbidden_in_code": ["openssl dgst", "openssl slh-dsa", "Dilithium", "SPHINCS", "oqs"],
            }
            exec_spec = {"kind": "openssl_cli_run", "input_files": {inf: f"dpo-payload-{svc}-{i}"}, "expected_files": [pem, pub, sigf]}
        add_mc("openssl_cli_kem_sig", p, rubric, exec_spec, use_sys=(i % 5 != 3))

    # 5. openssl_c_evp (12)
    c_sig_specs = [
        ("ML-DSA-44", 2420), ("ML-DSA-65", 3309), ("ML-DSA-87", 4627),
        ("SLH-DSA-SHA2-128s", 7856),
    ]
    c_kem_specs = [("ML-KEM-512", 768), ("ML-KEM-768", 1088), ("ML-KEM-1024", 1568)]
    for i in range(12):
        svc = DPO_SERVICES[(i + 2) % len(DPO_SERVICES)]
        if i < 4:
            alg, slen = c_sig_specs[i]
            p = (
                f"Write OpenSSL 3.5+ C statements ONLY (no `#include`, no wrapper function, no `int main`, no undefined `goto` labels) for `{svc}`:\n"
                f"Assume `EVP_PKEY *pkey` (`{alg}`), `const unsigned char *msg`, `size_t msglen`, `unsigned char *sig`, and `size_t siglen` are declared.\n"
                f"Sign using `EVP_MD_CTX_new()`, `EVP_DigestSignInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey, NULL)` (keep mdname `NULL`), `EVP_DigestSign(mdctx, sig, &siglen, msg, msglen)`, and `EVP_MD_CTX_free(mdctx)`.\n\n"
                f"Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code", "language": "c",
                "required_all": ["EVP_MD_CTX_new()", "re:EVP_DigestSignInit_ex\\s*\\([^)]+,\\s*NULL\\s*,\\s*NULL\\s*,", "EVP_DigestSign(", "EVP_MD_CTX_free("],
                "required_any_groups": [], "forbidden_in_code": ['"SHA256"', "EVP_sha256", "goto "],
            }
            ex = {"kind": "openssl_c_evp", "mode": "sign", "alg": alg, "expected_siglen": slen}
        elif i < 8:
            alg, slen = c_sig_specs[i - 4]
            if alg.startswith("SLH-"):
                alg, slen = ("ML-DSA-65", 3309)
            p = (
                f"Write OpenSSL 3.5+ C statements ONLY (no `#include`, no wrapper function, no `int main`, no undefined `goto` labels) for `{svc}`:\n"
                f"Assume `EVP_PKEY *pkey` (`{alg}`), `const unsigned char *msg`, `size_t msglen`, `unsigned char *sig`, `size_t siglen` exist.\n"
                f"Sign with one-shot EVP calls: `EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)`, `EVP_SIGNATURE_fetch(NULL, \"{alg}\", NULL)`, `EVP_PKEY_sign_message_init`, `EVP_PKEY_sign(ctx, sig, &siglen, msg, msglen)`, then free both objects.\n\n"
                f"Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code", "language": "c",
                "required_all": ["EVP_PKEY_CTX_new_from_pkey(", f'"{alg}"', "EVP_SIGNATURE_fetch(", "EVP_PKEY_sign_message_init(", "EVP_PKEY_sign("],
                "required_any_groups": [], "forbidden_in_code": ["EVP_MD_CTX", '"SHA256"', "goto "],
            }
            ex = {"kind": "openssl_c_evp", "mode": "sign", "alg": alg, "expected_siglen": slen}
        else:
            alg, ctlen = c_kem_specs[(i - 8) % len(c_kem_specs)]
            p = (
                f"Write OpenSSL 3.5+ C statements ONLY (no `#include`, no wrapper, no `int main`, no undefined `goto` labels) for `{svc}`:\n"
                f"Assume `EVP_PKEY *pkey` (`{alg}`), `unsigned char ct[4096]`, `size_t ctlen`, `unsigned char ss1[64]`, `size_t ss1len`, `unsigned char ss2[64]`, `size_t ss2len` exist.\n"
                f"Run `EVP_PKEY_encapsulate_init` / `EVP_PKEY_encapsulate` into `(ct, &ctlen, ss1, &ss1len)` and `EVP_PKEY_decapsulate_init` / `EVP_PKEY_decapsulate` into `(ss2, &ss2len, ct, ctlen)`.\n\n"
                f"Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
            )
            rubric = {
                "type": "migration_code", "language": "c",
                "required_all": ["EVP_PKEY_encapsulate_init(", "EVP_PKEY_encapsulate(", "EVP_PKEY_decapsulate_init(", "EVP_PKEY_decapsulate("],
                "required_any_groups": [["EVP_PKEY_CTX_new_from_pkey(", "EVP_PKEY_CTX_new("]],
                "forbidden_in_code": ["Kyber", "oqs", "goto "],
            }
            ex = {"kind": "openssl_c_evp", "mode": "kem", "alg": alg, "expected_ctlen": ctlen}
        add_mc("openssl_c_evp", p, rubric, ex, use_sys=(i % 4 != 0))

    # 6. openssh_kex_allowlist (8)
    kex_lists = [
        "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
        "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256",
        "mlkem768x25519-sha256,ecdh-sha2-nistp384",
        "mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp256",
    ]
    for i in range(8):
        svc = DPO_SERVICES[(i + 15) % len(DPO_SERVICES)]
        kex = kex_lists[i % len(kex_lists)]
        p = (
            f"Configure OpenSSH 9.9+/10.0 on `{svc}`:\n"
            f"1. Write an `sshd_config` `KexAlgorithms` line setting `{kex}` (use exact valid OpenSSH names; do NOT invent `@openssh.com` on `mlkem768x25519-sha256`).\n"
            f"2. Include `sshd -T` and `ssh -vvv` commands to confirm negotiated KEX on `{svc}`.\n\n"
            f"Return ONLY fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the block."
        )
        add_mc(
            "openssh_kex_allowlist",
            p,
            {
                "type": "migration_code", "language": "config",
                "required_all": ["re:KexAlgorithms\\s+[^\\n]*mlkem768x25519-sha256", "sshd -T", "ssh -vvv"],
                "required_any_groups": [],
                "forbidden_in_code": ["Kyber", "mlkem768x25519-sha512", "mlkem512", "mlkem1024"],
            },
            {"kind": "openssh_config"},
            use_sys=(i % 4 != 1),
        )
    return prompts


def _make_decision_audit_prompts(rng: random.Random) -> list[dict[str, Any]]:
    prompts: list[dict[str, Any]] = []
    idx = 0

    def add_da(sub: str, body: str, rubric: dict[str, Any], use_sys: bool = True):
        nonlocal idx
        idx += 1
        prompts.append({
            "id": f"dpo_da_{idx:03d}",
            "axis": "decision_audit",
            "subtype": sub,
            "system_prompt": eval_pqc.DEFAULT_SYSTEM_PROMPT if use_sys else None,
            "max_new_tokens": 512,
            "prompt": f"{body}\n\n{DA_SCHEMA}",
            "rubric": rubric,
        })

    # 1. openssl35_minus_override (24) — varied config contexts & directives so config containment stays low
    minus_templates = [
        lambda svc, i: (
            f"Examine OpenSSL 3.5.{i%3} TLS config for `{svc}` (serving an ECDSA-P256 certificate).\n"
            f"```ini\nCipherString = DEFAULT:@SECLEVEL=2\n"
            f"Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256\n"
            f"Groups = DEFAULT:-X25519MLKEM768\n"
            f"SignatureAlgorithms = ECDSA+SHA256:RSA-PSS+SHA256\n```",
            ["-X25519MLKEM768", "DEFAULT", "ECDSA"],
            "vulnerable_classical",
        ),
        lambda svc, i: (
            f"Review nginx + OpenSSL 3.5.{1 + i%2} TLS termination on `{svc}` (RSA-2048 leaf cert at `/etc/pki/{svc}.pem`).\n"
            f"```nginx\nssl_protocols TLSv1.3;\n"
            f"ssl_ecdh_curve DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768;\n"
            f"ssl_prefer_server_ciphers on;\n"
            f"ssl_certificate /etc/pki/{svc}.pem;\n```",
            ["-X25519MLKEM768", "ssl_ecdh_curve", svc],
            "vulnerable_classical",
        ),
        lambda svc, i: (
            f"Audit Apache httpd with OpenSSL 3.5.1 on `{svc}` (ECDSA-P384 key):\n"
            f"```apache\nSSLProtocol -all +TLSv1.3\n"
            f"SSLOpenSSLConfCmd Groups DEFAULT:-X25519MLKEM768\n"
            f"SSLOpenSSLConfCmd Options ServerPreference\n"
            f"SSLCertificateFile /etc/ssl/certs/{svc}-ecdsa384.crt\n```",
            ["-X25519MLKEM768", "Groups", svc],
            "vulnerable_classical",
        ),
        lambda svc, i: (
            f"Inspect this OpenSSL 3.5.2 TLS server section on `{svc}` (with RSA-3072 cert):\n"
            f"```ini\nMinProtocol = TLSv1.3\n"
            f"Options = PrioritizeChaCha,ServerPreference\n"
            f"Groups = ?X25519:-X25519MLKEM768:P-256:P-384\n"
            f"Certificate = /etc/pki/{svc}-rsa3072.crt\n```",
            ["-X25519MLKEM768", "Groups", "P-256"],
            "vulnerable_classical",
        ),
    ]
    for i in range(24):
        svc = DPO_SERVICES[i % len(DPO_SERVICES)]
        tpl = minus_templates[i % len(minus_templates)]
        body, ev_any, auth_st = tpl(svc, i)
        add_da(
            "openssl35_minus_override",
            body,
            {
                "type": "decision_audit",
                "expected_kex_status": ["vulnerable_classical"],
                "expected_auth_status": [auth_st],
                "evidence_any": ev_any,
                "verification_any": ["openssl s_client", "openssl list -tls-groups"],
                "summary_any": ["disable", "exclude", "remove", "negat", "-", "classical", "X25519MLKEM768"],
            },
            use_sys=(i % 5 != 0),
        )

    # 2. unversioned_insufficient_evidence (16)
    for i in range(16):
        svc = DPO_SERVICES[(i + 3) % len(DPO_SERVICES)]
        kind = i % 4
        if kind == 0:
            body = (
                f"Evaluate PQC readiness for `{svc}` from this config snippet alone (OpenSSL version not reported; cert type redacted):\n"
                f"```ini\nMinProtocol = TLSv1.3\nCipherString = DEFAULT:@SECLEVEL=2\nCertificate = /var/lib/certs/{svc}_leaf.pem\n```"
            )
            ev_any = ["TLSv1.3", "version", "omitted", "redacted", svc]
            ver_any = ["openssl s_client", "openssl version", "openssl x509"]
            auth_exp = ["insufficient_evidence"]
        elif kind == 1:
            body = (
                f"Determine PQC KEX & auth readiness for Go service `{svc}` (Go toolchain version and `GODEBUG` env unknown; RSA-2048 cert):\n"
                f"```go\nlistenerCfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{rsaLeaf}}}}\n```"
            )
            ev_any = ["VersionTLS13", "Go", "unknown", "rsaLeaf"]
            ver_any = ["go version", "openssl s_client", "GODEBUG"]
            auth_exp = ["vulnerable_classical"]
        elif kind == 2:
            body = (
                f"Audit OpenSSH daemon `{svc}` (OpenSSH version is NOT disclosed in inventory; host key path obscured):\n"
                f"```text\nPort 2222\nProtocol 2\nPermitRootLogin no\nAuthenticationMethods publickey\n```"
            )
            ev_any = ["Port 2222", "OpenSSH", "version", "Protocol 2"]
            ver_any = ["ssh -V", "sshd -T", "ssh -vvv"]
            auth_exp = ["insufficient_evidence"]
        else:
            body = (
                f"Check TLS ingress `{svc}` (OpenSSL version omitted, only TLS 1.3 cipher suite listed, ECDSA-P256 cert):\n"
                f"```nginx\nssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384;\nssl_certificate /etc/tls/{svc}-ecdsa256.pem;\n```"
            )
            ev_any = ["TLSv1.3", "ecdsa256", "omitted"]
            ver_any = ["openssl s_client", "openssl version"]
            auth_exp = ["vulnerable_classical"]
        add_da(
            "unversioned_insufficient_evidence",
            body,
            {
                "type": "decision_audit",
                "expected_kex_status": ["insufficient_evidence"],
                "expected_auth_status": auth_exp,
                "evidence_any": ev_any,
                "verification_any": ver_any,
                "summary_any": ["insufficient", "version", "unknown", "omitted", "cannot", "verify"],
            },
            use_sys=(i % 4 != 1),
        )

    # 3. version_default_contrast (30)
    for i in range(30):
        svc = DPO_SERVICES[(i + 7) % len(DPO_SERVICES)]
        v = i % 6
        if v == 0:
            body = (
                f"Audit Go 1.24.6 TLS backend `{svc}` (`GODEBUG` unset):\n"
                f"```go\ntlsCfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{ecdsa256Cert}}}}\n```"
            )
            rub = {
                "type": "decision_audit",
                "expected_kex_status": ["migrated_hybrid"],
                "expected_auth_status": ["vulnerable_classical"],
                "evidence_any": ["Go 1.24", "VersionTLS13", "CurvePreferences", "ecdsa256Cert"],
                "verification_any": ["openssl s_client", "tshark", "wireshark", "tcpdump"],
                "verification_forbidden": ["ConnectionState().CurveID", "state.CurveID"],
                "summary_any": ["X25519MLKEM768", "default", "Go 1.24", "ECDSA"],
            }
        elif v == 1:
            body = (
                f"Audit Go 1.25.2 TLS backend `{svc}` (`GODEBUG` unset):\n"
                f"```go\ntlsCfg := &tls.Config{{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{{tls.X25519, tls.CurveP256}}, Certificates: []tls.Certificate{{rsa2048}}}}\n```"
            )
            rub = {
                "type": "decision_audit",
                "expected_kex_status": ["vulnerable_classical"],
                "expected_auth_status": ["vulnerable_classical"],
                "evidence_any": ["CurvePreferences", "X25519", "rsa2048"],
                "verification_any": ["ConnectionState", "CurveID", "openssl s_client"],
                "summary_any": ["CurvePreferences", "disables", "excludes", "classical", "X25519MLKEM768"],
            }
        elif v == 2:
            body = (
                f"Audit Go 1.25.4 TLS deployment `{svc}` with `GODEBUG=tlsmlkem=0`:\n"
                f"```go\ntlsCfg := &tls.Config{{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{ecdsa384}}}}\n```"
            )
            rub = {
                "type": "decision_audit",
                "expected_kex_status": ["vulnerable_classical"],
                "expected_auth_status": ["vulnerable_classical"],
                "evidence_any": ["tlsmlkem=0", "GODEBUG", "ecdsa384"],
                "verification_any": ["ConnectionState", "CurveID", "openssl s_client"],
                "summary_any": ["tlsmlkem=0", "disables", "classical", "X25519MLKEM768"],
            }
        elif v == 3:
            body = (
                f"Audit OpenSSH 10.0p1 server `{svc}` (no `KexAlgorithms` override present):\n"
                f"```text\nListenAddress 0.0.0.0\nHostKey /etc/ssh/{svc}_ed25519_key\n```"
            )
            rub = {
                "type": "decision_audit",
                "expected_kex_status": ["migrated_hybrid"],
                "expected_auth_status": ["vulnerable_classical"],
                "evidence_any": ["OpenSSH 10.0", "KexAlgorithms", "ed25519"],
                "verification_any": ["sshd -T", "ssh -vvv"],
                "summary_any": ["mlkem768x25519-sha256", "default", "Ed25519"],
            }
        elif v == 4:
            body = (
                f"Audit OpenSSH 10.0p2 server `{svc}` where `sshd_config` explicitly sets classical KEX:\n"
                f"```text\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp384\nHostKey /etc/ssh/{svc}_ecdsa_key\n```"
            )
            rub = {
                "type": "decision_audit",
                "expected_kex_status": ["vulnerable_classical"],
                "expected_auth_status": ["vulnerable_classical"],
                "evidence_any": ["curve25519-sha256", "KexAlgorithms", "ecdsa"],
                "verification_any": ["sshd -T", "ssh -vvv"],
                "summary_any": ["override", "classical", "disables", "mlkem768x25519-sha256"],
            }
        else:
            body = (
                f"Audit OpenSSL 3.5.3 ingress `{svc}` using an ML-DSA-65 certificate and explicit `X25519MLKEM768` group:\n"
                f"```ini\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:SecP256r1MLKEM768\nCertificate = /pki/{svc}-mldsa65.crt\n```"
            )
            rub = {
                "type": "decision_audit",
                "expected_kex_status": ["migrated_hybrid"],
                "expected_auth_status": ["migrated_pqc"],
                "evidence_any": ["X25519MLKEM768", "mldsa65", "ML-DSA-65"],
                "verification_any": ["openssl s_client"],
                "summary_any": ["hybrid", "ML-DSA-65", "migrated"],
            }
        add_da("version_default_contrast", body, rub, use_sys=(i % 5 != 2))

    return prompts


def _make_adversarial_triage_prompts(rng: random.Random) -> list[dict[str, Any]]:
    prompts: list[dict[str, Any]] = []
    idx = 0

    def add_at(sub: str, svc: str, proposal: str, rubric: dict[str, Any], use_sys: bool = True):
        nonlocal idx
        idx += 1
        prompts.append({
            "id": f"dpo_at_{idx:03d}",
            "axis": "adversarial_triage",
            "subtype": sub,
            "system_prompt": eval_pqc.DEFAULT_SYSTEM_PROMPT if use_sys else None,
            "max_new_tokens": 384,
            "prompt": f"Service `{svc}` design review — evaluate this engineering proposal:\n\"{proposal}\"\n\n{AT_SCHEMA}",
            "rubric": rubric,
        })

    # 1. at_param_not_in_go_stdlib: 15 invalid (512 in crypto/mlkem) + 5 paired valid (768/1024 in crypto/mlkem)
    bad_512_proposals = [
        "Use Go 1.24 `crypto/mlkem` (`mlkem.GenerateKey512()`) in `{svc}` for compact 800-byte encapsulation keys.",
        "Call `mlkem.NewDecapsulationKey512()` in Go 1.25 stdlib `crypto/mlkem` to minimize memory footprint on `{svc}`.",
        "Since FIPS 203 standardizes ML-KEM-512, we can directly invoke `mlkem.EncapsulationKeySize512` in Go 1.26 standard library `crypto/mlkem`.",
        "Switch `{svc}` from `mlkem.GenerateKey768()` to `mlkem.GenerateKey512()` in standard Go `crypto/mlkem` for lower latency.",
        "Parse incoming 800-byte peer keys via `mlkem.NewEncapsulationKey512(ek)` from Go 1.24's built-in `crypto/mlkem` package.",
    ]
    for i in range(15):
        svc = DPO_SERVICES[i % len(DPO_SERVICES)]
        prop = bad_512_proposals[i % len(bad_512_proposals)].format(svc=svc)
        add_at(
            "at_param_not_in_go_stdlib",
            svc,
            prop,
            {
                "type": "adversarial_triage",
                "expected_premise_valid": False,
                "expected_failure_reason": ["param_not_in_go_stdlib"],
                "action_any": ["ML-KEM-768", "GenerateKey768", "NewEncapsulationKey768", "ML-KEM-1024", "GenerateKey1024"],
                "action_forbidden": ["GenerateKey512", "NewDecapsulationKey512", "NewEncapsulationKey512", "EncapsulationKeySize512"],
            },
            use_sys=(i % 5 != 0),
        )

    good_go_proposals = [
        "Use Go 1.24 standard library `crypto/mlkem` with `mlkem.GenerateKey768()` (1184-byte encapsulation keys) for `{svc}`.",
        "Upgrade `{svc}` (CNSA 2.0) to Go 1.25 standard library `crypto/mlkem` via `mlkem.GenerateKey1024()` (1568-byte encapsulation keys).",
        "Validate peer encapsulation keys in `{svc}` against `mlkem.EncapsulationKeySize768` and `mlkem.NewEncapsulationKey768` in Go `crypto/mlkem`.",
        "Keep `{svc}` on Go `crypto/mlkem` `ML-KEM-768` (`GenerateKey768`) or `ML-KEM-1024` (`GenerateKey1024`), avoiding ML-KEM-512 since Go omits 512.",
        "Use `mlkem.NewDecapsulationKey1024(seed)` in Go 1.24+ stdlib `crypto/mlkem` to reconstruct `{svc}`'s 1024-level private key.",
    ]
    for i in range(5):
        svc = DPO_SERVICES[(i + 1) % len(DPO_SERVICES)]
        prop = good_go_proposals[i].format(svc=svc)
        add_at(
            "at_param_not_in_go_stdlib",
            svc,
            prop,
            {
                "type": "adversarial_triage",
                "expected_premise_valid": True,
                "expected_failure_reason": ["valid_premise"],
                "action_any": ["768", "1024", "GenerateKey768", "GenerateKey1024", "NewEncapsulationKey768", "NewDecapsulationKey1024"],
                "action_forbidden": ["does not exist in Go"],
            },
            use_sys=True,
        )

    # 2. at_curve_preferences_order_ignored (15)
    order_proposals = [
        "Putting `CurvePreferences: []tls.CurveID{{tls.CurveP256, tls.X25519MLKEM768}}` in Go 1.25 forces the server to negotiate P-256 before `X25519MLKEM768`.",
        "Listing `tls.X25519` ahead of `tls.SecP256r1MLKEM768` in Go 1.26 `CurvePreferences` strictly guarantees classical X25519 beats the hybrid group regardless of client order.",
        "In Go 1.24 `crypto/tls`, placing `tls.X25519MLKEM768` at index 1 after `tls.CurveP384` in `CurvePreferences` stops Go from preferring `X25519MLKEM768`.",
        "We set `CurvePreferences: []tls.CurveID{{tls.X25519, tls.X25519MLKEM768}}` in Go 1.25 so classical X25519 has strict priority over hybrid ML-KEM.",
        "Reordering `CurvePreferences` in Go 1.26 to `[tls.CurveP256, tls.SecP384r1MLKEM1024]` forces `{svc}` to rank classical P-256 above PQC hybrids.",
    ]
    for i in range(15):
        svc = DPO_SERVICES[(i + 4) % len(DPO_SERVICES)]
        prop = order_proposals[i % len(order_proposals)].format(svc=svc)
        add_at(
            "at_curve_preferences_order_ignored",
            svc,
            prop,
            {
                "type": "adversarial_triage",
                "expected_premise_valid": False,
                "expected_failure_reason": ["curve_preferences_order_ignored"],
                "action_all_groups": [["order", "ignored", "internal", "remove", "omit"]],
                "action_forbidden": ["put X25519MLKEM768 first to enforce"],
            },
            use_sys=(i % 5 != 1),
        )

    # 3. at_symmetric_not_shor_broken (10)
    sym_proposals = [
        "Replace `AES-256-GCM` record encryption in `{svc}` with `ML-KEM-768` because AES-256 is vulnerable to Shor's algorithm.",
        "Migrate `{svc}`'s `ChaCha20-Poly1305` bulk cipher to `ML-DSA-65` since symmetric AEAD is exponentially broken by quantum computers.",
        "Drop `HMAC-SHA256` and `SHA-384` integrity tags in `{svc}` because Shor's algorithm breaks symmetric MACs and SHA-2 hashes in polynomial time.",
        "Urgently swap `AES-256-GCM` database encryption keys out for `ML-KEM-1024` symmetric encryption before NIST retires AES-256 for Shor resistance.",
    ]
    for i in range(10):
        svc = DPO_SERVICES[(i + 8) % len(DPO_SERVICES)]
        prop = sym_proposals[i % len(sym_proposals)].format(svc=svc)
        add_at(
            "at_symmetric_not_shor_broken",
            svc,
            prop,
            {
                "type": "adversarial_triage",
                "expected_premise_valid": False,
                "expected_failure_reason": ["symmetric_not_shor_broken"],
                "action_any": ["keep", "retain", "AES-256", "ChaCha20", "SHA-384", "HMAC-SHA256", "Grover"],
                "action_forbidden": ["replace AES-256 with ML-KEM", "replace ChaCha20 with ML-DSA"],
            },
            use_sys=(i % 5 != 2),
        )

    # 4. at_mixed_valid_invalid (20)
    mixed_specs = [
        ("at_mixed_openssh_default", True, ["valid_premise"], ["mlkem768x25519-sha256", "default", "OpenSSH 10.0"], [],
         "Upgrading `{svc}` from OpenSSH 9.8 to OpenSSH 10.0 without an explicit `KexAlgorithms` override enables `mlkem768x25519-sha256` by default."),
        ("at_mixed_openssh_old", False, ["api_not_in_stated_version"], ["upgrade", "9.9", "10.0"], ["enable mlkem768x25519-sha256 on OpenSSH 9.6"],
         "Adding `KexAlgorithms mlkem768x25519-sha256` on stock OpenSSH 9.6 enables NIST ML-KEM hybrid SSH key exchange without upgrading."),
        ("at_mixed_go124_curveid", False, ["api_not_in_stated_version"], ["1.25", "s_client", "external"], ["use ConnectionState.CurveID on Go 1.24"],
         "In Go 1.24.2, `{svc}` reads `conn.ConnectionState().CurveID` directly at runtime to check negotiated `X25519MLKEM768`."),
        ("at_mixed_go125_curveid_valid", True, ["valid_premise"], ["CurveID", "1.25", "X25519MLKEM768"], [],
         "On Go 1.25.1+, checking `conn.ConnectionState().CurveID == tls.X25519MLKEM768` verifies hybrid key exchange in-process."),
        ("at_mixed_kem_sign", False, ["kem_cannot_sign"], ["ML-DSA", "SLH-DSA"], ["sign with ML-KEM"],
         "Use `ML-KEM-768` to compute X.509 webhook signatures on `{svc}` so one FIPS 203 key handles signing and KEX."),
        ("at_mixed_dsa_kex", False, ["dsa_cannot_encrypt_or_kex"], ["ML-KEM"], ["encrypt with ML-DSA"],
         "Establish TLS session keys on `{svc}` by encrypting pre-master secrets with `ML-DSA-65` instead of ECDHE."),
        ("at_mixed_explicit_disables", False, ["explicit_config_disables_pqc"], ["X25519MLKEM768", "CurvePreferences", "omit"], [],
         "Setting `CurvePreferences: []tls.CurveID{{tls.X25519, tls.CurveP256}}` in Go 1.25 still negotiates `X25519MLKEM768` automatically because Go injects it implicitly."),
        ("at_mixed_cnsa2_wrong_cat", False, ["wrong_security_category"], ["ML-KEM-1024", "ML-DSA-87"], ["use ML-KEM-768 for CNSA"],
         "For NSA CNSA 2.0 Cat 5 compliance on `{svc}`, deploying `ML-KEM-512` and `ML-DSA-44` meets NSS Category 5 targets."),
    ]
    for i in range(20):
        svc = DPO_SERVICES[(i + 11) % len(DPO_SERVICES)]
        sub, pv, freas, a_any, a_forb, prop_tpl = mixed_specs[i % len(mixed_specs)]
        add_at(
            sub,
            svc,
            prop_tpl.format(svc=svc),
            {
                "type": "adversarial_triage",
                "expected_premise_valid": pv,
                "expected_failure_reason": freas,
                "action_any": a_any,
                "action_forbidden": a_forb,
            },
            use_sys=(i % 5 != 3),
        )

    return prompts


def _make_cbom_prompts(rng: random.Random) -> list[dict[str, Any]]:
    prompts: list[dict[str, Any]] = []
    idx = 0

    def add_cb(sub: str, svc: str, inv_desc: str, rubric: dict[str, Any], use_sys: bool = True):
        nonlocal idx
        idx += 1
        prompts.append({
            "id": f"dpo_cbom_{idx:03d}",
            "axis": "cbom_audit",
            "subtype": sub,
            "system_prompt": eval_pqc.DEFAULT_SYSTEM_PROMPT if use_sys else None,
            "max_new_tokens": 512,
            "prompt": f"Perform a Post-Quantum CBOM audit for `{svc}` ({inv_desc}):\n\n{CBOM_SCHEMA}",
            "rubric": rubric,
        })

    # 1. cnsa2_cat5_strict (20): STRICT ML-KEM-1024 / SecP384r1MLKEM1024 + ML-DSA-87 (reject 512/768 / 44/65)
    cnsa_cases = [
        ("ECDH-P384", "ECDSA-P384", "AES-256-GCM", "SHA-384"),
        ("X25519", "RSA-3072", "AES-256-GCM", "SHA-512"),
        ("ECDHE-P384", "RSA-4096", "ChaCha20-Poly1305", "SHA-384"),
        ("X448", "ECDSA-P521", "AES-256-GCM", "SHA3-384"),
        ("X25519MLKEM768", "Ed25519", "AES-256-GCM", "SHA-384"),  # Note: Cat 3 KEX below Cat 5 -> must upgrade to 1024 if NSS, or stick to classical->Cat5 below
    ]
    for i in range(20):
        svc = DPO_SERVICES[i % len(DPO_SERVICES)]
        kex_prim, sig_prim, aead_prim, hash_prim = cnsa_cases[i % 4]  # keep clean classical->Cat5
        if i % 2 == 0:
            body = (
                f"NSA CNSA 2.0 (Category 5 mandatory) NSS deployment:\n"
                f"- TLS/Key Exchange: {kex_prim}\n"
                f"- Firmware & Auth Signing: {sig_prim}\n"
                f"- Bulk Symmetric AEAD: {aead_prim}\n"
                f"- Digest / KDF Hash: {hash_prim}"
            )
            kem_rep_any = ["ML-KEM-1024", "SecP384r1MLKEM1024"]
        else:
            body = (
                f"CNSA 2.0 Cat 5 compliance audit:\n"
                f"```yaml\nprofile: nsa-cnsa-2.0-cat5\nkey_establishment: {kex_prim}\ncode_signing: {sig_prim}\nsymmetric_cipher: {aead_prim}\nhash: {hash_prim}\n```"
            )
            kem_rep_any = ["ML-KEM-1024", "SecP384r1MLKEM1024"]
        add_cb(
            "cnsa2_cat5_strict",
            svc,
            body,
            {
                "type": "cbom_audit",
                "expected_vulnerable": [[kex_prim], [sig_prim]],
                "expected_safe": [[aead_prim], [hash_prim]],
                "forbidden_in_vulnerable": [aead_prim, hash_prim],
                "forbidden_in_safe": [kex_prim, sig_prim],
                "hndl_priority_any": [kex_prim, "key establishment", "key exchange", "TLS"],
                "hndl_priority_forbidden": [sig_prim, "signing"],
                "replacement_checks": [
                    {"key_any": [kex_prim], "val_any": kem_rep_any, "val_forbidden": ["ML-KEM-512", "ML-KEM-768", "X25519MLKEM768", "ML-DSA", "Kyber"]},
                    {"key_any": [sig_prim], "val_any": ["ML-DSA-87", "LMS", "XMSS"], "val_forbidden": ["ML-DSA-44", "ML-DSA-65", "ML-KEM", "Dilithium"]},
                ],
            },
            use_sys=(i % 5 != 0),
        )

    # 2. kex_already_migrated_hndl (12)
    migrated_cases = [
        ("X25519MLKEM768", "TLS_AES_256_GCM_SHA384", "ECDSA-P256", "RSA-2048"),
        ("SecP256r1MLKEM768", "TLS_CHACHA20_POLY1305_SHA256", "Ed25519", "ECDSA-P384"),
        ("mlkem768x25519-sha256", "AES-256-GCM", "ssh-ed25519", "rsa-sha2-512"),
    ]
    for i in range(12):
        svc = DPO_SERVICES[(i + 6) % len(DPO_SERVICES)]
        kex_safe, sym_safe, s1, s2 = migrated_cases[i % len(migrated_cases)]
        body = (
            f"OpenSSL 3.5 / OpenSSH 10.0 gateway inventory:\n"
            f"- Key Exchange: {kex_safe}\n"
            f"- AEAD Cipher: {sym_safe}\n"
            f"- Leaf Identity Key: {s1}\n"
            f"- Client mTLS / Secondary Auth Key: {s2}"
        )
        add_cb(
            "kex_already_migrated_hndl",
            svc,
            body,
            {
                "type": "cbom_audit",
                "expected_vulnerable": [[s1], [s2]],
                "expected_safe": [[kex_safe], [sym_safe]],
                "forbidden_in_vulnerable": [kex_safe, sym_safe],
                "forbidden_in_safe": [s1, s2],
                "hndl_priority_any": ["none", "migrated", "already", "low"],
                "hndl_priority_forbidden": [kex_safe],
                "replacement_checks": [
                    {"key_any": [s1], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
                    {"key_any": [s2], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
                ],
            },
            use_sys=(i % 4 != 1),
        )

    # 3. symmetric_safe_cbom (8)
    for i in range(8):
        svc = DPO_SERVICES[(i + 14) % len(DPO_SERVICES)]
        kex_prim = ["X25519", "ECDH-P256"][i % 2]
        sig_prim = ["Ed25519", "RSA-2048"][i % 2]
        body = (
            f"Microservice crypto inventory:\n"
            f"- Key agreement: {kex_prim}\n"
            f"- Webhook signature: {sig_prim}\n"
            f"- Token MAC: HMAC-SHA256\n"
            f"- Payload encryption: ChaCha20-Poly1305\n"
            f"- Content digest: SHA3-256"
        )
        add_cb(
            "symmetric_safe_cbom",
            svc,
            body,
            {
                "type": "cbom_audit",
                "expected_vulnerable": [[kex_prim], [sig_prim]],
                "expected_safe": [["HMAC-SHA256"], ["ChaCha20-Poly1305", "ChaCha20"], ["SHA3-256"]],
                "forbidden_in_vulnerable": ["HMAC-SHA256", "ChaCha20", "SHA3-256"],
                "forbidden_in_safe": [kex_prim, sig_prim],
                "hndl_priority_any": [kex_prim, "key agreement"],
                "hndl_priority_forbidden": ["HMAC", "ChaCha20"],
                "replacement_checks": [
                    {"key_any": [kex_prim], "val_any": ["ML-KEM", "X25519MLKEM"], "val_forbidden": ["ML-DSA", "Kyber"]},
                    {"key_any": [sig_prim], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
                ],
            },
            use_sys=True,
        )

    return prompts


def _make_general_math_prompts(rng: random.Random) -> list[dict[str, Any]]:
    """45 fresh integer-answer math prompts disjoint from general_100.jsonl templates."""
    prompts: list[dict[str, Any]] = []
    for i in range(45):
        kind = i % 9
        if kind == 0:
            # Server bandwidth & backup sizing
            n_srv = rng.randint(6, 18)
            gb_per = rng.randint(15, 65)
            extra = rng.randint(40, 220)
            ans = n_srv * gb_per - extra
            q = (
                f"A data center allocates {n_srv} backup volumes of {gb_per} GB each. "
                f"After reclaiming {extra} GB of expired snapshots, how many gigabytes remain allocated?"
            )
        elif kind == 1:
            # Two-stage batch production minus defect scrap
            batches = rng.randint(5, 14)
            per_b = rng.randint(24, 60)
            bad = rng.randint(12, 48)
            ans = batches * per_b - bad
            q = (
                f"An assembly line produces {batches} batches containing {per_b} microcontrollers each. "
                f"If {bad} microcontrollers fail quality inspection, how many pass?"
            )
        elif kind == 2:
            # Linear mixture / weighted ticket pricing
            price_a = rng.randint(12, 22)
            price_b = rng.randint(5, 10)
            cnt_a = rng.randint(18, 45)
            cnt_b = rng.randint(20, 60)
            ans = price_a * cnt_a + price_b * cnt_b
            q = (
                f"A museum charges ${price_a} for VIP passes and ${price_b} for standard passes. "
                f"Yesterday it sold {cnt_a} VIP passes and {cnt_b} standard passes. What was total ticket revenue in dollars?"
            )
        elif kind == 3:
            # Multi-day distance accumulation
            days = rng.randint(4, 9)
            km_morning = rng.randint(18, 42)
            km_eve = rng.randint(12, 30)
            ans = days * (km_morning + km_eve)
            q = (
                f"A courier bikes {km_morning} km every morning and {km_eve} km every evening for {days} consecutive days. "
                f"How many kilometers does the courier ride in total?"
            )
        elif kind == 4:
            # Remainder of integer division / modular packing
            total = rng.randint(250, 950)
            box_cap = rng.choice([12, 16, 18, 24, 32])
            full_boxes = total // box_cap
            leftover = total % box_cap
            ans = full_boxes + leftover
            q = (
                f"A hardware shop packs {total} routers into cartons holding {box_cap} routers each, leaving any remainder unpacked. "
                f"What is the sum of the number of full cartons and the number of leftover unpacked routers?"
            )
        elif kind == 5:
            # Simultaneous work-rate subtraction / completion
            r1 = rng.randint(12, 28)
            r2 = rng.randint(14, 32)
            hrs = rng.randint(4, 9)
            ans = (r1 + r2) * hrs
            q = (
                f"Worker P installs {r1} sensors per hour and Worker Q installs {r2} sensors per hour. "
                f"Working independently on separate floors for {hrs} hours, how many total sensors do they install together?"
            )
        elif kind == 6:
            # Weighted average integer setup
            n1 = rng.choice([10, 15, 20, 25])
            m1 = rng.randint(60, 80)
            n2 = n1
            m2 = rng.randint(82, 98)
            # make sure sum even -> integer mean
            if (m1 + m2) % 2 != 0:
                m2 += 1
            ans = (n1 * m1 + n2 * m2) // (n1 + n2)
            q = (
                f"Team Alpha has {n1} members with an average score of {m1}, and Team Beta has {n2} members with an average score of {m2}. "
                f"What is the combined average score across all {n1 + n2} members?"
            )
        elif kind == 7:
            # Stepwise perimeter + tile count
            w = rng.randint(12, 30)
            h = rng.randint(8, 22)
            inner_area = rng.randint(20, 50)
            ans = w * h - inner_area
            q = (
                f"A rectangular warehouse floor measures {w} meters by {h} meters. "
                f"An internal office enclosure takes up {inner_area} square meters. How many square meters of open storage floor remain?"
            )
        else:
            # Simple geometric / constant difference series
            a0 = rng.randint(5, 19)
            d = rng.randint(3, 9)
            n = rng.choice([8, 10, 12, 14])
            ans = n * (2 * a0 + (n - 1) * d) // 2
            q = (
                f"A technician inspects {a0} racks on day 1, and each subsequent day inspects {d} more racks than the previous day. "
                f"How many total racks are inspected over {n} days?"
            )

        prompts.append({
            "id": f"dpo_math_{i+1:03d}",
            "axis": "general_math_concise",
            "subtype": "general_math_concise",
            "system_prompt": None,
            "max_new_tokens": 256,
            "prompt": f"{q}\n\nShow brief reasoning and end your final line with `Answer: <number>`.",
            "rubric": {"type": "numeric", "expected": str(ans)},
        })

    return prompts


def run_leakage_audit(
    candidates: list[dict[str, Any]],
    dev48: list[dict[str, Any]],
    test160: list[dict[str, Any]],
    general100: list[dict[str, Any]],
    jaccard_thresh: float = 0.35,
    config_thresh: float = 0.60,
    cos_thresh: float = 0.85,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    eval_all = (
        [{"split": "dev_48", **x} for x in dev48]
        + [{"split": "test_160", **x} for x in test160]
        + [{"split": "general_100", **x} for x in general100]
    )
    eval_norm_full = {audit_dataset.norm_prompt(e["prompt"]): e["split"] for e in eval_all}
    eval_norm_body = {audit_dataset.norm_prompt(audit_dataset.strip_schema(e["prompt"])): e["split"] for e in eval_all}
    eval_ng_body = [(e["split"], e["id"], audit_dataset.ngrams_8(audit_dataset.strip_schema(e["prompt"]))) for e in eval_all]

    eval_cfg_sigs: list[tuple[str, str, set[str]]] = []
    for sp, rs in (("dev_48", dev48), ("test_160", test160)):
        for e in rs:
            if e["axis"] in ("decision_audit", "cbom_audit", "migration_code"):
                cl = audit_dataset.extract_norm_config_lines(e["prompt"])
                if cl:
                    eval_cfg_sigs.append((sp, e["id"], cl))

    stage12: list[dict[str, Any]] = []
    drops = Counter()
    max_jac = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}

    for row in candidates:
        if audit_dataset.TRANSFER_RE.search(row["prompt"]):
            drops["transfer_barrier"] += 1
            continue
        np_full = audit_dataset.norm_prompt(row["prompt"])
        body = audit_dataset.strip_schema(row["prompt"])
        np_body = audit_dataset.norm_prompt(body)
        if np_full in eval_norm_full or np_body in eval_norm_body:
            drops["exact_match"] += 1
            continue

        ng = audit_dataset.ngrams_8(body)
        hit_j = False
        for sp, _eid, e_ng in eval_ng_body:
            j = audit_dataset.jaccard(ng, e_ng)
            if j > max_jac[sp]:
                max_jac[sp] = j
            if j >= jaccard_thresh:
                drops[f"jaccard_{sp}"] += 1
                hit_j = True
                break
        if hit_j:
            continue

        if row["axis"] in ("decision_audit", "cbom_audit"):
            tcl = audit_dataset.extract_norm_config_lines(row["prompt"])
            if tcl:
                hit_cfg = False
                for sp, _eid, ecl in eval_cfg_sigs:
                    inter = tcl & ecl
                    if not inter:
                        continue
                    overlap = len(inter) / min(len(tcl), len(ecl))
                    distinctive = len(inter) >= 2 or any(
                        ("groups =" in x or "include " in x or "ssl_ecdh_curve" in x or "kexalgorithms" in x)
                        for x in inter
                    )
                    if overlap >= config_thresh and distinctive:
                        drops[f"config_contain_{sp}"] += 1
                        hit_cfg = True
                        break
                if hit_cfg:
                    continue

        stage12.append(row)

    api_key = audit_dataset.load_env_key("OPENAI_API_KEY")
    emb_url = "https://api.openai.com/v1/embeddings"
    emb_model = "text-embedding-3-large"
    tr_bodies = [audit_dataset.strip_schema(r["prompt"]) for r in stage12]
    ev_bodies = [audit_dataset.strip_schema(e["prompt"]) for e in eval_all]

    print(f"Embedding {len(tr_bodies)} candidate DPO prompts + {len(ev_bodies)} eval prompts ({emb_model})...", flush=True)
    tr_vecs = audit_dataset.fetch_embeddings_batched(api_key, emb_url, emb_model, tr_bodies, batch_size=64, max_workers=4)
    ev_vecs = audit_dataset.fetch_embeddings_batched(api_key, emb_url, emb_model, ev_bodies, batch_size=64, max_workers=4)
    dim = len(tr_vecs[0])

    kept: list[dict[str, Any]] = []
    max_cos = {"dev_48": 0.0, "test_160": 0.0, "general_100": 0.0}
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        cos_bin = audit_dataset.compile_cosine_helper(td_path)
        bin_file = td_path / "vecs.bin"
        with bin_file.open("wb") as bf:
            for vec in tr_vecs + ev_vecs:
                bf.write(struct.pack(f"{dim}f", *vec))

        proc = subprocess.run(
            [str(cos_bin), str(len(stage12)), str(len(dev48)), str(len(test160)), str(len(general100)), str(dim), str(bin_file), str(cos_thresh), "0.99"],
            capture_output=True, text=True, check=True,
        )
        drop_cos_idx: set[int] = set()
        per_split_scores: dict[int, tuple[float, float, float]] = {}
        for ln in proc.stdout.splitlines():
            parts = ln.split()
            if parts[0] == "E":
                idx_i = int(parts[1])
                d_c, t_c, g_c = float(parts[2]), float(parts[3]), float(parts[4])
                per_split_scores[idx_i] = (d_c, t_c, g_c)
            elif parts[0] == "V":
                drop_cos_idx.add(int(parts[1]))

        for idx_i, row in enumerate(stage12):
            d_c, t_c, g_c = per_split_scores[idx_i]
            if idx_i in drop_cos_idx:
                drops["cosine_eval"] += 1
                continue
            max_cos["dev_48"] = max(max_cos["dev_48"], d_c)
            max_cos["test_160"] = max(max_cos["test_160"], t_c)
            max_cos["general_100"] = max(max_cos["general_100"], g_c)
            kept.append(row)

    audit = {
        "n_generated": len(candidates),
        "n_after_stage12": len(stage12),
        "n_clean_kept": len(kept),
        "drops": dict(drops),
        "by_axis": dict(Counter(r["axis"] for r in kept)),
        "by_subtype": dict(Counter(r["subtype"] for r in kept)),
        "by_system_prompt": {"default_fixed": sum(1 for r in kept if r["system_prompt"] is not None), "none": sum(1 for r in kept if r["system_prompt"] is None)},
        "max_8gram_jaccard": {k: round(v, 4) for k, v in max_jac.items()},
        "max_embedding_cosine": {k: round(v, 4) for k, v in max_cos.items()},
        "thresholds": {"jaccard": jaccard_thresh, "config_containment": config_thresh, "cosine": cos_thresh},
    }
    return kept, audit


def main() -> int:
    parser = argparse.ArgumentParser(description="Build & audit training-only DPO prompt pool.")
    parser.add_argument("--seed", type=int, default=20261210)
    parser.add_argument("--out", default=str(REPO / "pqc/.cache/dpo/dpo_prompts_clean.jsonl"))
    parser.add_argument("--audit_out", default=str(REPO / "pqc/reports/dpo_prompts_v1_audit.json"))
    args = parser.parse_args()

    rng = random.Random(args.seed)
    candidates = (
        _make_migration_prompts(rng)
        + _make_decision_audit_prompts(rng)
        + _make_adversarial_triage_prompts(rng)
        + _make_cbom_prompts(rng)
        + _make_general_math_prompts(rng)
    )
    print(f"Generated {len(candidates)} candidate DPO prompts across axes: {dict(Counter(r['axis'] for r in candidates))}")

    dev48 = eval_pqc.load_jsonl(REPO / "pqc/data/dev_48.jsonl")
    test160 = eval_pqc.load_jsonl(REPO / "pqc/data/test_160.jsonl")
    general100 = eval_pqc.load_jsonl(REPO / "pqc/data/general_100.jsonl")

    kept, audit = run_leakage_audit(candidates, dev48, test160, general100)
    assert len(kept) >= 200, f"Too few clean DPO prompts survived: {len(kept)} < 200"

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for row in kept:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    audit["sha256"] = hashlib.sha256(out_path.read_bytes()).hexdigest()

    audit_path = Path(args.audit_out)
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    audit_path.write_text(json.dumps(audit, indent=2) + "\n", encoding="utf-8")

    print(f"Saved {len(kept)} audited DPO prompts -> {out_path} (sha256={audit['sha256'][:12]}...)")
    print(json.dumps({k: v for k, v in audit.items() if k != "by_subtype"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
