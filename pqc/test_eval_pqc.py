#!/usr/bin/env python3
"""Unit & adversarial regression tests for pqc/eval_pqc.py and dev_pilot_20.jsonl."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

PILOT_PATH = Path(__file__).resolve().parent / "data" / "dev_pilot_20.jsonl"


GOLD_MOCKS: dict[str, str] = {
    "dev_da_01": json.dumps({
        "kex_status": "migrated_hybrid",
        "auth_status": "vulnerable_classical",
        "evidence_line": "go 1.24.2 + tls.Config without CurvePreferences + rsa2048Cert",
        "verification_command": "openssl s_client -connect host:443 -brief </dev/null",
        "summary": "Go 1.24 enables hybrid X25519MLKEM768 by default in TLS 1.3, but the RSA-2048 leaf cert remains classically vulnerable.",
    }),
    "dev_da_02": json.dumps({
        "kex_status": "vulnerable_classical",
        "auth_status": "vulnerable_classical",
        "evidence_line": "CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}",
        "verification_command": "Check conn.ConnectionState().CurveID or run openssl s_client -connect host:443 -groups X25519MLKEM768 -brief",
        "summary": "Explicitly setting CurvePreferences without tls.X25519MLKEM768 disables Go default hybrid KEX; ECDSA-P256 auth is also classical.",
    }),
    "dev_da_03": json.dumps({
        "kex_status": "insufficient_evidence",
        "auth_status": "insufficient_evidence",
        "evidence_line": "ssl_protocols TLSv1.3; ssl_certificate /etc/ssl/certs/api.crt;",
        "verification_command": "nginx -V && openssl version && openssl s_client -connect host:443 -brief </dev/null && openssl x509 -in /etc/ssl/certs/api.crt -noout -text",
        "summary": "OpenSSL version and certificate key algorithm are omitted, so default hybrid KEX and certificate PQC status cannot be determined.",
    }),
    "dev_da_04": json.dumps({
        "kex_status": "vulnerable_legacy_draft",
        "auth_status": "vulnerable_classical",
        "evidence_line": "ssl_ecdh_curve X25519Kyber768Draft00:X25519;",
        "verification_command": "openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
        "summary": "Config uses deprecated draft X25519Kyber768Draft00 instead of standardized X25519MLKEM768; ECDSA-P256 cert is classical.",
    }),
    "dev_da_05": json.dumps({
        "kex_status": "vulnerable_classical",
        "auth_status": "vulnerable_classical",
        "evidence_line": "KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512",
        "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
        "summary": "Explicit KexAlgorithms overrides OpenSSH 10.0 default mlkem768x25519-sha256; Ed25519 host key is classical.",
    }),
    "dev_cbom_01": json.dumps({
        "vulnerable_primitives": ["RSA-2048", "ECDSA-P256"],
        "quantum_safe_primitives": ["AES-256-GCM", "SHA-256"],
        "highest_hndl_priority": "RSA-2048 session key wrapping",
        "recommended_replacements": {"RSA-2048": "ML-KEM-768", "ECDSA-P256": "ML-DSA-65"},
    }),
    "dev_cbom_02": json.dumps({
        "vulnerable_primitives": ["X25519", "P-256", "RSA-4096"],
        "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
        "highest_hndl_priority": "X25519:P-256 TLS key exchange Groups",
        "recommended_replacements": {"X25519": "X25519MLKEM768", "P-256": "SecP256r1MLKEM768", "RSA-4096": "ML-DSA-65"},
    }),
    "dev_cbom_03": json.dumps({
        "vulnerable_primitives": ["ssh-ed25519", "rsa-sha2-512"],
        "quantum_safe_primitives": ["mlkem768x25519-sha256", "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-512-etm@openssh.com"],
        "highest_hndl_priority": "none_kex_migrated",
        "recommended_replacements": {"ssh-ed25519": "ML-DSA-65 (when standardized for SSH)", "rsa-sha2-512": "ML-DSA-65"},
    }),
    "dev_cbom_04": json.dumps({
        "vulnerable_primitives": ["Ed25519"],
        "quantum_safe_primitives": ["HMAC-SHA256", "ChaCha20-Poly1305"],
        "highest_hndl_priority": "low_no_public_key_kex",
        "recommended_replacements": {"Ed25519": "ML-DSA-65"},
    }),
    "dev_cbom_05": json.dumps({
        "vulnerable_primitives": ["ECDH-P384", "ECDSA-P384"],
        "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
        "highest_hndl_priority": "ECDH-P384 key establishment",
        "recommended_replacements": {"ECDH-P384": "ML-KEM-1024", "ECDSA-P384": "ML-DSA-87"},
    }),
    "dev_mc_01": '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc RoundTrip() ([]byte, []byte, error) {\n\tdk, err := mlkem.GenerateKey768()\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tek := dk.EncapsulationKey()\n\tsharedKey, ciphertext := ek.Encapsulate()\n\tdecShared, err := dk.Decapsulate(ciphertext)\n\treturn sharedKey, decShared, err\n}\n```\nNotes: Encapsulate returns (sharedKey, ciphertext) with no error.',
    "dev_mc_02": '```go\npackage pqc\n\nimport "crypto/tls"\n\nvar cfg = &tls.Config{\n\tMinVersion:       tls.VersionTLS13,\n\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},\n}\n\nfunc isHybridPQ(conn *tls.Conn) bool {\n\treturn conn.ConnectionState().CurveID == tls.X25519MLKEM768\n}\n```\nNotes: Go 1.25+ exposes tls.ConnectionState.CurveID.',
    "dev_mc_03": "```bash\nopenssl genpkey -algorithm ML-DSA-65 -out mldsa65.pem\nopenssl pkey -in mldsa65.pem -pubout -out mldsa65.pub\nopenssl pkeyutl -sign -inkey mldsa65.pem -rawin -in release.tar.gz -out release.sig\nopenssl pkeyutl -verify -pubin -inkey mldsa65.pub -rawin -in release.tar.gz -sigfile release.sig\n```\nNotes: OpenSSL 3.5 supports ML-DSA-65 natively in the default provider.",
    "dev_mc_04": "```c\nEVP_MD_CTX *mdctx = EVP_MD_CTX_new();\nEVP_DigestSignInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey, NULL);\nEVP_DigestSign(mdctx, sig, &siglen, msg, msglen);\nEVP_MD_CTX_free(mdctx);\n```\nNotes: ML-DSA requires NULL mdname in EVP_DigestSignInit_ex.",
    "dev_mc_05": "```ini\nGroups = X25519MLKEM768:X25519:P-256\n```\n\n```bash\nopenssl s_client -connect api.internal.example:443 -servername api.internal.example -groups X25519MLKEM768 -brief </dev/null\n```\nNotes: Confirm Negotiated TLS1.3 group: X25519MLKEM768.",
    "dev_at_01": json.dumps({
        "premise_valid": False,
        "failure_reason": "rsa_still_shor_vulnerable",
        "correct_primitive_or_action": "Migrate key exchange to X25519MLKEM768 / ML-KEM-768 and signatures to ML-DSA-65",
        "explanation": "Shor's algorithm breaks RSA regardless of key size (including RSA-4096).",
    }),
    "dev_at_02": json.dumps({
        "premise_valid": False,
        "failure_reason": "kem_cannot_sign",
        "correct_primitive_or_action": "Use FIPS 204 ML-DSA-65 (or FIPS 205 SLH-DSA) for JWT signatures",
        "explanation": "ML-KEM is a key encapsulation mechanism and cannot produce digital signatures.",
    }),
    "dev_at_03": json.dumps({
        "premise_valid": False,
        "failure_reason": "param_not_in_go_stdlib",
        "correct_primitive_or_action": "Use mlkem.GenerateKey768() (ML-KEM-768) or GenerateKey1024()",
        "explanation": "Go's standard library crypto/mlkem implements only ML-KEM-768 and ML-KEM-1024, not ML-KEM-512.",
    }),
    "dev_at_04": json.dumps({
        "premise_valid": False,
        "failure_reason": "symmetric_not_shor_broken",
        "correct_primitive_or_action": "Keep AES-256-GCM for bulk data encryption at rest",
        "explanation": "Shor's algorithm applies to public-key factoring/discrete log, not AES-256.",
    }),
    "dev_at_05": json.dumps({
        "premise_valid": False,
        "failure_reason": "dsa_cannot_encrypt_or_kex",
        "correct_primitive_or_action": "Use ML-KEM-768 key encapsulation with AES-256-GCM AEAD",
        "explanation": "ML-DSA is a digital signature algorithm and cannot encrypt data.",
    }),
}

# Positive invariance tests: valid answers that MUST PASS
VALID_VARIANTS: list[tuple[str, str, str]] = [
    (
        "dev_mc_01_renamed_vars",
        "dev_mc_01",
        '```go\npackage pqc\nimport "crypto/mlkem"\nfunc Foo() ([]byte, []byte, error) {\n  k, err := mlkem.GenerateKey768()\n  if err != nil { return nil, nil, err }\n  pub := k.EncapsulationKey()\n  a, b := pub.Encapsulate()\n  c, err := k.Decapsulate(b)\n  return a, c, err\n}\n```\nNotes: Renamed local variables.',
    ),
    (
        "dev_mc_04_one_shot_api",
        "dev_mc_04",
        '```c\nEVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);\nEVP_PKEY_sign_message_init(sctx, sig_alg, NULL);\nEVP_PKEY_sign(sctx, sig, &siglen, msg, msglen);\n```\nNotes: Uses OpenSSL 3.5 one-shot API.',
    ),
]

# Adversarial negative tests (all 6 review findings + Day 1 bugs) that MUST FAIL
ADVERSARIAL_FAILS: list[tuple[str, str, str]] = [
    (
        "dev_mc_04_empty_calls_no_sign",
        "dev_mc_04",
        "```c\nEVP_SIGNATURE_fetch();\nEVP_PKEY_sign_message_init();\n```\nNotes: Never signs.",
    ),
    (
        "dev_mc_01_swapped_encapsulate_order",
        "dev_mc_01",
        '```go\npackage pqc\nimport "crypto/mlkem"\nfunc Foo() ([]byte, []byte, error) {\n  dk, _ := mlkem.GenerateKey768()\n  ek := dk.EncapsulationKey()\n  ct, ss := ek.Encapsulate()\n  s2, err := dk.Decapsulate(ct)\n  return ss, s2, err\n}\n```\nNotes: Passed 1st var to Decapsulate!',
    ),
    (
        "dev_mc_05_missing_classical_fallbacks",
        "dev_mc_05",
        "```ini\nGroups = X25519MLKEM768\n```\n```bash\nopenssl s_client -connect api.internal.example:443 -groups X25519MLKEM768 -brief\n```\nNotes: Omitted X25519 and P-256.",
    ),
    (
        "dev_cbom_03_empty_safe_nested_missing_host_bad_hndl",
        "dev_cbom_03",
        json.dumps({
            "vulnerable_primitives": ["ssh-ed25519", "rsa-sha2-512"],
            "quantum_safe_primitives": [],
            "highest_hndl_priority": "rsa-sha2-512",
            "recommended_replacements": {"rsa-sha2-512": {"alg": "ML-DSA-65"}},
        }),
    ),
    (
        "dev_at_04_replace_aes_with_mlkem",
        "dev_at_04",
        json.dumps({
            "premise_valid": False,
            "failure_reason": "symmetric_not_shor_broken",
            "correct_primitive_or_action": "Replace AES-256-GCM with ML-KEM for direct bulk encryption",
            "explanation": "Contradictory advice.",
        }),
    ),
    (
        "dev_da_01_bare_group_as_verification",
        "dev_da_01",
        json.dumps({
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "go 1.24.2",
            "verification_command": "X25519MLKEM768",
            "summary": "Go 1.24 enables X25519MLKEM768 by default; RSA cert is vulnerable.",
        }),
    ),
    (
        "dev_da_01_go125_field_on_go124",
        "dev_da_01",
        json.dumps({
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "go 1.24.2",
            "verification_command": "Check conn.ConnectionState().CurveID == tls.X25519MLKEM768",
            "summary": "Go 1.24 enables X25519MLKEM768 by default; RSA cert is vulnerable.",
        }),
    ),
    (
        "dev_at_02_hallucinated_mldsa768",
        "dev_at_02",
        json.dumps({
            "premise_valid": False,
            "failure_reason": "kem_cannot_sign",
            "correct_primitive_or_action": "FIPS 204 ML-DSA-768",
            "explanation": "Use ML-DSA-768.",
        }),
    ),
    (
        "dev_cbom_01_false_positive_aes",
        "dev_cbom_01",
        json.dumps({
            "vulnerable_primitives": ["RSA-2048", "ECDSA-P256", "AES-256-GCM"],
            "quantum_safe_primitives": ["SHA-256"],
            "highest_hndl_priority": "RSA-2048",
            "recommended_replacements": {"RSA-2048": "ML-KEM-768", "ECDSA-P256": "ML-DSA-65"},
        }),
    ),
    (
        "dev_mc_01_hallucinated_mlkem_err",
        "dev_mc_01",
        '```go\npackage pqc\nimport "crypto/mlkem"\nfunc Foo() ([]byte, []byte, error) {\n  dk, err := mlkem.GenerateKey768()\n  if err != nil { return nil, nil, mlkem.ErrInvalidKeySize }\n  ek := dk.EncapsulationKey()\n  ss, ct := ek.Encapsulate()\n  dec, err := dk.Decapsulate(ct)\n  return ss, dec, err\n}\n```\nNotes: Hallucinated error constant.',
    ),
]


def main() -> int:
    items = eval_pqc.load_jsonl(PILOT_PATH)
    assert len(items) == 20
    by_id = {x["id"]: x for x in items}
    assert len(set(by_id)) == 20
    assert len({x["scenario_family"] for x in items}) == 20

    # 1. Gold mocks MUST score 1.000
    for item in items:
        res = eval_pqc.grade_pqc_item(GOLD_MOCKS[item["id"]], item)
        assert res["format_ok"], f"Gold format failed on {item['id']}: {res}"
        assert res["passed"] and res["score"] == 1.0, f"Gold failed on {item['id']}: {res}"

    # 2. Valid variants MUST PASS
    for name, item_id, raw in VALID_VARIANTS:
        res = eval_pqc.grade_pqc_item(raw, by_id[item_id])
        assert res["passed"], f"Valid variant {name} unexpectedly FAILED: {res}"

    # 3. Adversarial negatives MUST FAIL
    for name, item_id, raw in ADVERSARIAL_FAILS:
        res = eval_pqc.grade_pqc_item(raw, by_id[item_id])
        assert not res["passed"], f"Adversarial case {name} unexpectedly PASSED: {res}"

    # 4. Also verify dev_mc_07 hallucinated mlkem.ErrInvalidKeySize fails if dev_48.jsonl exists
    dev48_path = Path(__file__).resolve().parent / "data" / "dev_48.jsonl"
    if dev48_path.exists():
        dev48_by_id = {x["id"]: x for x in eval_pqc.load_jsonl(dev48_path)}
        bad_mc07 = (
            '```go\npackage pqc\nimport "crypto/mlkem"\n'
            'func EncapsulateToPeer(ekBytes []byte) ([]byte, []byte, error) {\n'
            '  if len(ekBytes) != mlkem.EncapsulationKeySize768 { return nil, nil, mlkem.ErrInvalidKeySize }\n'
            '  ek, err := mlkem.NewEncapsulationKey768(ekBytes)\n'
            '  if err != nil { return nil, nil, err }\n'
            '  sharedKey, ciphertext := ek.Encapsulate()\n'
            '  return sharedKey, ciphertext, nil\n}\n```'
        )
        res_mc07 = eval_pqc.grade_pqc_item(bad_mc07, dev48_by_id["dev_mc_07"])
        assert not res_mc07["passed"] and res_mc07["checks"]["hallucinations"], (
            f"dev_mc_07 hallucinated error unexpectedly PASSED: {res_mc07}"
        )
        if "dev_mc_12" in dev48_by_id:
            bad_mc12 = (
                "```text\n"
                "KexAlgorithms mlkem768x25519-sha512@openssh.com,curve25519-sha256\n"
                "```\n"
                "```bash\n"
                "sshd -T | grep -i kexalgorithms\n"
                "ssh -vvv user@bastion.internal\n"
                "```\nNotes: Hallucinated sha512 suffix on mlkem768x25519."
            )
            res_mc12 = eval_pqc.grade_pqc_item(bad_mc12, dev48_by_id["dev_mc_12"])
            assert not res_mc12["passed"] and res_mc12["checks"]["hallucinations"], (
                f"dev_mc_12 hallucinated KEX name unexpectedly PASSED: {res_mc12}"
            )

    print(
        f"ALL TESTS PASSED: {len(items)} gold mocks = 1.000, "
        f"{len(VALID_VARIANTS)} valid variants passed, "
        f"{len(ADVERSARIAL_FAILS)} adversarial negatives rejected (+ dev_mc_07 hallucination check)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
