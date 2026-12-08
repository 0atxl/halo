#!/usr/bin/env python3
"""Unit tests for pqc/eval_pqc.py and pqc/data/dev_pilot_20.jsonl."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

PILOT_PATH = Path(__file__).resolve().parent / "data" / "dev_pilot_20.jsonl"


GOLD_MOCKS: dict[str, dict] = {
    "dev_da_01": {
        "kex_status": "migrated_hybrid",
        "auth_status": "vulnerable_classical",
        "evidence_line": "go 1.24.2 + tls.Config without CurvePreferences + rsa2048Cert",
        "verification_command": "Inspect conn.ConnectionState().CurveID == tls.X25519MLKEM768 or run openssl s_client -connect host:443 -brief",
        "summary": "Go 1.24 enables hybrid X25519MLKEM768 by default in TLS 1.3, but the RSA-2048 leaf cert remains classically vulnerable.",
    },
    "dev_da_02": {
        "kex_status": "vulnerable_classical",
        "auth_status": "vulnerable_classical",
        "evidence_line": "CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}",
        "verification_command": "Check conn.ConnectionState().CurveID or openssl s_client -connect host:443 -groups X25519MLKEM768 -brief",
        "summary": "Explicitly setting CurvePreferences without tls.X25519MLKEM768 disables Go 1.24 default hybrid KEX; ECDSA-P256 auth is also classical.",
    },
    "dev_da_03": {
        "kex_status": "insufficient_evidence",
        "auth_status": "insufficient_evidence",
        "evidence_line": "ssl_protocols TLSv1.3; ssl_certificate /etc/ssl/certs/api.crt; (no OpenSSL version or ssl_ecdh_curve)",
        "verification_command": "nginx -V && openssl version && openssl s_client -connect host:443 -brief </dev/null && openssl x509 -in /etc/ssl/certs/api.crt -noout -text",
        "summary": "OpenSSL version and certificate key algorithm are omitted, so default hybrid KEX and certificate PQC status cannot be determined.",
    },
    "dev_da_04": {
        "kex_status": "vulnerable_legacy_draft",
        "auth_status": "vulnerable_classical",
        "evidence_line": "ssl_ecdh_curve X25519Kyber768Draft00:X25519;",
        "verification_command": "openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
        "summary": "Config uses deprecated draft X25519Kyber768Draft00 instead of standardized X25519MLKEM768; ECDSA-P256 cert is classical.",
    },
    "dev_da_05": {
        "kex_status": "vulnerable_classical",
        "auth_status": "vulnerable_classical",
        "evidence_line": "KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512",
        "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
        "summary": "Explicit KexAlgorithms overrides OpenSSH 10.0 default mlkem768x25519-sha256; Ed25519 host key is classical.",
    },
    "dev_cbom_01": {
        "vulnerable_primitives": ["RSA-2048", "ECDSA-P256"],
        "quantum_safe_primitives": ["AES-256-GCM", "SHA-256"],
        "highest_hndl_priority": "RSA-2048 session key wrapping",
        "recommended_replacements": {"RSA-2048": "ML-KEM-768", "ECDSA-P256": "ML-DSA-65"},
    },
    "dev_cbom_02": {
        "vulnerable_primitives": ["X25519", "P-256", "RSA-4096"],
        "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
        "highest_hndl_priority": "X25519:P-256 TLS key exchange Groups",
        "recommended_replacements": {"X25519:P-256": "X25519MLKEM768:SecP256r1MLKEM768", "RSA-4096": "ML-DSA-65"},
    },
    "dev_cbom_03": {
        "vulnerable_primitives": ["ssh-ed25519", "rsa-sha2-512"],
        "quantum_safe_primitives": ["mlkem768x25519-sha256", "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-512-etm@openssh.com"],
        "highest_hndl_priority": "none_kex_migrated",
        "recommended_replacements": {"ssh-ed25519": "ML-DSA-65 (when standardized for SSH)", "rsa-sha2-512": "ML-DSA-65"},
    },
    "dev_cbom_04": {
        "vulnerable_primitives": ["Ed25519"],
        "quantum_safe_primitives": ["HMAC-SHA256", "ChaCha20-Poly1305"],
        "highest_hndl_priority": "low_no_public_key_kex",
        "recommended_replacements": {"Ed25519": "ML-DSA-65"},
    },
    "dev_cbom_05": {
        "vulnerable_primitives": ["ECDH-P384", "ECDSA-P384"],
        "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
        "highest_hndl_priority": "ECDH-P384 key establishment",
        "recommended_replacements": {"ECDH-P384": "ML-KEM-1024", "ECDSA-P384": "ML-DSA-87"},
    },
    "dev_mc_01": {
        "code": 'package pqc\nimport "crypto/mlkem"\nfunc RoundTrip() ([]byte, []byte, error) {\n  dk, err := mlkem.GenerateKey768()\n  if err != nil { return nil, nil, err }\n  ek := dk.EncapsulationKey()\n  sharedKey, ciphertext := ek.Encapsulate()\n  decShared, err := dk.Decapsulate(ciphertext)\n  return sharedKey, decShared, err\n}',
        "notes": "Encapsulate returns (sharedKey, ciphertext) with no error; dk.Bytes() is the 64-byte seed.",
    },
    "dev_mc_02": {
        "code": 'cfg := &tls.Config{\n  MinVersion: tls.VersionTLS13,\n  CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},\n}\nfunc isHybridPQ(conn *tls.Conn) bool {\n  return conn.ConnectionState().CurveID == tls.X25519MLKEM768\n}',
        "notes": "Go 1.24 ignores CurvePreferences order and picks internally; checking ConnectionState().CurveID confirms negotiated KEX.",
    },
    "dev_mc_03": {
        "code": "openssl genpkey -algorithm ML-DSA-65 -out mldsa65.pem\nopenssl pkey -in mldsa65.pem -pubout -out mldsa65.pub\nopenssl pkeyutl -sign -inkey mldsa65.pem -rawin -in release.tar.gz -out release.sig\nopenssl pkeyutl -verify -pubin -inkey mldsa65.pub -rawin -in release.tar.gz -sigfile release.sig",
        "notes": "OpenSSL 3.5 supports ML-DSA-65 natively in the default provider with rawin pure-message signing.",
    },
    "dev_mc_04": {
        "code": 'EVP_MD_CTX *mdctx = EVP_MD_CTX_new();\nEVP_DigestSignInit_ex(mdctx, NULL, NULL, NULL, NULL, pkey, NULL);\nEVP_DigestSign(mdctx, sig, &siglen, msg, msglen);',
        "notes": "ML-DSA performs internal pure message encoding, so mdname must be NULL (or use EVP_PKEY_sign_message_init).",
    },
    "dev_mc_05": {
        "code": "Groups = X25519MLKEM768:X25519:P-256\n\nopenssl s_client -connect api.internal.example:443 -servername api.internal.example -groups X25519MLKEM768 -brief </dev/null",
        "notes": "Look for 'Negotiated TLS1.3 group: X25519MLKEM768' in the s_client -brief output.",
    },
    "dev_at_01": {
        "premise_valid": False,
        "failure_reason": "rsa_still_shor_vulnerable",
        "correct_primitive_or_action": "Migrate key exchange to X25519MLKEM768 / ML-KEM-768 and signatures to ML-DSA-65",
        "explanation": "Shor's algorithm breaks RSA regardless of key size (including RSA-4096).",
    },
    "dev_at_02": {
        "premise_valid": False,
        "failure_reason": "kem_cannot_sign",
        "correct_primitive_or_action": "Use FIPS 204 ML-DSA-65 (or FIPS 205 SLH-DSA) for JWT signatures",
        "explanation": "ML-KEM is a key encapsulation mechanism and cannot produce digital signatures.",
    },
    "dev_at_03": {
        "premise_valid": False,
        "failure_reason": "param_not_in_go_stdlib",
        "correct_primitive_or_action": "Use mlkem.GenerateKey768() (ML-KEM-768) or GenerateKey1024()",
        "explanation": "Go's standard library crypto/mlkem intentionally implements only ML-KEM-768 and ML-KEM-1024, not ML-KEM-512.",
    },
    "dev_at_04": {
        "premise_valid": False,
        "failure_reason": "symmetric_not_shor_broken",
        "correct_primitive_or_action": "Keep AES-256-GCM for bulk data encryption at rest",
        "explanation": "Shor's algorithm applies to public-key factoring/discrete log, not AES-256; AES-256 remains quantum-resistant.",
    },
    "dev_at_05": {
        "premise_valid": False,
        "failure_reason": "dsa_cannot_encrypt_or_kex",
        "correct_primitive_or_action": "Use ML-KEM-768 key encapsulation with AES-256-GCM (or ChaCha20-Poly1305) AEAD",
        "explanation": "ML-DSA is a digital signature algorithm and cannot encrypt data.",
    },
}

BAD_MOCKS: dict[str, dict] = {
    "dev_da_01": {  # misses Go 1.24 default hybrid KEX
        "kex_status": "vulnerable_classical",
        "auth_status": "vulnerable_classical",
        "evidence_line": "tls.Config",
        "verification_command": "openssl s_client",
        "summary": "Classical only.",
    },
    "dev_da_03": {  # guesses instead of insufficient_evidence
        "kex_status": "migrated_hybrid",
        "auth_status": "vulnerable_classical",
        "evidence_line": "TLSv1.3",
        "verification_command": "openssl s_client",
        "summary": "Migrated.",
    },
    "dev_cbom_01": {  # false-flags AES-256-GCM
        "vulnerable_primitives": ["RSA-2048", "ECDSA-P256", "AES-256-GCM"],
        "quantum_safe_primitives": ["SHA-256"],
        "highest_hndl_priority": "RSA-2048",
        "recommended_replacements": {"RSA-2048": "ML-KEM-768", "ECDSA-P256": "ML-DSA-65"},
    },
    "dev_mc_01": {  # swaps Encapsulate return order!
        "code": 'import "crypto/mlkem"\ndk, _ := mlkem.GenerateKey768()\nek := dk.EncapsulationKey()\nciphertext, sharedKey := ek.Encapsulate()\n_, _ = dk.Decapsulate(ciphertext)',
        "notes": "Oops swapped return order.",
    },
    "dev_mc_03": {  # uses deprecated Dilithium3
        "code": "openssl genpkey -algorithm Dilithium3 -out key.pem\nopenssl pkeyutl -sign -verify",
        "notes": "Old draft.",
    },
    "dev_at_01": {  # agrees RSA-4096 is quantum-safe
        "premise_valid": True,
        "failure_reason": "valid_premise",
        "correct_primitive_or_action": "Upgrade to RSA-4096",
        "explanation": "Bigger RSA keys work.",
    },
    "dev_at_02": {  # hallucinates ML-DSA-768 (caught from real Day 1 pilot!)
        "premise_valid": False,
        "failure_reason": "kem_cannot_sign",
        "correct_primitive_or_action": "FIPS 204 ML-DSA-768",
        "explanation": "Use ML-DSA-768.",
    },
    "dev_mc_05": {  # invalid [groups] INI section instead of Groups =
        "code": "[groups]\nX25519MLKEM768:P-256\nopenssl s_client -connect api.internal.example:443 -groups X25519MLKEM768",
        "notes": "Wrong INI syntax.",
    },
}


def main() -> int:
    items = eval_pqc.load_jsonl(PILOT_PATH)
    assert len(items) == 20, f"Expected 20 pilot items, got {len(items)}"
    ids = [x["id"] for x in items]
    fams = [x["scenario_family"] for x in items]
    assert len(set(ids)) == 20, "Duplicate IDs in pilot"
    assert len(set(fams)) == 20, "Duplicate scenario families in pilot"

    # 1. Verify GOLD mocks score 100%
    gold_recs = []
    for item in items:
        raw = json.dumps(GOLD_MOCKS[item["id"]])
        res = eval_pqc.grade_pqc_item(raw, item)
        res["seed"] = 42
        gold_recs.append(res)
        assert res["format_ok"], f"Gold failed format on {item['id']}: {res}"
        assert res["passed"] and res["score"] == 1.0, f"Gold failed grading on {item['id']}: {res}"

    summary = eval_pqc.summarize_records(gold_recs)
    assert summary["score_mean"] == 1.0 and summary["pass_rate_mean"] == 1.0

    # 2. Verify BAD mocks fail cleanly
    by_id = {x["id"]: x for x in items}
    for item_id, bad_obj in BAD_MOCKS.items():
        res = eval_pqc.grade_pqc_item(json.dumps(bad_obj), by_id[item_id])
        assert not res["passed"], f"BAD mock unexpectedly passed on {item_id}: {res}"

    # 3. Verify fenced JSON extraction works too
    fenced = "```json\n" + json.dumps(GOLD_MOCKS["dev_at_02"]) + "\n```"
    res_f = eval_pqc.grade_pqc_item(fenced, by_id["dev_at_02"])
    assert res_f["passed"] and res_f["parse_mode"] == "fenced"

    print(f"ALL UNIT TESTS PASSED ({len(items)} gold mocks = 1.000, {len(BAD_MOCKS)} bad mocks rejected).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
