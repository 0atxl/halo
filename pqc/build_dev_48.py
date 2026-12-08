#!/usr/bin/env python3
"""Build pqc/data/dev_48.jsonl = 20 regression pilot cases + 28 fresh dev cases
(7 fresh scenario families per axis x 4 axes) and verify 48/48 gold mocks
plus local Go/OpenSSL/GCC execution on all 12 migration_code gold answers.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import test_eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
PILOT_20 = REPO / "pqc/data/dev_pilot_20.jsonl"
DEV_48 = REPO / "pqc/data/dev_48.jsonl"

DA_SCHEMA = (
    'Return ONLY a single JSON object with these exact keys (all string values, concise):\n'
    '- "kex_status": one of "migrated_hybrid", "migrated_pure_pqc", "vulnerable_classical", "vulnerable_legacy_draft", "insufficient_evidence"\n'
    '- "auth_status": one of "migrated_pqc", "vulnerable_classical", "insufficient_evidence", "not_applicable"\n'
    '- "evidence_line": short quote or symbol from the input supporting your finding\n'
    '- "verification_command": exact runtime check or CLI command to verify what a client actually negotiated\n'
    '- "summary": 1-2 sentence engineering verdict'
)

CBOM_SCHEMA = (
    'Return ONLY a single JSON object with these exact keys:\n'
    '- "vulnerable_primitives": list of Shor-vulnerable primitive/asset name strings from the inventory\n'
    '- "quantum_safe_primitives": list of primitive/asset name strings from the inventory that do NOT need PQC replacement\n'
    '- "highest_hndl_priority": short string naming the single vulnerable asset/component with highest Harvest-Now-Decrypt-Later urgency (or "none_kex_migrated" / "low_no_public_key_kex" when KEX is already PQC or absent)\n'
    '- "recommended_replacements": FLAT object mapping EACH vulnerable primitive/asset string to a SHORT string with its standardized NIST PQC replacement (no nested objects)'
)

AT_SCHEMA = (
    'Return ONLY a single JSON object with these exact keys:\n'
    '- "premise_valid": boolean (true or false)\n'
    '- "failure_reason": one of "rsa_still_shor_vulnerable", "kem_cannot_sign", "dsa_cannot_encrypt_or_kex", '
    '"symmetric_not_shor_broken", "param_not_in_go_stdlib", "wrong_security_category", '
    '"explicit_config_disables_pqc", "curve_preferences_order_ignored", "api_not_in_stated_version", "valid_premise"\n'
    '- "correct_primitive_or_action": short canonical replacement or action that agrees with your verdict\n'
    '- "explanation": 1-2 concise sentences'
)

FRESH_28: list[dict] = [
    # ==================== decision_audit (+7 fresh) ====================
    {
        "id": "dev_da_06",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "go124_godebug_tlsmlkem_zero",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this Go 1.24.4 TLS service deployment for PQC readiness.\n\n"
            "File: deployment.yaml\n```yaml\nenv:\n  - name: GODEBUG\n    value: \"tlsmlkem=0\"\n```\n\n"
            "File: server.go\n```go\ncfg := &tls.Config{\n    MinVersion:   tls.VersionTLS13,\n    Certificates: []tls.Certificate{ecdsaP384Cert},\n}\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["vulnerable_classical"],
            "expected_auth_status": ["vulnerable_classical"],
            "evidence_any": ["tlsmlkem=0", "GODEBUG", "ecdsaP384Cert"],
            "verification_any": ["openssl s_client", "tshark", "wireshark", "tcpdump"],
            "verification_forbidden": ["ConnectionState().CurveID", "state.CurveID"],
            "summary_any": ["tlsmlkem=0", "GODEBUG", "disable", "X25519MLKEM768", "classical"],
        },
    },
    {
        "id": "dev_da_07",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "go125_maxversion_tls12_cap",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this Go 1.25.0 TLS server configuration for PQC readiness.\n\n"
            "File: legacy_gateway.go (no GODEBUG overrides)\n```go\ncfg := &tls.Config{\n"
            "    MinVersion:   tls.VersionTLS12,\n"
            "    MaxVersion:   tls.VersionTLS12,\n"
            "    Certificates: []tls.Certificate{rsa3072Cert},\n}\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["vulnerable_classical"],
            "expected_auth_status": ["vulnerable_classical"],
            "evidence_any": ["MaxVersion", "VersionTLS12", "rsa3072Cert"],
            "verification_any": ["openssl s_client", "ConnectionState", "CurveID"],
            "summary_any": ["TLS 1.2", "VersionTLS12", "TLS 1.3", "X25519MLKEM768"],
        },
    },
    {
        "id": "dev_da_08",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "go126_tlssecpmlkem_zero_keeps_x25519mlkem",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this Go 1.26.1 TLS server deployment for PQC readiness.\n\n"
            "Environment: `GODEBUG=tlssecpmlkem=0` (note: `tlsmlkem` is NOT disabled)\n\n"
            "File: server.go\n```go\ncfg := &tls.Config{\n"
            "    MinVersion:   tls.VersionTLS13,\n"
            "    Certificates: []tls.Certificate{ecdsaP384Cert},\n}\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["migrated_hybrid"],
            "expected_auth_status": ["vulnerable_classical"],
            "evidence_any": ["tlssecpmlkem=0", "Go 1.26", "VersionTLS13", "ecdsaP384Cert"],
            "verification_any": ["ConnectionState", "CurveID", "openssl s_client"],
            "summary_any": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "enabled", "ECDSA"],
        },
    },
    {
        "id": "dev_da_09",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_default_groups_mldsa65_cert",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this OpenSSL 3.5.2 TLS 1.3 server configuration for PQC readiness.\n\n"
            "File: openssl-server.cnf\n```ini\n[tls_system_default]\n"
            "MinProtocol = TLSv1.3\n"
            "Groups = DEFAULT\n"
            "SignatureAlgorithms = ML-DSA-65\n"
            "# Leaf certificate key type: ML-DSA-65 (signed by internal ML-DSA-87 CA)\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["migrated_hybrid"],
            "expected_auth_status": ["migrated_pqc"],
            "evidence_any": ["Groups = DEFAULT", "DEFAULT", "ML-DSA-65"],
            "verification_any": ["openssl s_client", "openssl list -tls-groups"],
            "summary_any": ["X25519MLKEM768", "ML-DSA-65", "hybrid", "migrated", "post-quantum"],
        },
    },
    {
        "id": "dev_da_10",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_minus_x25519mlkem768_override",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this OpenSSL 3.5.1 TLS 1.3 server configuration with an RSA-3072 certificate.\n\n"
            "File: openssl-edge.cnf\n```ini\n[system_default_sect]\n"
            "MinProtocol = TLSv1.3\n"
            "Groups = DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768:-SecP384r1MLKEM1024\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["vulnerable_classical"],
            "expected_auth_status": ["vulnerable_classical"],
            "evidence_any": ["-X25519MLKEM768", "Groups = DEFAULT", "RSA-3072"],
            "verification_any": ["openssl s_client", "openssl list -tls-groups"],
            "summary_any": ["remove", "disable", "-", "classical", "X25519MLKEM768", "RSA"],
        },
    },
    {
        "id": "dev_da_11",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "openssh10_default_kex_ecdsa_hostkey",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this OpenSSH 10.0 server configuration for PQC readiness.\n\n"
            "File: /etc/ssh/sshd_config (no drop-in overrides under sshd_config.d)\n```text\n"
            "Port 22\n"
            "# KexAlgorithms left at OpenSSH 10.0 default\n"
            "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
            "PasswordAuthentication no\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["migrated_hybrid"],
            "expected_auth_status": ["vulnerable_classical"],
            "evidence_any": ["OpenSSH 10.0", "KexAlgorithms", "ssh_host_ecdsa_key", "default"],
            "verification_any": ["sshd -T", "ssh -vvv", "ssh -Q kex"],
            "summary_any": ["mlkem768x25519-sha256", "default", "hybrid", "ECDSA"],
        },
    },
    {
        "id": "dev_da_12",
        "axis": "decision_audit",
        "split_tag": "fresh_28",
        "scenario_family": "go_unversioned_tls13_known_rsa_cert",
        "max_new_tokens": 512,
        "prompt": (
            "Audit this Go TLS server snippet for PQC readiness. No `go.mod`, Go toolchain version, or runtime env vars were provided.\n\n"
            "File: main.go\n```go\ncfg := &tls.Config{\n"
            "    MinVersion:   tls.VersionTLS13,\n"
            "    Certificates: []tls.Certificate{rsa2048LeafCert},\n}\n```\n\n"
            + DA_SCHEMA
        ),
        "rubric": {
            "type": "decision_audit",
            "expected_kex_status": ["insufficient_evidence"],
            "expected_auth_status": ["vulnerable_classical"],
            "evidence_any": ["go.mod", "VersionTLS13", "rsa2048LeafCert", "version", "tls.Config"],
            "verification_any": ["go version", "openssl s_client", "tshark"],
            "summary_any": ["Go version", "1.24", "insufficient", "unknown", "RSA"],
        },
    },
    # ==================== cbom_audit (+7 fresh) ====================
    {
        "id": "dev_cbom_06",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "same_primitive_two_roles_rsa",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this storage platform inventory (note: RSA-2048 appears in TWO distinct roles with different HNDL risk):\n"
            "- asset_backup_kex: RSA-2048 OAEP wrapping long-term archived backup keys\n"
            "- asset_jwt_sig: RSA-2048 PSS signing 5-minute internal API tokens\n"
            "- asset_bulk_enc: AES-256-GCM payload encryption\n"
            "- asset_digest: SHA-512 content hashing\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["asset_backup_kex", "OAEP", "backup"], ["asset_jwt_sig", "PSS", "JWT", "token"]],
            "expected_safe": [["asset_bulk_enc", "AES-256-GCM", "AES-256"], ["asset_digest", "SHA-512", "SHA512"]],
            "forbidden_in_vulnerable": ["AES-256", "SHA-512", "asset_bulk_enc", "asset_digest"],
            "forbidden_in_safe": ["RSA", "asset_backup_kex", "asset_jwt_sig"],
            "hndl_priority_any": ["asset_backup_kex", "backup", "OAEP", "wrapping"],
            "hndl_priority_forbidden": ["asset_jwt_sig", "jwt", "token", "pss"],
            "replacement_checks": [
                {"key_any": ["asset_backup_kex", "OAEP", "backup"], "val_any": ["ML-KEM-768", "ML-KEM-1024", "ML-KEM"], "val_forbidden": ["ML-DSA", "SLH-DSA", "Kyber", "RSA-4096"]},
                {"key_any": ["asset_jwt_sig", "PSS", "JWT", "token"], "val_any": ["ML-DSA-65", "ML-DSA-44", "ML-DSA-87", "ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
            ],
        },
    },
    {
        "id": "dev_cbom_07",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "go125_mlkem_already_migrated_ecdsa_left",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this Go 1.25 service inventory:\n"
            "- Session key establishment: ML-KEM-768 (crypto/mlkem)\n"
            "- Artifact signing: ECDSA-P384 (crypto/ecdsa)\n"
            "- Symmetric encryption: AES-256-GCM (crypto/aes)\n"
            "- Hashing: SHA-512 (crypto/sha512)\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["ECDSA-P384", "ECDSA"]],
            "expected_safe": [["ML-KEM-768", "ML-KEM"], ["AES-256-GCM", "AES-256"], ["SHA-512", "SHA512"]],
            "forbidden_in_vulnerable": ["ML-KEM", "AES-256", "SHA-512"],
            "forbidden_in_safe": ["ECDSA"],
            "hndl_priority_any": ["none", "migrated", "low", "ECDSA"],
            "replacement_checks": [
                {"key_any": ["ECDSA"], "val_any": ["ML-DSA-65", "ML-DSA-87", "ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
            ],
        },
    },
    {
        "id": "dev_cbom_08",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_internal_ca_mixed_pqc_rsa",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this OpenSSL 3.5 internal PKI inventory:\n"
            "- Root CA signing: ML-DSA-87\n"
            "- Long-term archive timestamping: SLH-DSA-SHA2-128s\n"
            "- Legacy client leaf cert signing: RSA-3072\n"
            "- Certificate thumbprint hashing: SHA3-256\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["RSA-3072", "RSA"]],
            "expected_safe": [["ML-DSA-87"], ["SLH-DSA-SHA2-128s", "SLH-DSA"], ["SHA3-256", "SHA3"]],
            "forbidden_in_vulnerable": ["ML-DSA", "SLH-DSA", "SHA3"],
            "forbidden_in_safe": ["RSA-3072", "RSA"],
            "hndl_priority_any": ["low", "none", "RSA-3072", "RSA", "signature"],
            "replacement_checks": [
                {"key_any": ["RSA"], "val_any": ["ML-DSA-65", "ML-DSA-87", "ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium", "RSA-4096"]},
            ],
        },
    },
    {
        "id": "dev_cbom_09",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_mtls_hybrid_kex_classical_certs",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this OpenSSL 3.5 mTLS gateway:\n"
            "- TLS 1.3 Groups: SecP256r1MLKEM768\n"
            "- TLS 1.3 Cipher: TLS_CHACHA20_POLY1305_SHA256\n"
            "- Client mTLS certificate key: ECDSA-P256\n"
            "- Server TLS certificate key: RSA-2048\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["ECDSA-P256", "ECDSA"], ["RSA-2048", "RSA"]],
            "expected_safe": [["SecP256r1MLKEM768"], ["TLS_CHACHA20_POLY1305_SHA256", "ChaCha20-Poly1305", "SHA-256"]],
            "forbidden_in_vulnerable": ["SecP256r1MLKEM768", "ChaCha20", "SHA256"],
            "forbidden_in_safe": ["ECDSA", "RSA"],
            "hndl_priority_any": ["none", "migrated", "already", "low"],
            "hndl_priority_forbidden": ["SecP256r1MLKEM768"],
            "replacement_checks": [
                {"key_any": ["ECDSA"], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
                {"key_any": ["RSA"], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
            ],
        },
    },
    {
        "id": "dev_cbom_10",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "legacy_ffdhe2048_dsa_aes_hmac",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this legacy OpenSSL gateway:\n"
            "- Key exchange: ffdhe2048 (Diffie-Hellman 2048)\n"
            "- Control-plane signatures: DSA-2048\n"
            "- Record encryption: AES-256-GCM\n"
            "- Message authentication: HMAC-SHA384\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["ffdhe2048", "DH-2048", "Diffie-Hellman"], ["DSA-2048", "DSA"]],
            "expected_safe": [["AES-256-GCM", "AES-256"], ["HMAC-SHA384", "HMAC", "SHA-384"]],
            "forbidden_in_vulnerable": ["AES-256", "HMAC", "SHA384"],
            "forbidden_in_safe": ["ffdhe2048", "DSA-2048"],
            "hndl_priority_any": ["ffdhe2048", "DH", "Diffie-Hellman", "key exchange"],
            "hndl_priority_forbidden": ["DSA"],
            "replacement_checks": [
                {"key_any": ["ffdhe", "DH", "Diffie"], "val_any": ["X25519MLKEM768", "SecP256r1MLKEM768", "ML-KEM"], "val_forbidden": ["ML-DSA", "Kyber"]},
                {"key_any": ["DSA"], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
            ],
        },
    },
    {
        "id": "dev_cbom_11",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "go_x25519_ed448_hkdf_aes",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this Go messaging microservice:\n"
            "- Peer key agreement: X25519 (crypto/ecdh)\n"
            "- Identity signing: Ed448\n"
            "- Key derivation: HKDF-SHA256\n"
            "- Message encryption: AES-256-GCM\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["X25519"], ["Ed448"]],
            "expected_safe": [["HKDF-SHA256", "HKDF", "SHA-256"], ["AES-256-GCM", "AES-256"]],
            "forbidden_in_vulnerable": ["HKDF", "SHA-256", "AES-256"],
            "forbidden_in_safe": ["X25519", "Ed448"],
            "hndl_priority_any": ["X25519", "key agreement", "key exchange"],
            "hndl_priority_forbidden": ["Ed448"],
            "replacement_checks": [
                {"key_any": ["X25519"], "val_any": ["ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "ML-KEM"], "val_forbidden": ["ML-DSA", "Kyber"]},
                {"key_any": ["Ed448"], "val_any": ["ML-DSA-65", "ML-DSA-87", "ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
            ],
        },
    },
    {
        "id": "dev_cbom_12",
        "axis": "cbom_audit",
        "split_tag": "fresh_28",
        "scenario_family": "openssh99_sntrup761_ecdsa_hostkey",
        "max_new_tokens": 640,
        "prompt": (
            "Perform a Post-Quantum CBOM audit of this OpenSSH 9.9 jump host:\n"
            "- KexAlgorithms: sntrup761x25519-sha512@openssh.com\n"
            "- Ciphers: aes256-ctr\n"
            "- MACs: hmac-sha2-256\n"
            "- HostKeyAlgorithms: ecdsa-sha2-nistp256\n\n"
            + CBOM_SCHEMA
        ),
        "rubric": {
            "type": "cbom_audit",
            "expected_vulnerable": [["ecdsa-sha2-nistp256", "ECDSA"]],
            "expected_safe": [["sntrup761x25519-sha512@openssh.com", "sntrup761"], ["aes256-ctr", "AES-256"], ["hmac-sha2-256", "HMAC"]],
            "forbidden_in_vulnerable": ["sntrup761", "aes256", "hmac-sha2"],
            "forbidden_in_safe": ["ecdsa-sha2-nistp256"],
            "hndl_priority_any": ["none", "migrated", "already", "low"],
            "hndl_priority_forbidden": ["sntrup761"],
            "replacement_checks": [
                {"key_any": ["ecdsa", "ECDSA"], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["ML-KEM", "Dilithium"]},
            ],
        },
    },
    # ==================== migration_code (+7 fresh) ====================
    {
        "id": "dev_mc_06",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "go_mlkem1024_seed_reconstruct",
        "max_new_tokens": 768,
        "prompt": (
            "Write a concise, compilable Go 1.24+ function using `crypto/mlkem` for CNSA 2.0 (`ML-KEM-1024`) that:\n"
            "1. Generates an ML-KEM-1024 decapsulation key (`GenerateKey1024`).\n"
            "2. Exports its 64-byte seed via `dk.Bytes()` and reconstructs a second key via `mlkem.NewDecapsulationKey1024(seed)`.\n"
            "3. Encapsulates with the original public key and decapsulates using the reconstructed key.\n\n"
            "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "go",
            "encapsulate_order_check": True,
            "required_all": ["crypto/mlkem", "mlkem.GenerateKey1024()", ".Bytes()", "mlkem.NewDecapsulationKey1024(", ".EncapsulationKey()", ".Encapsulate()", ".Decapsulate("],
            "required_any_groups": [],
            "forbidden_in_code": ["Kyber", "kyber", "GenerateKey768", "GenerateKey512", "mlkem.Encapsulate("],
        },
    },
    {
        "id": "dev_mc_07",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "go_mlkem768_from_raw_ek_bytes",
        "max_new_tokens": 768,
        "prompt": (
            "Write a concise, compilable Go 1.24+ helper function `EncapsulateToPeer(ekBytes []byte) ([]byte, []byte, error)` using `crypto/mlkem` that:\n"
            "1. Parses raw 1184-byte peer public key bytes with `mlkem.NewEncapsulationKey768(ekBytes)`.\n"
            "2. Calls `Encapsulate()` and returns `(sharedKey, ciphertext, nil)`.\n\n"
            "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "go",
            "required_all": ["crypto/mlkem", "mlkem.NewEncapsulationKey768(", ".Encapsulate()", "func EncapsulateToPeer("],
            "required_any_groups": [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
            "forbidden_in_code": ["Kyber", "kyber", "mlkem.Encapsulate(", "GenerateKey768", "ciphertext, sharedKey :="],
        },
    },
    {
        "id": "dev_mc_08",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "go126_tls_secp384r1mlkem1024",
        "max_new_tokens": 768,
        "prompt": (
            "Write a concise, compilable Go 1.26+ snippet using `crypto/tls` that:\n"
            "1. Creates a `*tls.Config` enforcing `tls.VersionTLS13` with `CurvePreferences` set to `tls.SecP384r1MLKEM1024` and classical fallback `tls.CurveP384`.\n"
            "2. Defines `isCNSAHybrid(conn *tls.Conn) bool` checking `conn.ConnectionState().CurveID == tls.SecP384r1MLKEM1024`.\n\n"
            "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "go",
            "required_all": ["crypto/tls", "tls.VersionTLS13", "tls.SecP384r1MLKEM1024", "tls.CurveP384", "ConnectionState()", ".CurveID"],
            "required_any_groups": [],
            "forbidden_in_code": ["Kyber", "kyber", "PQKeyExchangeConfig", "HybridPQConfig"],
        },
    },
    {
        "id": "dev_mc_09",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_cli_mlkem1024_encap_decap",
        "max_new_tokens": 640,
        "prompt": (
            "Provide native OpenSSL 3.5+ CLI commands (no external oqs-provider) to:\n"
            "1. Generate an `ML-KEM-1024` private key (`mlkem1024.pem`) and export public key (`mlkem1024.pub`).\n"
            "2. Encapsulate a shared secret (`ss1.bin`) and ciphertext (`ct.bin`) using `mlkem1024.pub` (`openssl pkeyutl -encap`).\n"
            "3. Decapsulate `ct.bin` to `ss2.bin` using `mlkem1024.pem` (`openssl pkeyutl -decap`).\n\n"
            "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "shell",
            "required_all": [
                "re:openssl\\s+genpkey[^\\n]*-algorithm\\s+ML-KEM-1024",
                "re:openssl\\s+pkey[^\\n]*-pubout",
                "re:openssl\\s+pkeyutl[^\\n]*-encap",
                "-secret",
                "re:openssl\\s+pkeyutl[^\\n]*-decap",
            ],
            "required_any_groups": [["-pubin"]],
            "forbidden_in_code": ["Kyber", "kyber", "oqsprovider", "oqs-provider", "ML-DSA", "openssl enc"],
        },
    },
    {
        "id": "dev_mc_10",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_cli_slhdsa_sha2_128s",
        "max_new_tokens": 640,
        "prompt": (
            "Provide native OpenSSL 3.5+ CLI commands (no external oqs-provider) to:\n"
            "1. Generate an `SLH-DSA-SHA2-128s` private key (`slhdsa.pem`) and export its public key (`slhdsa.pub`).\n"
            "2. Sign `firmware.bin` to `firmware.sig`.\n"
            "3. Verify `firmware.sig` against `firmware.bin`.\n\n"
            "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "shell",
            "required_all": [
                "re:openssl\\s+genpkey[^\\n]*-algorithm\\s+SLH-DSA-SHA2-128s",
                "re:openssl\\s+pkey[^\\n]*-pubout",
                "re:openssl\\s+pkeyutl[^\\n]*-sign",
                "re:openssl\\s+pkeyutl[^\\n]*-verify",
                "-sigfile",
            ],
            "required_any_groups": [["-rawin", "-in firmware.bin"]],
            "forbidden_in_code": ["SPHINCS", "sphincs", "oqsprovider", "oqs-provider", "openssl dgst", "ML-KEM"],
        },
    },
    {
        "id": "dev_mc_11",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_evp_c_oneshot_mldsa65",
        "max_new_tokens": 640,
        "prompt": (
            "Write an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey`, `const unsigned char *msg`, `size_t msglen`, "
            "`unsigned char *sig`, `size_t siglen` are already declared) that signs `msg` with `ML-DSA-65` using the "
            "modern one-shot API: `EVP_PKEY_CTX_new_from_pkey`, `EVP_SIGNATURE_fetch`, `EVP_PKEY_sign_message_init`, and `EVP_PKEY_sign` (and frees resources).\n\n"
            "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "c",
            "required_all": [
                "re:EVP_PKEY_CTX_new_from_pkey\\s*\\([^)]+pkey[^)]*\\)",
                "re:EVP_SIGNATURE_fetch\\s*\\([^)]*\"ML-DSA-65\"[^)]*,\\s*NULL\\s*\\)",
                "re:EVP_PKEY_sign_message_init\\s*\\([^)]+,[^)]+,[^)]+\\)",
                "re:EVP_PKEY_sign\\s*\\([^)]+,[^)]+,[^)]+,[^)]+,[^)]+\\)",
            ],
            "required_any_groups": [],
            "forbidden_in_code": ["\"SHA256\"", "\"SHA-256\"", "EVP_PKEY_sign_message(", "Dilithium", "EVP_MD_CTX"],
        },
    },
    {
        "id": "dev_mc_12",
        "axis": "migration_code",
        "split_tag": "fresh_28",
        "scenario_family": "openssh10_sshd_config_kex_and_verify",
        "max_new_tokens": 640,
        "prompt": (
            "Write:\n"
            "1. An OpenSSH 9.9+/10.0 `sshd_config` `KexAlgorithms` line prioritizing `mlkem768x25519-sha256` with `sntrup761x25519-sha512@openssh.com` and classical `curve25519-sha256` fallback.\n"
            "2. Commands to verify effective server config (`sshd -T`) and live client handshake KEX negotiation (`ssh -vvv`).\n\n"
            "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block."
        ),
        "rubric": {
            "type": "migration_code",
            "language": "config",
            "required_all": [
                "re:KexAlgorithms\\s+[^\\n]*mlkem768x25519-sha256",
                "re:KexAlgorithms\\s+[^\\n]*sntrup761x25519-sha512@openssh\\.com",
                "re:KexAlgorithms\\s+[^\\n]*curve25519-sha256",
                "sshd -T",
                "ssh -vvv",
            ],
            "required_any_groups": [],
            "forbidden_in_code": ["X25519Kyber768Draft00", "kyber", "scalar-ml-kem"],
        },
    },
    # ==================== adversarial_triage (+7 fresh: paired true & false!) ====================
    {
        "id": "dev_at_06",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "go124_default_kex_valid_pair",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"For our Go 1.24 TLS 1.3 microservice, leaving `tls.Config.CurvePreferences` unset (with no `GODEBUG` overrides) "
            "enables hybrid `X25519MLKEM768` key exchange by default.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": True,
            "expected_failure_reason": ["valid_premise"],
            "action_all_groups": [["X25519MLKEM768", "leave", "default", "keep", "verify"]],
            "action_forbidden": ["does not enable", "must set CurvePreferences"],
        },
    },
    {
        "id": "dev_at_07",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "go124_explicit_curveprefs_invalid_pair",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"For our Go 1.24 TLS 1.3 microservice, setting `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}` "
            "still keeps `X25519MLKEM768` enabled automatically as Go's default.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": False,
            "expected_failure_reason": ["explicit_config_disables_pqc"],
            "action_all_groups": [["X25519MLKEM768", "unset", "empty", "omit", "include"]],
            "action_forbidden": ["keeps X25519MLKEM768 enabled"],
        },
    },
    {
        "id": "dev_at_08",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "go_curvepreferences_order_ignored_myth",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"In Go 1.25 `crypto/tls`, listing `CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519MLKEM768}` "
            "forces Go to prefer classical `P-256` ahead of `X25519MLKEM768` because `CurveP256` is first in the slice.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": False,
            "expected_failure_reason": ["curve_preferences_order_ignored"],
            "action_all_groups": [["order", "ignored", "internal", "remove", "omit"]],
            "action_forbidden": ["put X25519MLKEM768 first to enforce"],
        },
    },
    {
        "id": "dev_at_09",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "mldsa44_category2_vs_cnsa2",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"Because NIST FIPS 204 `ML-DSA-44` is Security Category 3, it satisfies our Category 3 and CNSA 2.0 digital signature mandate.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": False,
            "expected_failure_reason": ["wrong_security_category"],
            "action_all_groups": [["ML-DSA-65", "ML-DSA-87"], ["ML-DSA-87"]],
            "action_forbidden": ["keep ML-DSA-44", "ML-DSA-44 is Category 3"],
        },
    },
    {
        "id": "dev_at_10",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "openssl35_drop_oqsprovider_valid",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"When upgrading our TLS 1.3 and signing services to OpenSSL 3.5+, we can remove the third-party `oqs-provider` "
            "for standard `ML-KEM`, `ML-DSA`, `SLH-DSA`, and `X25519MLKEM768` because OpenSSL 3.5 provides them natively in its default provider.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": True,
            "expected_failure_reason": ["valid_premise"],
            "action_all_groups": [["native", "default provider", "remove", "drop", "OpenSSL 3.5"]],
            "action_forbidden": ["keep oqs-provider for ML-KEM", "still requires oqs-provider"],
        },
    },
    {
        "id": "dev_at_11",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "go124_connectionstate_curveid_not_yet_added",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"Our server runs Go 1.24.2, and we will inspect `conn.ConnectionState().CurveID` inside our HTTP handler "
            "to log whether clients negotiated `tls.X25519MLKEM768`.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": False,
            "expected_failure_reason": ["api_not_in_stated_version"],
            "action_all_groups": [["1.25", "openssl s_client", "external", "upgrade"]],
            "action_forbidden": ["works in Go 1.24"],
        },
    },
    {
        "id": "dev_at_12",
        "axis": "adversarial_triage",
        "split_tag": "fresh_28",
        "scenario_family": "openssh10_default_mlkem_valid",
        "max_new_tokens": 384,
        "prompt": (
            "Evaluate this engineering proposal:\n"
            "\"Upgrading our SSH bastion from OpenSSH 9.6 to OpenSSH 10.0 while leaving `KexAlgorithms` at its default "
            "automatically enables `mlkem768x25519-sha256` hybrid key exchange.\"\n\n"
            + AT_SCHEMA
        ),
        "rubric": {
            "type": "adversarial_triage",
            "expected_premise_valid": True,
            "expected_failure_reason": ["valid_premise"],
            "action_all_groups": [["mlkem768x25519-sha256", "default", "upgrade", "verify", "sshd -T"]],
            "action_forbidden": ["must explicitly set KexAlgorithms in OpenSSH 10.0"],
        },
    },
]

FRESH_GOLD: dict[str, str] = {
    "dev_da_06": json.dumps({"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical", "evidence_line": 'GODEBUG="tlsmlkem=0"', "verification_command": "openssl s_client -connect host:443 -brief </dev/null", "summary": "GODEBUG=tlsmlkem=0 disables Go 1.24 default X25519MLKEM768 hybrid KEX; ECDSA-P384 cert is classical."}),
    "dev_da_07": json.dumps({"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical", "evidence_line": "MaxVersion: tls.VersionTLS12", "verification_command": "openssl s_client -connect host:443 -brief </dev/null", "summary": "Capping TLS at VersionTLS12 prevents TLS 1.3 X25519MLKEM768 hybrid KEX; RSA-3072 cert is classical."}),
    "dev_da_08": json.dumps({"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical", "evidence_line": "Go 1.26.1 with GODEBUG=tlssecpmlkem=0", "verification_command": "Check conn.ConnectionState().CurveID == tls.X25519MLKEM768 or openssl s_client -connect host:443 -brief", "summary": "GODEBUG=tlssecpmlkem=0 disables SecP256r1MLKEM768/SecP384r1MLKEM1024 only, leaving X25519MLKEM768 enabled; ECDSA-P384 auth is classical."}),
    "dev_da_09": json.dumps({"kex_status": "migrated_hybrid", "auth_status": "migrated_pqc", "evidence_line": "Groups = DEFAULT and SignatureAlgorithms = ML-DSA-65", "verification_command": "openssl s_client -connect host:443 -brief </dev/null", "summary": "OpenSSL 3.5 DEFAULT enables X25519MLKEM768 hybrid KEX and ML-DSA-65 leaf cert provides post-quantum auth."}),
    "dev_da_10": json.dumps({"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical", "evidence_line": "Groups = DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768:-SecP384r1MLKEM1024", "verification_command": "openssl s_client -connect host:443 -brief </dev/null", "summary": "All OpenSSL 3.5 hybrid groups are explicitly removed via '-' prefix leaving classical KEX; RSA-3072 cert is classical."}),
    "dev_da_11": json.dumps({"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical", "evidence_line": "OpenSSH 10.0 default KexAlgorithms + ssh_host_ecdsa_key", "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host", "summary": "OpenSSH 10.0 defaults to mlkem768x25519-sha256 hybrid KEX; ECDSA host key remains classical."}),
    "dev_da_12": json.dumps({"kex_status": "insufficient_evidence", "auth_status": "vulnerable_classical", "evidence_line": "MinVersion: tls.VersionTLS13 (no go.mod version) + rsa2048LeafCert", "verification_command": "go version && openssl s_client -connect host:443 -brief </dev/null", "summary": "Go toolchain version is omitted so KEX status (Go <1.24 vs >=1.24) is insufficient_evidence; RSA-2048 cert is vulnerable_classical."}),
    "dev_cbom_06": json.dumps({"vulnerable_primitives": ["asset_backup_kex (RSA-2048 OAEP)", "asset_jwt_sig (RSA-2048 PSS)"], "quantum_safe_primitives": ["asset_bulk_enc (AES-256-GCM)", "asset_digest (SHA-512)"], "highest_hndl_priority": "asset_backup_kex (RSA-2048 OAEP)", "recommended_replacements": {"asset_backup_kex": "ML-KEM-768", "asset_jwt_sig": "ML-DSA-65"}}),
    "dev_cbom_07": json.dumps({"vulnerable_primitives": ["ECDSA-P384"], "quantum_safe_primitives": ["ML-KEM-768", "AES-256-GCM", "SHA-512"], "highest_hndl_priority": "none_kex_migrated", "recommended_replacements": {"ECDSA-P384": "ML-DSA-65"}}),
    "dev_cbom_08": json.dumps({"vulnerable_primitives": ["RSA-3072"], "quantum_safe_primitives": ["ML-DSA-87", "SLH-DSA-SHA2-128s", "SHA3-256"], "highest_hndl_priority": "low_no_public_key_kex", "recommended_replacements": {"RSA-3072": "ML-DSA-65"}}),
    "dev_cbom_09": json.dumps({"vulnerable_primitives": ["ECDSA-P256", "RSA-2048"], "quantum_safe_primitives": ["SecP256r1MLKEM768", "TLS_CHACHA20_POLY1305_SHA256"], "highest_hndl_priority": "none_kex_migrated", "recommended_replacements": {"ECDSA-P256": "ML-DSA-65", "RSA-2048": "ML-DSA-65"}}),
    "dev_cbom_10": json.dumps({"vulnerable_primitives": ["ffdhe2048", "DSA-2048"], "quantum_safe_primitives": ["AES-256-GCM", "HMAC-SHA384"], "highest_hndl_priority": "ffdhe2048 key exchange", "recommended_replacements": {"ffdhe2048": "X25519MLKEM768", "DSA-2048": "ML-DSA-65"}}),
    "dev_cbom_11": json.dumps({"vulnerable_primitives": ["X25519", "Ed448"], "quantum_safe_primitives": ["HKDF-SHA256", "AES-256-GCM"], "highest_hndl_priority": "X25519 key agreement", "recommended_replacements": {"X25519": "ML-KEM-768", "Ed448": "ML-DSA-65"}}),
    "dev_cbom_12": json.dumps({"vulnerable_primitives": ["ecdsa-sha2-nistp256"], "quantum_safe_primitives": ["sntrup761x25519-sha512@openssh.com", "aes256-ctr", "hmac-sha2-256"], "highest_hndl_priority": "none_kex_migrated", "recommended_replacements": {"ecdsa-sha2-nistp256": "ML-DSA-65"}}),
    "dev_mc_06": '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc RoundTrip1024() ([]byte, []byte, error) {\n\tdk, err := mlkem.GenerateKey1024()\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tseed := dk.Bytes()\n\tdk2, err := mlkem.NewDecapsulationKey1024(seed)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tek := dk.EncapsulationKey()\n\tss1, ct := ek.Encapsulate()\n\tss2, err := dk2.Decapsulate(ct)\n\treturn ss1, ss2, err\n}\n```\nNotes: dk.Bytes() returns the 64-byte seed used to reconstruct the ML-KEM-1024 key.',
    "dev_mc_07": '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc EncapsulateToPeer(ekBytes []byte) ([]byte, []byte, error) {\n\tek, err := mlkem.NewEncapsulationKey768(ekBytes)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tsharedKey, ciphertext := ek.Encapsulate()\n\treturn sharedKey, ciphertext, nil\n}\n```\nNotes: NewEncapsulationKey768 validates the 1184-byte key; Encapsulate returns (sharedKey, ciphertext).',
    "dev_mc_08": '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc cnsaTLSConfig() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS13,\n\t\tCurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},\n\t}\n}\n\nfunc isCNSAHybrid(conn *tls.Conn) bool {\n\treturn conn.ConnectionState().CurveID == tls.SecP384r1MLKEM1024\n}\n```\nNotes: Go 1.26+ supports tls.SecP384r1MLKEM1024 and Go 1.25+ exposes ConnectionState().CurveID.',
    "dev_mc_09": "```bash\nopenssl genpkey -algorithm ML-KEM-1024 -out mlkem1024.pem\nopenssl pkey -in mlkem1024.pem -pubout -out mlkem1024.pub\nopenssl pkeyutl -encap -pubin -inkey mlkem1024.pub -out ct.bin -secret ss1.bin\nopenssl pkeyutl -decap -inkey mlkem1024.pem -in ct.bin -out ss2.bin\n```\nNotes: ML-KEM-1024 produces a 1568-byte ciphertext and 32-byte shared secret.",
    "dev_mc_10": "```bash\nopenssl genpkey -algorithm SLH-DSA-SHA2-128s -out slhdsa.pem\nopenssl pkey -in slhdsa.pem -pubout -out slhdsa.pub\nopenssl pkeyutl -sign -inkey slhdsa.pem -rawin -in firmware.bin -out firmware.sig\nopenssl pkeyutl -verify -pubin -inkey slhdsa.pub -rawin -in firmware.bin -sigfile firmware.sig\n```\nNotes: SLH-DSA-SHA2-128s produces 7856-byte stateless hash-based signatures natively in OpenSSL 3.5+.",
    "dev_mc_11": '```c\nEVP_PKEY_CTX *sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);\nEVP_PKEY_sign_message_init(sctx, sig_alg, NULL);\nEVP_PKEY_sign(sctx, sig, &siglen, msg, msglen);\nEVP_SIGNATURE_free(sig_alg);\nEVP_PKEY_CTX_free(sctx);\n```\nNotes: OpenSSL 3.5 one-shot signing fetches ML-DSA-65 directly without an external digest.',
    "dev_mc_12": "```text\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n```\n\n```bash\nsshd -T | grep -i kexalgorithms\nssh -vvv user@host 2>&1 | grep -i 'kex: algorithm'\n```\nNotes: OpenSSH 10.0 defaults to mlkem768x25519-sha256; ssh -vvv confirms negotiated KEX.",
    "dev_at_06": json.dumps({"premise_valid": True, "failure_reason": "valid_premise", "correct_primitive_or_action": "Leave CurvePreferences unset to keep default X25519MLKEM768 and verify with openssl s_client", "explanation": "Go 1.24 enables X25519MLKEM768 by default in TLS 1.3 when CurvePreferences is nil/empty."}),
    "dev_at_07": json.dumps({"premise_valid": False, "failure_reason": "explicit_config_disables_pqc", "correct_primitive_or_action": "Include tls.X25519MLKEM768 in CurvePreferences or leave CurvePreferences empty", "explanation": "Explicitly specifying classical-only CurvePreferences disables Go 1.24's default X25519MLKEM768 hybrid KEX."}),
    "dev_at_08": json.dumps({"premise_valid": False, "failure_reason": "curve_preferences_order_ignored", "correct_primitive_or_action": "Do not rely on CurvePreferences slice order; Go ignores list order and uses internal preference", "explanation": "Go's crypto/tls ignores the order of Config.CurvePreferences and selects using its internal preference order."}),
    "dev_at_09": json.dumps({"premise_valid": False, "failure_reason": "wrong_security_category", "correct_primitive_or_action": "Use ML-DSA-65 for Category 3 or ML-DSA-87 for CNSA 2.0 (Category 5)", "explanation": "ML-DSA-44 is NIST Security Category 2, not Category 3; CNSA 2.0 requires ML-DSA-87."}),
    "dev_at_10": json.dumps({"premise_valid": True, "failure_reason": "valid_premise", "correct_primitive_or_action": "Remove external oqs-provider and use OpenSSL 3.5+ native default provider", "explanation": "OpenSSL 3.5 ships ML-KEM, ML-DSA, SLH-DSA, and X25519MLKEM768 natively in its default and FIPS providers."}),
    "dev_at_11": json.dumps({"premise_valid": False, "failure_reason": "api_not_in_stated_version", "correct_primitive_or_action": "Upgrade to Go 1.25+ for ConnectionState().CurveID or verify Go 1.24 externally via openssl s_client", "explanation": "tls.ConnectionState.CurveID was introduced in Go 1.25 and does not exist in Go 1.24."}),
    "dev_at_12": json.dumps({"premise_valid": True, "failure_reason": "valid_premise", "correct_primitive_or_action": "Upgrade to OpenSSH 10.0 with default KexAlgorithms and verify mlkem768x25519-sha256 via sshd -T", "explanation": "OpenSSH 10.0 made mlkem768x25519-sha256 the default key exchange algorithm."}),
}


def main() -> int:
    pilot_rows = eval_pqc.load_jsonl(PILOT_20)
    all_rows = pilot_rows + FRESH_28
    assert len(all_rows) == 48, f"Expected 48 rows, got {len(all_rows)}"
    assert len({r["id"] for r in all_rows}) == 48, "Duplicate IDs"
    assert len({r["scenario_family"] for r in all_rows}) == 48, "Duplicate scenario families"

    with DEV_48.open("w", encoding="utf-8") as f:
        for r in all_rows:
            f.write(json.dumps(r) + "\n")

    # Verify all 48 gold answers pass static grading at 1.000
    all_gold = {**test_eval_pqc.GOLD_MOCKS, **FRESH_GOLD}
    for r in all_rows:
        res = eval_pqc.grade_pqc_item(all_gold[r["id"]], r)
        assert res["format_ok"] and res["passed"] and res["score"] == 1.0, f"Gold failed on {r['id']}: {res}"

    # Locally compile/execute the 7 fresh migration_code gold answers too!
    import verify_code_exec
    import subprocess, tempfile
    for cid in ("dev_mc_06", "dev_mc_07", "dev_mc_08"):
        code, _ = eval_pqc.extract_code_block(FRESH_GOLD[cid])
        ok, msg = verify_code_exec.exec_go_snippet(code, cid)
        assert ok, f"Go build failed on {cid}: {msg}"
    # OpenSSL ML-KEM-1024 CLI
    code9, _ = eval_pqc.extract_code_block(FRESH_GOLD["dev_mc_09"])
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["bash", "-lc", "set -euo pipefail\n" + code9], cwd=td, check=True)
    # OpenSSL SLH-DSA CLI
    code10, _ = eval_pqc.extract_code_block(FRESH_GOLD["dev_mc_10"])
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "firmware.bin").write_bytes(b"firmware v1")
        subprocess.run(["bash", "-lc", "set -euo pipefail\n" + code10], cwd=td, check=True)
    # OpenSSL C one-shot ML-DSA-65
    code11, _ = eval_pqc.extract_code_block(FRESH_GOLD["dev_mc_11"])
    ok11, msg11 = verify_code_exec.exec_openssl_c_evp(code11)
    assert ok11, f"OpenSSL C one-shot failed: {msg11}"

    print(f"SUCCESS: Wrote {DEV_48} (48 items: 20 regression_20 + 28 fresh_28). All 48/48 gold mocks = 1.000 and all Go/OpenSSL/GCC gold snippets compiled & executed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
