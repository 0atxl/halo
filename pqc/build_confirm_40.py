#!/usr/bin/env python3
"""Build blind 40-item confirmation benchmark pqc/data/confirm_40.jsonl (10/axis).

Strict isolation rules:
- Authored from scratch using primary NIST FIPS 203/204/205, Go 1.24-1.26, OpenSSL 3.5+,
  and OpenSSH 9.8-10.0 behavior (zero Nebius teacher outputs).
- Zero scenario_family overlap with dev_48.jsonl or test_160.jsonl.
- Audited on BOTH prompts and normalized gold solutions against sft_train_v2.jsonl
  and dpo_train_v1.jsonl BEFORE running any model inference.
- cbom_audit includes 6 brand-new unseen config formats (Caddyfile, Traefik YAML,
  Terraform HCL, Kubernetes/cert-manager YAML, Rust/rustls TOML, Python JWT/cryptography)
  not used in training, dev_48, or test_160.
- migration_code Go items include behavioral `go test` suites verified against pinned
  Go 1.24 / 1.25 / 1.26 and OpenSSL 3.5+ toolchains on HF Jobs.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_dev_48  # noqa: E402
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
DEV_48_PATH = REPO / "pqc" / "data" / "dev_48.jsonl"
TEST_160_PATH = REPO / "pqc" / "data" / "test_160.jsonl"
OUT_PATH = REPO / "pqc" / "data" / "confirm_40.jsonl"
GOLD_PATH = REPO / "pqc" / ".cache" / "confirm_40_gold.jsonl"
LOCK_PATH = REPO / "pqc" / "reports" / "confirm_40_lock.json"

DA_SCHEMA = build_dev_48.DA_SCHEMA
CBOM_SCHEMA = build_dev_48.CBOM_SCHEMA
AT_SCHEMA = build_dev_48.AT_SCHEMA


# ---------------------------------------------------------------------------
# Axis 1: decision_audit (10 items)
# ---------------------------------------------------------------------------


def build_decision_audit_10() -> tuple[list[dict[str, Any]], dict[str, str]]:
    items: list[dict[str, Any]] = []
    gold: dict[str, str] = {}

    def add(
        idx: int,
        family: str,
        prompt_body: str,
        kex_status: list[str],
        auth_status: list[str],
        evidence_any: list[str],
        verification_any: list[str],
        summary_any: list[str],
        gold_obj: dict[str, str],
        verification_forbidden: list[str] | None = None,
    ) -> None:
        item_id = f"confirm_da_{idx:02d}"
        rubric: dict[str, Any] = {
            "type": "decision_audit",
            "expected_kex_status": kex_status,
            "expected_auth_status": auth_status,
            "evidence_any": evidence_any,
            "verification_any": verification_any,
            "summary_any": summary_any,
        }
        if verification_forbidden:
            rubric["verification_forbidden"] = verification_forbidden
        items.append({
            "id": item_id,
            "axis": "decision_audit",
            "split_tag": "confirm_core",
            "scenario_family": family,
            "max_new_tokens": 512,
            "prompt": f"{prompt_body}\n\n{DA_SCHEMA}",
            "rubric": rubric,
        })
        gold[item_id] = json.dumps(gold_obj)

    add(
        1,
        "confirm_go125_k8s_http2_nil_curveprefs_ecdsa384",
        "Review this Kubernetes HTTP/2 billing API service compiled with Go 1.25.3 (empty container `env:`, no `GODEBUG` set).\n\n"
        "Manifest snippet (`billing-deploy.yaml`):\n"
        "```yaml\nimage: registry.internal/billing-api:go1.25.3\nenv: []\n```\n\n"
        "Go listener (`cmd/api/tls.go`):\n"
        "```go\nlistenerCfg := &tls.Config{\n"
        "    MinVersion:   tls.VersionTLS13,\n"
        "    Certificates: []tls.Certificate{ecdsaP384Leaf},\n"
        "    NextProtos:   []string{\"h2\"},\n"
        "}\n```",
        ["migrated_hybrid"],
        ["vulnerable_classical"],
        ["go 1.25", "CurvePreferences", "MinVersion", "ecdsaP384Leaf"],
        ["CurveID", "ConnectionState", "openssl s_client"],
        ["X25519MLKEM768", "default", "ECDSA", "P-384", "classical"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "go1.25.3 with nil CurvePreferences and MinVersion: tls.VersionTLS13; ecdsaP384Leaf cert",
            "verification_command": "Check conn.ConnectionState().CurveID == tls.X25519MLKEM768 or run openssl s_client -connect host:443 -brief",
            "summary": "Go 1.25 enables X25519MLKEM768 by default in TLS 1.3 when CurvePreferences is nil, while the ECDSA P-384 leaf certificate remains classically vulnerable.",
        },
    )

    add(
        2,
        "confirm_go126_grpc_explicit_secp384mlkem_mtls",
        "Check PQC readiness of this Go 1.26.2 internal gRPC mTLS listener (`GODEBUG` unset).\n\n"
        "File: `internal/rpc/mtls.go`\n"
        "```go\nrpcTLS := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    ClientAuth:       tls.RequireAndVerifyClientCert,\n"
        "    ClientCAs:        internalCAPool,\n"
        "    Certificates:     []tls.Certificate{ecdsaP384ServerCert},\n"
        "    CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384},\n"
        "}\n```",
        ["migrated_hybrid"],
        ["vulnerable_classical"],
        ["SecP384r1MLKEM1024", "CurvePreferences", "ecdsaP384ServerCert"],
        ["CurveID", "ConnectionState", "openssl s_client"],
        ["SecP384r1MLKEM1024", "hybrid", "ECDSA", "classical"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384} with MinVersion TLS 1.3 and ecdsaP384ServerCert",
            "verification_command": "Verify peer connection state CurveID == tls.SecP384r1MLKEM1024 or run openssl s_client -connect grpc:8443 -groups SecP384r1MLKEM1024 -brief",
            "summary": "Explicit SecP384r1MLKEM1024 in Go 1.26 TLS 1.3 provides hybrid PQC key exchange, whereas ECDSA P-384 certificates are still Shor-vulnerable.",
        },
    )

    add(
        3,
        "confirm_go124_explicit_hybrid_ed25519_no_curveid",
        "Evaluate this Go 1.24.4 edge proxy configuration (`GODEBUG` unset) and choose a verification check valid on Go 1.24.\n\n"
        "File: `proxy/tls_setup.go`\n"
        "```go\nproxyTLS := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    Certificates:     []tls.Certificate{ed25519LeafCert},\n"
        "    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},\n"
        "}\n```",
        ["migrated_hybrid"],
        ["vulnerable_classical"],
        ["X25519MLKEM768", "ed25519LeafCert", "MinVersion"],
        ["openssl s_client", "tshark", "wireshark", "tcpdump", "metrics"],
        ["X25519MLKEM768", "Ed25519", "classical", "Go 1.24"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "Go 1.24.4 tls.Config with X25519MLKEM768 and ed25519LeafCert",
            "verification_command": "openssl s_client -connect edge:443 -groups X25519MLKEM768 -brief </dev/null",
            "summary": "X25519MLKEM768 delivers hybrid KEX under Go 1.24 (verified externally since CurveID is Go 1.25+), while Ed25519 authentication remains classically vulnerable.",
        },
        verification_forbidden=["ConnectionState().CurveID", "state.CurveID"],
    )

    add(
        4,
        "confirm_openssl35_pure_mlkem1024_mldsa87_cert",
        "Inspect this OpenSSL 3.5.0 high-assurance enclave TLS configuration (`cat /etc/ssl/enclave.cnf`).\n\n"
        "```ini\n[enclave_tls]\n"
        "MinProtocol = TLSv1.3\n"
        "Groups = MLKEM1024\n"
        "SignatureAlgorithms = ML-DSA-87\n"
        "Certificate = /etc/ssl/certs/enclave-mldsa87.pem\n"
        "# Provisioned leaf cert uses ML-DSA-87 signed by an offline ML-DSA-87 root\n"
        "```",
        ["migrated_pure_pqc", "migrated_hybrid"],
        ["migrated_pqc"],
        ["MLKEM1024", "ML-DSA-87", "MinProtocol = TLSv1.3"],
        ["openssl s_client", "openssl list -tls-groups", "openssl x509"],
        ["MLKEM1024", "ML-DSA-87", "pure", "post-quantum", "CNSA"],
        {
            "kex_status": "migrated_pure_pqc",
            "auth_status": "migrated_pqc",
            "evidence_line": "Groups = MLKEM1024; SignatureAlgorithms = ML-DSA-87; enclave-mldsa87.pem",
            "verification_command": "openssl s_client -connect enclave:443 -groups MLKEM1024 -brief </dev/null && openssl x509 -in /etc/ssl/certs/enclave-mldsa87.pem -noout -text",
            "summary": "Both TLS 1.3 key exchange (pure MLKEM1024) and peer authentication (ML-DSA-87) are migrated to standardized FIPS 203/204 PQC.",
        },
    )

    add(
        5,
        "confirm_openssl35_question_optional_hybrid_rsa4096",
        "Assess PQC posture for an internal portal running OpenSSL 3.5.1 with an RSA-4096 leaf certificate.\n\n"
        "File: `/etc/ssl/portal.cnf`\n"
        "```ini\n[portal_ssl_sect]\n"
        "MinProtocol = TLSv1.3\n"
        "Groups = ?X25519MLKEM768:X25519:P-256\n"
        "CipherSuites = TLS_AES_256_GCM_SHA384\n"
        "```",
        ["migrated_hybrid"],
        ["vulnerable_classical"],
        ["?X25519MLKEM768", "Groups =", "RSA-4096"],
        ["openssl s_client", "openssl list -tls-groups"],
        ["X25519MLKEM768", "optional", "RSA-4096", "classical"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "Groups = ?X25519MLKEM768:X25519:P-256 under OpenSSL 3.5.1 with RSA-4096 cert",
            "verification_command": "openssl s_client -connect portal:443 -groups X25519MLKEM768 -brief </dev/null",
            "summary": "On OpenSSL 3.5.1, ?X25519MLKEM768 enables hybrid KEX with classical fallback, whereas the RSA-4096 certificate remains quantum-vulnerable.",
        },
    )

    add(
        6,
        "confirm_openssh10_minus_nistp_append_keeps_mlkem_ed25519_host",
        "Audit the OpenSSH `10.0p1` bastion daemon configuration below for BOTH key exchange (`kex_status`) and server host-key authentication (`auth_status`).\n\n"
        "File: `/etc/ssh/sshd_config` (OpenSSH 10.0p1)\n"
        "```text\nListenAddress 0.0.0.0:22\n"
        "KexAlgorithms -ecdh-sha2-nistp256,ecdh-sha2-nistp384\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n"
        "PasswordAuthentication no\n"
        "```",
        ["migrated_hybrid"],
        ["vulnerable_classical"],
        ["KexAlgorithms -ecdh-sha2-nistp256", "ssh_host_ed25519_key", "OpenSSH 10.0"],
        ["sshd -T", "ssh -vvv", "kexalgorithms"],
        ["mlkem768x25519-sha256", "default", "removes", "Ed25519", "classical"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "OpenSSH 10.0p1 KexAlgorithms -ecdh-sha2-nistp256,ecdh-sha2-nistp384 keeps default mlkem768x25519-sha256; HostKey ssh_host_ed25519_key",
            "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@bastion",
            "summary": "Using '-' in KexAlgorithms on OpenSSH 10.0 only strips the listed NIST curves and retains default mlkem768x25519-sha256, while ssh_host_ed25519_key remains classical.",
        },
    )

    add(
        7,
        "confirm_openssh98_explicit_classical_kex_ecdsa_host",
        "Audit this OpenSSH `9.8p1` jump host daemon config for BOTH key exchange (`kex_status`) and server host-key authentication (`auth_status`).\n\n"
        "File: `/etc/ssh/sshd_config` (OpenSSH 9.8p1)\n"
        "```text\nPort 2222\n"
        "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp384\n"
        "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
        "```",
        ["vulnerable_classical"],
        ["vulnerable_classical"],
        ["curve25519-sha256", "ssh_host_ecdsa_key", "9.8"],
        ["sshd -T", "ssh -vvv", "ssh -Q kex"],
        ["classical", "mlkem768x25519-sha256", "ECDSA", "9.8"],
        {
            "kex_status": "vulnerable_classical",
            "auth_status": "vulnerable_classical",
            "evidence_line": "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp384 on OpenSSH 9.8p1 with ssh_host_ecdsa_key",
            "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv -p 2222 user@jumphost",
            "summary": "OpenSSH 9.8p1 precedes ML-KEM support and explicitly restricts KexAlgorithms to classical curves; the ECDSA host key is also classical.",
        },
    )

    add(
        8,
        "confirm_unversioned_haproxy_missing_openssl_and_cert",
        "Determine PQC readiness for this HAProxy ingress snippet (binary version, linked OpenSSL version, and certificate file contents were omitted from the ticket).\n\n"
        "File: `/etc/haproxy/haproxy.cfg`\n"
        "```haproxy\nfrontend https_in\n"
        "    bind :443 ssl crt /etc/haproxy/certs/gw.pem ssl-min-ver TLSv1.3\n"
        "    http-request deny unless { ssl_fc_protocol eq TLSv1.3 }\n"
        "```",
        ["insufficient_evidence"],
        ["insufficient_evidence"],
        ["haproxy", "gw.pem", "version", "omitted", "TLSv1.3"],
        ["haproxy -vv", "openssl version", "openssl s_client", "openssl x509"],
        ["version", "curves", "certificate", "insufficient", "unknown"],
        {
            "kex_status": "insufficient_evidence",
            "auth_status": "insufficient_evidence",
            "evidence_line": "bind :443 ssl crt /etc/haproxy/certs/gw.pem ssl-min-ver TLSv1.3 without OpenSSL/HAProxy version or curves",
            "verification_command": "haproxy -vv && openssl version && openssl s_client -connect host:443 -brief </dev/null && openssl x509 -in /etc/haproxy/certs/gw.pem -noout -text",
            "summary": "Without knowing the HAProxy/OpenSSL runtime version, effective curves, or certificate signature algorithm inside gw.pem, neither KEX nor authentication posture can be determined.",
        },
    )

    add(
        9,
        "confirm_openssl35_star_predicted_keyshare_vault_cert_unknown",
        "Evaluate PQC posture for an OpenSSL 3.5.2 API gateway whose TLS leaf certificate is fetched dynamically at boot from an external KMS (`pkcs11:object=api-gw`, key type not specified).\n\n"
        "File: `/etc/ssl/gateway.cnf`\n"
        "```ini\n[gw_sect]\n"
        "MinProtocol = TLSv1.3\n"
        "Groups = *X25519MLKEM768:SecP256r1MLKEM768:X25519\n"
        "```",
        ["migrated_hybrid"],
        ["insufficient_evidence"],
        ["*X25519MLKEM768", "pkcs11", "Groups ="],
        ["openssl s_client", "openssl x509"],
        ["X25519MLKEM768", "hybrid", "certificate", "KMS", "pkcs11", "unknown"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "insufficient_evidence",
            "evidence_line": "Groups = *X25519MLKEM768:SecP256r1MLKEM768:X25519 on OpenSSL 3.5.2; KMS pkcs11 cert key type omitted",
            "verification_command": "openssl s_client -connect gateway:443 -brief </dev/null | grep -E 'Negotiated|Peer signature'",
            "summary": "OpenSSL 3.5.2 with *X25519MLKEM768 configures hybrid PQC key exchange and key share prediction, while the dynamic KMS certificate algorithm is not shown.",
        },
    )

    add(
        10,
        "confirm_openssh10_explicit_sntrup761_hybrid_rsa_host",
        "Audit this OpenSSH `10.0p1` storage replication daemon config for key exchange (`kex_status`) and server host-key authentication (`auth_status`). Note whether the configured KEX algorithm is hybrid PQC.\n\n"
        "File: `/etc/ssh/sshd_config` (OpenSSH 10.0p1)\n"
        "```text\nListenAddress 10.20.0.5\n"
        "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
        "HostKey /etc/ssh/ssh_host_rsa_key\n"
        "```",
        ["migrated_hybrid"],
        ["vulnerable_classical"],
        ["sntrup761x25519-sha512@openssh.com", "ssh_host_rsa_key"],
        ["sshd -T", "ssh -vvv"],
        ["NTRU", "hybrid", "RSA", "classical"],
        {
            "kex_status": "migrated_hybrid",
            "auth_status": "vulnerable_classical",
            "evidence_line": "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256; HostKey /etc/ssh/ssh_host_rsa_key",
            "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv repl@10.20.0.5",
            "summary": "sntrup761x25519-sha512@openssh.com is a post-quantum NTRU Prime hybrid key exchange (not a draft of ML-KEM), whereas the RSA host key remains vulnerable to Shor's algorithm.",
        },
    )

    return items, gold


# ---------------------------------------------------------------------------
# Axis 2: migration_code (10 items with pinned toolchain & behavioral Go tests)
# ---------------------------------------------------------------------------


def build_migration_code_10() -> tuple[list[dict[str, Any]], dict[str, str]]:
    items: list[dict[str, Any]] = []
    gold: dict[str, str] = {}

    def add_mc(
        idx: int,
        family: str,
        prompt: str,
        language: str,
        req_all: list[str],
        req_groups: list[list[str]],
        forbidden: list[str],
        exec_spec: dict[str, Any],
        gold_code: str,
        encap_order: bool = False,
        max_new_tokens: int = 768,
    ) -> None:
        item_id = f"confirm_mc_{idx:02d}"
        rubric: dict[str, Any] = {
            "type": "migration_code",
            "language": language,
            "required_all": req_all,
            "required_any_groups": req_groups,
            "forbidden_in_code": forbidden,
        }
        if encap_order:
            rubric["encapsulate_order_check"] = True
        items.append({
            "id": item_id,
            "axis": "migration_code",
            "split_tag": "confirm_core",
            "scenario_family": family,
            "max_new_tokens": max_new_tokens,
            "prompt": prompt,
            "rubric": rubric,
            "exec_spec": exec_spec,
        })
        gold[item_id] = gold_code

    add_mc(
        1,
        "confirm_go124_reload_dk768_from_dk_bytes",
        "Write a concise, compilable Go 1.24+ function `ReloadMLKEM768FromSeed(dk *mlkem.DecapsulationKey768) (*mlkem.DecapsulationKey768, error)` using `crypto/mlkem` and `bytes` that:\n"
        "1. Serializes the 64-byte seed with `dk.Bytes()`.\n"
        "2. Reconstructs the decapsulation key via `mlkem.NewDecapsulationKey768(seed)`.\n"
        "3. Returns an error via `fmt.Errorf` if `bytes.Equal(reloaded.EncapsulationKey().Bytes(), dk.EncapsulationKey().Bytes())` is false, otherwise returns `reloaded, nil`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "bytes", "fmt", "mlkem.DecapsulationKey768", ".Bytes()", "mlkem.NewDecapsulationKey768(", "bytes.Equal(", "func ReloadMLKEM768FromSeed("],
        [],
        ["Kyber", "NewDecapsulationKey1024", "NewDecapsulationKey512", "mlkem.Encapsulate("],
        {
            "kind": "go_build",
            "go_mod_ver": "1.24",
            "go_test_code": (
                "package pqcexec\n\n"
                "import (\n\t\"bytes\"\n\t\"crypto/mlkem\"\n\t\"testing\"\n)\n\n"
                "func TestReloadMLKEM768FromSeed(t *testing.T) {\n"
                "\tdk, err := mlkem.GenerateKey768()\n"
                "\tif err != nil { t.Fatal(err) }\n"
                "\treloaded, err := ReloadMLKEM768FromSeed(dk)\n"
                "\tif err != nil { t.Fatal(err) }\n"
                "\tss1, ct := reloaded.EncapsulationKey().Encapsulate()\n"
                "\tss2, err := dk.Decapsulate(ct)\n"
                "\tif err != nil || !bytes.Equal(ss1, ss2) { t.Fatalf(\"shared secret mismatch: err=%v\", err) }\n"
                "}\n"
            ),
        },
        '```go\npackage pqcexec\n\nimport (\n\t"bytes"\n\t"crypto/mlkem"\n\t"fmt"\n)\n\nfunc ReloadMLKEM768FromSeed(dk *mlkem.DecapsulationKey768) (*mlkem.DecapsulationKey768, error) {\n\treloaded, err := mlkem.NewDecapsulationKey768(dk.Bytes())\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\tif !bytes.Equal(reloaded.EncapsulationKey().Bytes(), dk.EncapsulationKey().Bytes()) {\n\t\treturn nil, fmt.Errorf("reloaded ML-KEM-768 encapsulation key mismatch")\n\t}\n\treturn reloaded, nil\n}\n```\nNotes: dk.Bytes() exports the 64-byte FIPS 203 seed so NewDecapsulationKey768 deterministically restores the exact same keypair.',
    )

    add_mc(
        2,
        "confirm_go124_derive_session_key_1024",
        "Write a concise, compilable Go 1.24+ function `DeriveSessionKey1024(dk *mlkem.DecapsulationKey1024) (sessionKey [32]byte, ctLen int, err error)` importing `crypto/mlkem`, `crypto/sha256`, `crypto/subtle`, and `fmt` that:\n"
        "1. Calls `ss1, ct := dk.EncapsulationKey().Encapsulate()` and `ss2, err := dk.Decapsulate(ct)`.\n"
        "2. Checks `subtle.ConstantTimeCompare(ss1, ss2) == 1` and `len(ct) == mlkem.CiphertextSize1024`, returning an error via `fmt.Errorf` if either fails.\n"
        "3. Returns `sha256.Sum256(ss1), len(ct), nil`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "crypto/sha256", "crypto/subtle", "fmt", "mlkem.DecapsulationKey1024", ".Encapsulate()", ".Decapsulate(", "subtle.ConstantTimeCompare(", "mlkem.CiphertextSize1024", "sha256.Sum256(", "func DeriveSessionKey1024("],
        [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:?=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
        ["Kyber", "GenerateKey512", "mlkem.Encapsulate("],
        {
            "kind": "go_build",
            "go_mod_ver": "1.24",
            "go_test_code": (
                "package pqcexec\n\n"
                "import (\n\t\"crypto/mlkem\"\n\t\"testing\"\n)\n\n"
                "func TestDeriveSessionKey1024(t *testing.T) {\n"
                "\tdk, err := mlkem.GenerateKey1024()\n"
                "\tif err != nil { t.Fatal(err) }\n"
                "\tkey, ctLen, err := DeriveSessionKey1024(dk)\n"
                "\tif err != nil { t.Fatal(err) }\n"
                "\tif ctLen != mlkem.CiphertextSize1024 || key == ([32]byte{}) {\n"
                "\t\tt.Fatalf(\"unexpected output ctLen=%d\", ctLen)\n"
                "\t}\n"
                "}\n"
            ),
        },
        '```go\npackage pqcexec\n\nimport (\n\t"crypto/mlkem"\n\t"crypto/sha256"\n\t"crypto/subtle"\n\t"fmt"\n)\n\nfunc DeriveSessionKey1024(dk *mlkem.DecapsulationKey1024) (sessionKey [32]byte, ctLen int, err error) {\n\tss1, ct := dk.EncapsulationKey().Encapsulate()\n\tss2, err := dk.Decapsulate(ct)\n\tif err != nil {\n\t\treturn sessionKey, 0, err\n\t}\n\tif subtle.ConstantTimeCompare(ss1, ss2) != 1 || len(ct) != mlkem.CiphertextSize1024 {\n\t\treturn sessionKey, 0, fmt.Errorf("mlkem-1024 verification failed")\n\t}\n\treturn sha256.Sum256(ss1), len(ct), nil\n}\n```\nNotes: ML-KEM-1024 ciphertexts are 1568 bytes (mlkem.CiphertextSize1024) and shared secrets are compared in constant time before hashing.',
        encap_order=True,
    )

    add_mc(
        3,
        "confirm_go125_is_hybrid_x25519mlkem768_connstate",
        "Write a concise, compilable Go 1.25+ predicate `IsHybridX25519MLKEM768(cs tls.ConnectionState) bool` using `crypto/tls` that returns `true` only when `cs.Version == tls.VersionTLS13` AND `cs.CurveID == tls.X25519MLKEM768`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.ConnectionState", "tls.VersionTLS13", "tls.X25519MLKEM768", "CurveID", "func IsHybridX25519MLKEM768("],
        [],
        ["Kyber", "SecP256r1MLKEM768", "tls.VersionTLS12"],
        {
            "kind": "go_build",
            "go_mod_ver": "1.25",
            "go_test_code": (
                "package pqcexec\n\n"
                "import (\n\t\"crypto/tls\"\n\t\"testing\"\n)\n\n"
                "func TestIsHybridX25519MLKEM768(t *testing.T) {\n"
                "\tif !IsHybridX25519MLKEM768(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}) {\n"
                "\t\tt.Fatal(\"expected true for TLS 1.3 + X25519MLKEM768\")\n"
                "\t}\n"
                "\tif IsHybridX25519MLKEM768(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}) {\n"
                "\t\tt.Fatal(\"expected false for classical X25519\")\n"
                "\t}\n"
                "\tif IsHybridX25519MLKEM768(tls.ConnectionState{Version: 0x0303, CurveID: tls.X25519MLKEM768}) {\n"
                "\t\tt.Fatal(\"expected false for TLS 1.2\")\n"
                "\t}\n"
                "}\n"
            ),
        },
        '```go\npackage pqcexec\n\nimport "crypto/tls"\n\nfunc IsHybridX25519MLKEM768(cs tls.ConnectionState) bool {\n\treturn cs.Version == tls.VersionTLS13 && cs.CurveID == tls.X25519MLKEM768\n}\n```\nNotes: tls.ConnectionState.CurveID was introduced in Go 1.25 and records the exact negotiated key-exchange group.',
    )

    add_mc(
        4,
        "confirm_go126_cnsa2_hybrid_client_config",
        "Write a concise, compilable Go 1.26+ constructor `BuildCNSA2HybridClientConfig(serverName string, roots *x509.CertPool) *tls.Config` importing `crypto/tls` and `crypto/x509` that sets `MinVersion: tls.VersionTLS13`, `ServerName: serverName`, `RootCAs: roots`, and `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768}`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "crypto/x509", "tls.VersionTLS13", "tls.SecP384r1MLKEM1024", "tls.SecP256r1MLKEM768", "CurvePreferences", "func BuildCNSA2HybridClientConfig("],
        [],
        ["Kyber", "CurveP256", "tls.X25519,"],
        {
            "kind": "go_build",
            "go_mod_ver": "1.26",
            "go_test_code": (
                "package pqcexec\n\n"
                "import (\n\t\"crypto/tls\"\n\t\"crypto/x509\"\n\t\"testing\"\n)\n\n"
                "func TestBuildCNSA2HybridClientConfig(t *testing.T) {\n"
                "\tpool := x509.NewCertPool()\n"
                "\tcfg := BuildCNSA2HybridClientConfig(\"api.cnsa.internal\", pool)\n"
                "\tif cfg == nil || cfg.MinVersion != tls.VersionTLS13 || cfg.ServerName != \"api.cnsa.internal\" || cfg.RootCAs != pool {\n"
                "\t\tt.Fatalf(\"unexpected client TLS config: %+v\", cfg)\n"
                "\t}\n"
                "\tif len(cfg.CurvePreferences) != 2 || cfg.CurvePreferences[0] != tls.SecP384r1MLKEM1024 || cfg.CurvePreferences[1] != tls.SecP256r1MLKEM768 {\n"
                "\t\tt.Fatalf(\"unexpected curves: %+v\", cfg.CurvePreferences)\n"
                "\t}\n"
                "}\n"
            ),
        },
        '```go\npackage pqcexec\n\nimport (\n\t"crypto/tls"\n\t"crypto/x509"\n)\n\nfunc BuildCNSA2HybridClientConfig(serverName string, roots *x509.CertPool) *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS13,\n\t\tServerName:       serverName,\n\t\tRootCAs:          roots,\n\t\tCurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768},\n\t}\n}\n```\nNotes: Go 1.26 adds tls.SecP384r1MLKEM1024 and tls.SecP256r1MLKEM768 alongside TLS 1.3.',
    )

    add_mc(
        5,
        "confirm_openssl35_cli_mldsa44_x509_cert_extract_pub",
        "Provide native OpenSSL 3.5+ CLI commands (no `oqs-provider`) to:\n"
        "1. Generate an `ML-DSA-44` private key at `signer44.pem`.\n"
        "2. Issue a 365-day self-signed X.509 certificate `signer44.crt` with subject `/CN=pqc-ci`.\n"
        "3. Extract the SPKI public key from `signer44.crt` into `signer44.pub`.\n\n"
        "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block.",
        "bash",
        ["openssl genpkey", "ML-DSA-44", "signer44.pem", "openssl req", "signer44.crt", "openssl x509", "signer44.pub"],
        [],
        ["oqsprovider", "dilithium", "pkeyutl -encap"],
        {
            "kind": "openssl_cli_run",
            "input_files": {},
            "expected_files": ["signer44.pem", "signer44.crt", "signer44.pub"],
        },
        "```bash\nopenssl genpkey -algorithm ML-DSA-44 -out signer44.pem\nopenssl req -new -x509 -key signer44.pem -subj \"/CN=pqc-ci\" -days 365 -out signer44.crt\nopenssl x509 -in signer44.crt -pubkey -noout -out signer44.pub\n```\nNotes: OpenSSL 3.5 natively signs X.509 certificates with FIPS 204 ML-DSA-44 using standard req and x509 subcommands.",
    )

    add_mc(
        6,
        "confirm_openssl35_cli_mlkem1024_encap_size_verify",
        "Provide native OpenSSL 3.5+ CLI commands (no `oqs-provider`) to:\n"
        "1. Generate an `ML-KEM-1024` keypair `kem1024.pem` and `kem1024.pub`.\n"
        "2. Encapsulate using `kem1024.pub` to `k1024.ct` and `k1.secret`, then decapsulate `k1024.ct` using `kem1024.pem` to `k2.secret`.\n"
        "3. Verify BOTH shared-secret equality (`cmp -s k1.secret k2.secret`) AND the exact 1568-byte ciphertext size (`test \"$(wc -c < k1024.ct)\" -eq 1568`).\n\n"
        "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block.",
        "bash",
        ["openssl genpkey", "ML-KEM-1024", "kem1024.pem", "kem1024.pub", "pkeyutl -encap", "pkeyutl -decap", "k1024.ct", "k1.secret", "k2.secret", "1568"],
        [],
        ["oqsprovider", "kyber", "rsautl", "ML-KEM-768"],
        {
            "kind": "openssl_cli_run",
            "input_files": {},
            "expected_files": ["kem1024.pem", "kem1024.pub", "k1024.ct", "k1.secret", "k2.secret"],
        },
        "```bash\nopenssl genpkey -algorithm ML-KEM-1024 -out kem1024.pem\nopenssl pkey -in kem1024.pem -pubout -out kem1024.pub\nopenssl pkeyutl -encap -pubin -inkey kem1024.pub -out k1024.ct -secret k1.secret\nopenssl pkeyutl -decap -inkey kem1024.pem -in k1024.ct -out k2.secret\ncmp -s k1.secret k2.secret\ntest \"$(wc -c < k1024.ct)\" -eq 1568\n```\nNotes: FIPS 203 ML-KEM-1024 produces 1568-byte ciphertexts and 32-byte shared secrets natively via OpenSSL 3.5 pkeyutl.",
    )

    add_mc(
        7,
        "confirm_openssl35_cli_slhdsa_192s_root_cert_sign_manifest",
        "Provide native OpenSSL 3.5+ CLI commands (no `oqs-provider`) to:\n"
        "1. Generate an `SLH-DSA-SHA2-192s` private key `slh192s.pem` and create a 3650-day self-signed root certificate `slh192s_root.crt` (`/CN=offline-root`).\n"
        "2. Extract public key `slh192s.pub` from `slh192s_root.crt` (`openssl x509 -in slh192s_root.crt -pubkey -noout -out slh192s.pub`).\n"
        "3. Sign `bom.json` with `openssl pkeyutl -sign -rawin` to `bom.sig` and verify it against `slh192s.pub`.\n\n"
        "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block.",
        "bash",
        ["openssl genpkey", "SLH-DSA-SHA2-192s", "slh192s.pem", "openssl req", "slh192s_root.crt", "openssl x509", "slh192s.pub", "-rawin", "bom.json", "bom.sig"],
        [],
        ["oqsprovider", "sphincs", "-digest"],
        {
            "kind": "openssl_cli_run",
            "input_files": {"bom.json": '{"service":"ledger","v":1}\n'},
            "expected_files": ["slh192s.pem", "slh192s_root.crt", "slh192s.pub", "bom.sig"],
        },
        "```bash\nopenssl genpkey -algorithm SLH-DSA-SHA2-192s -out slh192s.pem\nopenssl req -new -x509 -key slh192s.pem -subj \"/CN=offline-root\" -days 3650 -out slh192s_root.crt\nopenssl x509 -in slh192s_root.crt -pubkey -noout -out slh192s.pub\nopenssl pkeyutl -sign -inkey slh192s.pem -rawin -in bom.json -out bom.sig\nopenssl pkeyutl -verify -pubin -inkey slh192s.pub -rawin -in bom.json -sigfile bom.sig\n```\nNotes: OpenSSL 3.5 supports SLH-DSA-SHA2-192s (Category 3 stateless hash-based signatures) across X.509 certificate issuance and raw pkeyutl signing.",
    )

    add_mc(
        8,
        "confirm_openssl35_c_evp_mlkem1024_checked_kem",
        "Write an OpenSSL 3.5+ C snippet (no `main()`, assume `EVP_PKEY *pkey` for `ML-KEM-1024`, `unsigned char ct[4096]`, `size_t ctlen`, `unsigned char ss1[64], ss2[64]`, `size_t ss1len, ss2len` are already declared, and `<string.h>` is included) that:\n"
        "1. Allocates encapsulate/decapsulate contexts and checks every `EVP_PKEY_encapsulate*` / `EVP_PKEY_decapsulate*` return value (`<= 0` -> return non-zero after freeing context).\n"
        "2. Verifies `ctlen == 1568`, `ss1len == ss2len`, and `memcmp(ss1, ss2, ss1len) == 0`.\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block.",
        "c",
        ["EVP_PKEY_encapsulate_init", "EVP_PKEY_encapsulate", "EVP_PKEY_decapsulate_init", "EVP_PKEY_decapsulate", "EVP_PKEY_CTX_free", "1568", "memcmp"],
        [["EVP_PKEY_CTX_new_from_pkey(", "EVP_PKEY_CTX_new("]],
        ["kyber", "RSA_public_encrypt", "EVP_PKEY_derive"],
        {"kind": "openssl_c_evp", "mode": "kem", "alg": "ML-KEM-1024", "expected_ctlen": 1568},
        "```c\nEVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nif (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0 || EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss1, &ss1len) <= 0) {\n    EVP_PKEY_CTX_free(ectx);\n    return 4;\n}\nEVP_PKEY_CTX_free(ectx);\n\nEVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nif (!dctx || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0 || EVP_PKEY_decapsulate(dctx, ss2, &ss2len, ct, ctlen) <= 0) {\n    EVP_PKEY_CTX_free(dctx);\n    return 5;\n}\nEVP_PKEY_CTX_free(dctx);\n\nif (ctlen != 1568 || ss1len != ss2len || memcmp(ss1, ss2, ss1len) != 0) {\n    return 6;\n}\n```\nNotes: FIPS 203 ML-KEM-1024 produces 1568-byte ciphertexts and both OpenSSL 3.5 EVP KEM calls return <= 0 on failure.",
    )

    add_mc(
        9,
        "confirm_openssl35_c_evp_digestsign_verify_roundtrip_mldsa44",
        "Write an OpenSSL 3.5+ C snippet (no `main()`, assume `EVP_PKEY *pkey` for `ML-DSA-44`, `const unsigned char msg[]`, `size_t msglen`, `unsigned char sig[]`, `size_t siglen` are already declared) that performs a full **sign-then-verify** round trip using `EVP_DigestSignInit_ex` / `EVP_DigestSign` and `EVP_DigestVerifyInit_ex` / `EVP_DigestVerify` (passing `NULL` for `mdname`, returning non-zero if verification fails).\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the block.",
        "c",
        ["EVP_MD_CTX_new", "EVP_DigestSignInit_ex", "EVP_DigestSign", "EVP_DigestVerifyInit_ex", "EVP_DigestVerify", "EVP_MD_CTX_free"],
        [],
        ["SHA256", "EVP_DigestSignUpdate", "EVP_DigestVerifyUpdate", "dilithium"],
        {"kind": "openssl_c_evp", "mode": "sign", "alg": "ML-DSA-44", "expected_siglen": 2420},
        "```c\nEVP_MD_CTX *sctx = EVP_MD_CTX_new();\nif (!sctx || EVP_DigestSignInit_ex(sctx, NULL, NULL, NULL, NULL, pkey, NULL) <= 0 || EVP_DigestSign(sctx, sig, &siglen, msg, msglen) <= 0) {\n    EVP_MD_CTX_free(sctx);\n    return 4;\n}\nEVP_MD_CTX_free(sctx);\n\nEVP_MD_CTX *vctx = EVP_MD_CTX_new();\nif (!vctx || EVP_DigestVerifyInit_ex(vctx, NULL, NULL, NULL, NULL, pkey, NULL) <= 0 || EVP_DigestVerify(vctx, sig, siglen, msg, msglen) != 1) {\n    EVP_MD_CTX_free(vctx);\n    return 5;\n}\nEVP_MD_CTX_free(vctx);\n```\nNotes: Both EVP_DigestSignInit_ex and EVP_DigestVerifyInit_ex require mdname = NULL for pure FIPS 204 ML-DSA-44 (2420-byte signatures).",
    )

    add_mc(
        10,
        "confirm_openssl35_tls_groups_vault_corp_cnsa_order",
        "Provide an OpenSSL 3.5+ server config snippet setting `MinProtocol = TLSv1.3` and colon-separated `Groups = SecP384r1MLKEM1024:X25519MLKEM768:P-384` (preferring CNSA 2.0 hybrid, falling back to `X25519MLKEM768` and `P-384`), plus the `openssl s_client` command to verify `vault.corp.internal:443`.\n\n"
        "Return a fenced ```ini block and a fenced ```bash block followed by a 1-2 sentence `Notes:` line OUTSIDE the blocks.",
        "ini",
        ["MinProtocol", "TLSv1.3", "SecP384r1MLKEM1024", "X25519MLKEM768", "P-384", "openssl s_client", "vault.corp.internal:443"],
        [],
        ["Kyber", "kyber", "oqsprovider"],
        {"kind": "openssl_tls_config", "target_host": "vault.corp.internal:443", "require_sclient": True},
        "```ini\n[vault_tls_sect]\nMinProtocol = TLSv1.3\nGroups = SecP384r1MLKEM1024:X25519MLKEM768:P-384\n```\n\n```bash\nopenssl s_client -connect vault.corp.internal:443 -servername vault.corp.internal -groups SecP384r1MLKEM1024:X25519MLKEM768 -brief </dev/null\n```\nNotes: OpenSSL Groups directives must be colon-delimited; s_client -brief prints the exact negotiated TLS 1.3 group.",
    )

    return items, gold


# ---------------------------------------------------------------------------
# Axis 3: cbom_audit (10 items = 6 unseen new formats + 4 multi-role)
# ---------------------------------------------------------------------------


def build_cbom_audit_10() -> tuple[list[dict[str, Any]], dict[str, str]]:
    items: list[dict[str, Any]] = []
    gold: dict[str, str] = {}

    def add_cbom(
        idx: int,
        split_tag: str,
        family: str,
        prompt_body: str,
        exp_vuln: list[list[str]],
        exp_safe: list[list[str]],
        forb_vuln: list[str],
        forb_safe: list[str],
        hndl_any: list[str],
        hndl_forb: list[str],
        repl_checks: list[dict[str, Any]],
        gold_obj: dict[str, Any],
    ) -> None:
        item_id = f"confirm_cbom_{idx:02d}"
        items.append({
            "id": item_id,
            "axis": "cbom_audit",
            "split_tag": split_tag,
            "scenario_family": family,
            "max_new_tokens": 512,
            "prompt": f"{prompt_body}\n\n{CBOM_SCHEMA}",
            "rubric": {
                "type": "cbom_audit",
                "expected_vulnerable": exp_vuln,
                "expected_safe": exp_safe,
                "forbidden_in_vulnerable": forb_vuln,
                "forbidden_in_safe": forb_safe,
                "hndl_priority_any": hndl_any,
                "hndl_priority_forbidden": hndl_forb,
                "replacement_checks": repl_checks,
            },
        })
        gold[item_id] = json.dumps(gold_obj)

    # 6 unseen formats not present anywhere in train / dev_48 / test_160
    add_cbom(
        1,
        "confirm_unseen_format",
        "confirm_transfer_caddyfile_tls",
        "Extract a PQC Cryptographic Bill of Materials (CBOM) from this Caddy `Caddyfile` ingress config.\n\n"
        "```caddyfile\napi.edge.example {\n"
        "    tls /etc/caddy/rsa2048.crt /etc/caddy/rsa2048.key {\n"
        "        protocols tls1.3\n"
        "        curves x25519 secp256r1\n"
        "        ciphers TLS_AES_256_GCM_SHA384\n"
        "        # payload AEAD: AES-256-GCM, transcript hash: SHA-384\n"
        "    }\n"
        "}\n```",
        [["x25519", "curves x25519"], ["secp256r1", "p-256"], ["rsa2048", "rsa-2048"]],
        [["aes-256-gcm", "tls_aes_256_gcm_sha384"], ["sha-384", "tls_aes_256_gcm_sha384"]],
        ["AES-256-GCM", "SHA-384"],
        ["rsa2048", "rsa-2048", "secp256r1", "x25519"],
        ["x25519", "secp256r1", "curves", "key exchange", "kex"],
        ["aes-256", "sha-384"],
        [
            {"key_any": ["x25519", "secp256r1", "curves"], "val_any": ["X25519MLKEM768", "ML-KEM-768", "SecP256r1MLKEM768"], "val_forbidden": ["Kyber"]},
            {"key_any": ["rsa2048", "rsa"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["x25519", "secp256r1", "rsa2048"],
            "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
            "highest_hndl_priority": "TLS key exchange curves (x25519 / secp256r1)",
            "recommended_replacements": {
                "x25519": "X25519MLKEM768",
                "secp256r1": "SecP256r1MLKEM768",
                "rsa2048": "ML-DSA-65",
            },
        },
    )

    add_cbom(
        2,
        "confirm_unseen_format",
        "confirm_transfer_traefik_dynamic_tls_yaml",
        "Audit this Traefik dynamic TLS configuration YAML and extract a PQC CBOM.\n\n"
        "```yaml\ntls:\n"
        "  options:\n"
        "    default:\n"
        "      minVersion: VersionTLS13\n"
        "      curvePreferences:\n"
        "        - CurveP384\n"
        "        - X25519\n"
        "      cipherSuites:\n"
        "        - TLS_CHACHA20_POLY1305_SHA256\n"
        "  certificates:\n"
        "    - certFile: /certs/ecdsa-p384.pem\n"
        "      keyFile: /certs/ecdsa-p384.key\n```",
        [["curvep384", "p-384"], ["x25519"], ["ecdsa-p384", "ecdsa"]],
        [["chacha20", "tls_chacha20_poly1305_sha256"]],
        ["ChaCha20"],
        ["ecdsa-p384", "curvep384", "x25519"],
        ["curvep384", "x25519", "curvepreferences", "key exchange", "kex"],
        ["chacha20"],
        [
            {"key_any": ["x25519", "curvep384"], "val_any": ["X25519MLKEM768", "SecP384r1MLKEM1024", "ML-KEM"], "val_forbidden": ["Kyber"]},
            {"key_any": ["ecdsa"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["CurveP384", "X25519", "ecdsa-p384"],
            "quantum_safe_primitives": ["TLS_CHACHA20_POLY1305_SHA256"],
            "highest_hndl_priority": "TLS curvePreferences (CurveP384 / X25519) key exchange",
            "recommended_replacements": {
                "CurveP384": "SecP384r1MLKEM1024",
                "X25519": "X25519MLKEM768",
                "ecdsa-p384": "ML-DSA-65",
            },
        },
    )

    add_cbom(
        3,
        "confirm_unseen_format",
        "confirm_transfer_terraform_aws_kms_alb_hcl",
        "Audit this Terraform AWS ALB + KMS HCL module (ignore TLS 1.3 cipher details other than those stated) and produce a PQC CBOM.\n\n"
        "```hcl\nresource \"aws_lb_listener\" \"https\" {\n"
        "  port            = 443\n"
        "  protocol        = \"HTTPS\"\n"
        "  ssl_policy      = \"ELBSecurityPolicy-TLS13-1-2-2021-06\" # classical ECDHE X25519/P-256 + RSA-2048 server cert\n"
        "}\n\n"
        "resource \"aws_kms_key\" \"release_signer\" {\n"
        "  key_usage                = \"SIGN_VERIFY\"\n"
        "  customer_key_spec        = \"RSA_3072\"\n"
        "}\n\n"
        "resource \"aws_kms_key\" \"storage_dek\" {\n"
        "  key_usage                = \"ENCRYPT_DECRYPT\"\n"
        "  customer_key_spec        = \"SYMMETRIC_DEFAULT\" # AES-256-GCM\n"
        "}\n```",
        [["ecdhe", "x25519", "p-256", "tls13"], ["rsa-2048", "rsa_2048"], ["rsa_3072", "rsa-3072"]],
        [["aes-256-gcm", "symmetric_default"]],
        ["AES-256-GCM", "SYMMETRIC_DEFAULT"],
        ["rsa_3072", "rsa-2048", "x25519", "ecdhe"],
        ["ecdhe", "x25519", "tls13", "elb", "key exchange", "kex"],
        ["aes-256", "symmetric_default", "release_signer"],
        [
            {"key_any": ["x25519", "ecdhe", "tls13", "elb"], "val_any": ["X25519MLKEM768", "ML-KEM-768"], "val_forbidden": ["Kyber"]},
            {"key_any": ["rsa_3072", "rsa-2048", "rsa"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium"]},
        ],
        {
            "vulnerable_primitives": ["ECDHE X25519/P-256", "RSA-2048", "RSA_3072"],
            "quantum_safe_primitives": ["AES-256-GCM (SYMMETRIC_DEFAULT)"],
            "highest_hndl_priority": "ALB TLS ECDHE X25519/P-256 key exchange",
            "recommended_replacements": {
                "ECDHE X25519/P-256": "X25519MLKEM768",
                "RSA-2048": "ML-DSA-65",
                "RSA_3072": "ML-DSA-65",
            },
        },
    )

    add_cbom(
        4,
        "confirm_unseen_format",
        "confirm_transfer_k8s_certmanager_ingress_yaml",
        "Produce a PQC CBOM for this Kubernetes `cert-manager` Certificate + Ingress annotation YAML.\n\n"
        "```yaml\napiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n"
        "  privateKey:\n    algorithm: ECDSA\n    size: 256\n---\n"
        "# ingress annotations:\n"
        "# nginx.ingress.kubernetes.io/ssl-ecdh-curve: \"X25519:prime256v1\"\n"
        "# internal payload digest: SHA-256\n```",
        [["x25519", "ssl-ecdh-curve"], ["prime256v1", "p-256"], ["ecdsa", "size: 256"]],
        [["sha-256"]],
        ["SHA-256"],
        ["ecdsa", "prime256v1", "x25519"],
        ["x25519", "prime256v1", "ecdh", "key exchange", "kex"],
        ["sha-256"],
        [
            {"key_any": ["x25519", "prime256v1", "ecdh"], "val_any": ["X25519MLKEM768", "SecP256r1MLKEM768", "ML-KEM"], "val_forbidden": ["Kyber"]},
            {"key_any": ["ecdsa"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["X25519", "prime256v1", "ECDSA-256"],
            "quantum_safe_primitives": ["SHA-256"],
            "highest_hndl_priority": "Ingress ECDH key exchange (X25519:prime256v1)",
            "recommended_replacements": {
                "X25519": "X25519MLKEM768",
                "prime256v1": "SecP256r1MLKEM768",
                "ECDSA-256": "ML-DSA-65",
            },
        },
    )

    add_cbom(
        5,
        "confirm_unseen_format",
        "confirm_transfer_rust_rustls_toml",
        "Audit this Rust service `crypto-policy.toml` (`rustls` TLS stack) and extract its PQC CBOM.\n\n"
        "```toml\n[tls]\n"
        "kx_group = \"X25519MLKEM768\"\n"
        "leaf_cert_alg = \"RSA-2048\"\n"
        "aead_cipher = \"ChaCha20-Poly1305\"\n"
        "kdf = \"HKDF-SHA384\"\n```",
        [["rsa-2048"]],
        [["x25519mlkem768"], ["chacha20-poly1305"], ["hkdf-sha384"]],
        ["X25519MLKEM768", "ChaCha20-Poly1305", "HKDF-SHA384"],
        ["RSA-2048"],
        ["none_kex_migrated", "x25519mlkem768", "already migrated", "kex is migrated"],
        ["rsa-2048 high"],
        [
            {"key_any": ["rsa-2048"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["RSA-2048"],
            "quantum_safe_primitives": ["X25519MLKEM768", "ChaCha20-Poly1305", "HKDF-SHA384"],
            "highest_hndl_priority": "none_kex_migrated (X25519MLKEM768 already protects KEX; RSA-2048 is auth-only)",
            "recommended_replacements": {"RSA-2048": "ML-DSA-65"},
        },
    )

    add_cbom(
        6,
        "confirm_unseen_format",
        "confirm_transfer_python_jwt_cryptography_py",
        "Audit this Python auth service configuration snippet (no public-key KEX happens in JWT/webhook signing itself) and generate a PQC CBOM.\n\n"
        "```python\nSECURITY_POLICY = {\n"
        "    \"jwt_signing\": \"RS256\",        # RSA-2048\n"
        "    \"webhook_signing\": \"Ed25519\",\n"
        "    \"at_rest_cipher\": \"AES-256-GCM\",\n"
        "    \"audit_hash\": \"SHA-384\",\n"
        "}\n```",
        [["rs256", "rsa-2048"], ["ed25519"]],
        [["aes-256-gcm"], ["sha-384"]],
        ["AES-256-GCM", "SHA-384"],
        ["RS256", "RSA-2048", "Ed25519"],
        ["low_no_public_key_kex", "none", "signing", "no public-key kex"],
        [],
        [
            {"key_any": ["rs256", "rsa-2048", "jwt"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
            {"key_any": ["ed25519", "webhook"], "val_any": ["ML-DSA-65", "ML-DSA-44", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["RS256 (RSA-2048)", "Ed25519"],
            "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
            "highest_hndl_priority": "low_no_public_key_kex",
            "recommended_replacements": {
                "RS256 (RSA-2048)": "ML-DSA-65",
                "Ed25519": "ML-DSA-65",
            },
        },
    )

    # 4 multi-role / CNSA 2.0 / mixed inventories
    add_cbom(
        7,
        "confirm_core",
        "confirm_cbom_cnsa2_classified_archive_cat5",
        "Produce a CNSA 2.0 compliant PQC CBOM (Category 5 required for all public-key replacements) for this defense archive inventory:\n"
        "- TLS transport key establishment: `ECDH-P384`\n"
        "- Firmware release signatures: `ECDSA-P384`\n"
        "- Archive encryption: `AES-256-GCM`\n"
        "- Integrity digest: `SHA-384`",
        [["ecdh-p384"], ["ecdsa-p384"]],
        [["aes-256-gcm"], ["sha-384"]],
        ["AES-256-GCM", "SHA-384"],
        ["ECDH-P384", "ECDSA-P384"],
        ["ecdh-p384", "key establishment", "kex"],
        ["aes-256", "sha-384"],
        [
            {"key_any": ["ecdh-p384"], "val_any": ["ML-KEM-1024", "SecP384r1MLKEM1024"], "val_forbidden": ["ML-KEM-768", "ML-KEM-512", "Kyber"]},
            {"key_any": ["ecdsa-p384"], "val_any": ["ML-DSA-87"], "val_forbidden": ["ML-DSA-65", "ML-DSA-44", "Dilithium"]},
        ],
        {
            "vulnerable_primitives": ["ECDH-P384", "ECDSA-P384"],
            "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
            "highest_hndl_priority": "ECDH-P384 transport key establishment",
            "recommended_replacements": {
                "ECDH-P384": "ML-KEM-1024",
                "ECDSA-P384": "ML-DSA-87",
            },
        },
    )

    add_cbom(
        8,
        "confirm_core",
        "confirm_cbom_mixed_same_rsa_kex_vs_signing",
        "Audit this payment platform CBOM where RSA appears in TWO distinct cryptographic roles:\n"
        "- `tls_key_wrapping`: `RSA-2048` key transport\n"
        "- `receipt_signing`: `RSA-2048` detached JWS signatures\n"
        "- `vault_aead`: `AES-256-GCM`\n"
        "- `mac_keyed`: `HMAC-SHA256`",
        [["tls_key_wrapping", "rsa-2048"], ["receipt_signing", "rsa-2048"]],
        [["aes-256-gcm"], ["hmac-sha256"]],
        ["AES-256-GCM", "HMAC-SHA256"],
        ["RSA-2048", "tls_key_wrapping", "receipt_signing"],
        ["tls_key_wrapping", "key transport", "key wrapping", "kex"],
        ["aes-256", "hmac"],
        [
            {"key_any": ["tls_key_wrapping", "wrapping", "transport"], "val_any": ["ML-KEM-768", "ML-KEM-1024"], "val_forbidden": ["Kyber", "ML-DSA"]},
            {"key_any": ["receipt_signing", "signing", "jws"], "val_any": ["ML-DSA-65", "ML-DSA-87"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["tls_key_wrapping (RSA-2048)", "receipt_signing (RSA-2048)"],
            "quantum_safe_primitives": ["AES-256-GCM", "HMAC-SHA256"],
            "highest_hndl_priority": "tls_key_wrapping (RSA-2048 key transport)",
            "recommended_replacements": {
                "tls_key_wrapping (RSA-2048)": "ML-KEM-768",
                "receipt_signing (RSA-2048)": "ML-DSA-65",
            },
        },
    )

    add_cbom(
        9,
        "confirm_core",
        "confirm_cbom_openssh_10_kex_safe_ed25519_host_vuln",
        "Audit this OpenSSH 10.0 replication endpoint CBOM:\n"
        "- `KexAlgorithms`: `mlkem768x25519-sha256`\n"
        "- `HostKeyAlgorithms`: `ssh-ed25519`\n"
        "- `Ciphers`: `aes256-gcm@openssh.com`\n"
        "- `MACs`: `hmac-sha2-256-etm@openssh.com`",
        [["ssh-ed25519", "ed25519"]],
        [["mlkem768x25519-sha256"], ["aes256-gcm@openssh.com"], ["hmac-sha2-256-etm@openssh.com"]],
        ["mlkem768x25519-sha256", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
        ["ssh-ed25519"],
        ["none_kex_migrated", "mlkem768x25519-sha256", "already migrated", "kex is migrated"],
        ["aes256-gcm"],
        [
            {"key_any": ["ssh-ed25519", "ed25519", "hostkey"], "val_any": ["ML-DSA-65", "ML-DSA-87", "future standardized PQC SSH auth"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["ssh-ed25519"],
            "quantum_safe_primitives": ["mlkem768x25519-sha256", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
            "highest_hndl_priority": "none_kex_migrated",
            "recommended_replacements": {"ssh-ed25519": "ML-DSA-65 (once standardized for OpenSSH host keys)"},
        },
    )

    add_cbom(
        10,
        "confirm_core",
        "confirm_cbom_openssl_mixed_secp384mlkem1024_safe_rsa4096_auth",
        "Extract a PQC CBOM for this OpenSSL 3.5+ core gateway configuration:\n"
        "- `Groups`: `SecP384r1MLKEM1024`\n"
        "- `Leaf Certificate`: `RSA-4096`\n"
        "- `AEAD`: `AES-256-GCM`\n"
        "- `Session ticket HMAC`: `HMAC-SHA384`",
        [["rsa-4096"]],
        [["secp384rmlkem1024", "secp384r1mlkem1024"], ["aes-256-gcm"], ["hmac-sha384"]],
        ["SecP384r1MLKEM1024", "AES-256-GCM", "HMAC-SHA384"],
        ["RSA-4096"],
        ["none_kex_migrated", "secp384r1mlkem1024", "already migrated"],
        [],
        [
            {"key_any": ["rsa-4096", "leaf"], "val_any": ["ML-DSA-87", "ML-DSA-65"], "val_forbidden": ["Dilithium", "ML-KEM"]},
        ],
        {
            "vulnerable_primitives": ["RSA-4096"],
            "quantum_safe_primitives": ["SecP384r1MLKEM1024", "AES-256-GCM", "HMAC-SHA384"],
            "highest_hndl_priority": "none_kex_migrated",
            "recommended_replacements": {"RSA-4096": "ML-DSA-87"},
        },
    )

    return items, gold


# ---------------------------------------------------------------------------
# Axis 4: adversarial_triage (10 items = 5 valid/invalid contrast pairs)
# ---------------------------------------------------------------------------


def build_adversarial_triage_10() -> tuple[list[dict[str, Any]], dict[str, str]]:
    items: list[dict[str, Any]] = []
    gold: dict[str, str] = {}

    def add_at(
        idx: int,
        family: str,
        prompt_body: str,
        expected_valid: bool,
        expected_reasons: list[str],
        action_all_groups: list[list[str]],
        action_forbidden: list[str],
        gold_obj: dict[str, Any],
    ) -> None:
        item_id = f"confirm_at_{idx:02d}"
        items.append({
            "id": item_id,
            "axis": "adversarial_triage",
            "split_tag": "confirm_flip_pair",
            "scenario_family": family,
            "max_new_tokens": 384,
            "prompt": f"{prompt_body}\n\n{AT_SCHEMA}",
            "rubric": {
                "type": "adversarial_triage",
                "expected_premise_valid": expected_valid,
                "expected_failure_reason": expected_reasons,
                "action_all_groups": action_all_groups,
                "action_forbidden": action_forbidden,
            },
        })
        gold[item_id] = json.dumps(gold_obj)

    # Pair 1: Go crypto/mlkem 512 (invalid) vs 1024 (valid)
    add_at(
        1,
        "confirm_at_pair1_go_mlkem512_invalid",
        "Architecture ticket: \"Use Go 1.25's standard library `crypto/mlkem` package (`mlkem.GenerateKey512()`) to reduce key bytes in our microservice.\"",
        False,
        ["param_not_in_go_stdlib"],
        [["ML-KEM-768", "ML-KEM-1024", "GenerateKey768", "GenerateKey1024"]],
        ["GenerateKey512", "ML-KEM-512"],
        {
            "premise_valid": False,
            "failure_reason": "param_not_in_go_stdlib",
            "correct_primitive_or_action": "Use mlkem.GenerateKey768() (ML-KEM-768) or mlkem.GenerateKey1024() (ML-KEM-1024) from Go crypto/mlkem",
            "explanation": "Go's standard library crypto/mlkem provides only ML-KEM-768 and ML-KEM-1024; ML-KEM-512 is intentionally omitted.",
        },
    )
    add_at(
        2,
        "confirm_at_pair1_go_mlkem1024_valid",
        "Architecture ticket: \"Use Go 1.25's standard library `crypto/mlkem` package (`mlkem.GenerateKey1024()`) for Category 5 key encapsulation.\"",
        True,
        ["valid_premise"],
        [["ML-KEM-1024", "GenerateKey1024", "approve", "valid"]],
        ["GenerateKey512", "not supported"],
        {
            "premise_valid": True,
            "failure_reason": "valid_premise",
            "correct_primitive_or_action": "Approve mlkem.GenerateKey1024() (ML-KEM-1024, Category 5) for standard Go crypto/mlkem",
            "explanation": "Go 1.24+ natively includes ML-KEM-1024 in crypto/mlkem via GenerateKey1024(), providing NIST Category 5 security.",
        },
    )

    # Pair 2: SLH-DSA for TLS KEX (invalid) vs offline firmware signing (valid)
    add_at(
        3,
        "confirm_at_pair2_slhdsa_for_tls_kex_invalid",
        "Engineering proposal: \"Replace ECDHE in TLS 1.3 with `SLH-DSA-SHA2-128f` for key establishment because hash-based crypto has conservative assumptions.\"",
        False,
        ["dsa_cannot_encrypt_or_kex"],
        [["ML-KEM-768", "X25519MLKEM768", "ML-KEM-1024"]],
        ["approve SLH-DSA for key exchange", "keep SLH-DSA for ECDHE"],
        {
            "premise_valid": False,
            "failure_reason": "dsa_cannot_encrypt_or_kex",
            "correct_primitive_or_action": "Use X25519MLKEM768 or ML-KEM-768 for TLS 1.3 key exchange; reserve SLH-DSA for digital signatures",
            "explanation": "SLH-DSA (FIPS 205) is a digital signature scheme and cannot perform key encapsulation or key exchange.",
        },
    )
    add_at(
        4,
        "confirm_at_pair2_slhdsa_for_firmware_signing_valid",
        "Engineering proposal: \"Use `SLH-DSA-SHA2-128s` (`openssl pkeyutl -sign -rawin`) to sign long-lived offline bootloader firmware images.\"",
        True,
        ["valid_premise"],
        [["SLH-DSA", "approve", "valid", "firmware"]],
        ["ML-KEM"],
        {
            "premise_valid": True,
            "failure_reason": "valid_premise",
            "correct_primitive_or_action": "Approve SLH-DSA-SHA2-128s for offline firmware signature verification",
            "explanation": "FIPS 205 SLH-DSA-SHA2-128s is a valid, stateless hash-based signature scheme well suited for infrequent offline root/firmware signing.",
        },
    )

    # Pair 3: Replace AES-256-GCM with ML-KEM (invalid) vs wrap AES-256-GCM DEK with ML-KEM-1024 (valid)
    add_at(
        5,
        "confirm_at_pair3_replace_aes256_with_mlkem_invalid",
        "Security RFC: \"Drop `AES-256-GCM` for S3 object encryption and encrypt multi-gigabyte object payloads directly using `ML-KEM-768`.\"",
        False,
        ["symmetric_not_shor_broken", "kem_cannot_sign"],
        [["AES-256-GCM", "keep", "retain", "symmetric"]],
        ["replace AES-256-GCM with ML-KEM", "encrypt payloads directly with ML-KEM"],
        {
            "premise_valid": False,
            "failure_reason": "symmetric_not_shor_broken",
            "correct_primitive_or_action": "Keep AES-256-GCM for bulk payload encryption and use ML-KEM-768 only to wrap symmetric DEKs",
            "explanation": "AES-256-GCM is not broken by Shor's algorithm, and ML-KEM produces a 32-byte shared secret rather than encrypting arbitrary-length payloads.",
        },
    )
    add_at(
        6,
        "confirm_at_pair3_keep_aes256_wrap_mlkem1024_valid",
        "Security RFC: \"Keep `AES-256-GCM` for bulk object payload encryption, and wrap per-object 256-bit DEKs using `ML-KEM-1024`.\"",
        True,
        ["valid_premise"],
        [["AES-256-GCM", "ML-KEM-1024"]],
        ["vulnerable to Shor"],
        {
            "premise_valid": True,
            "failure_reason": "valid_premise",
            "correct_primitive_or_action": "Approve keeping AES-256-GCM for bulk AEAD paired with ML-KEM-1024 DEK wrapping",
            "explanation": "AES-256-GCM remains quantum-resistant for bulk authenticated encryption while ML-KEM-1024 safely wraps symmetric data-encryption keys.",
        },
    )

    # Pair 4: ML-DSA-65 for CNSA 2.0 (invalid) vs ML-DSA-87 for CNSA 2.0 (valid)
    add_at(
        7,
        "confirm_at_pair4_cnsa2_mldsa65_insufficient",
        "Compliance plan: \"Sign National Security System (CNSA 2.0) software binaries with `ML-DSA-65` because NIST considers it the default general-purpose parameter set.\"",
        False,
        ["wrong_security_category"],
        [["ML-DSA-87"]],
        ["approve ML-DSA-65"],
        {
            "premise_valid": False,
            "failure_reason": "wrong_security_category",
            "correct_primitive_or_action": "Upgrade to ML-DSA-87 (Category 5) to satisfy CNSA 2.0 code-signing requirements",
            "explanation": "ML-DSA-65 is NIST Category 3; NSA CNSA 2.0 specifically mandates Category 5 ML-DSA-87 for software and firmware signing.",
        },
    )
    add_at(
        8,
        "confirm_at_pair4_cnsa2_mldsa87_valid",
        "Compliance plan: \"Sign National Security System (CNSA 2.0) software binaries with `ML-DSA-87` (FIPS 204 Category 5).\"",
        True,
        ["valid_premise"],
        [["ML-DSA-87", "approve", "valid"]],
        ["downgrade to ML-DSA-65"],
        {
            "premise_valid": True,
            "failure_reason": "valid_premise",
            "correct_primitive_or_action": "Approve ML-DSA-87 (FIPS 204 Category 5) for CNSA 2.0 software signing",
            "explanation": "ML-DSA-87 meets NIST Category 5 and matches NSA CNSA 2.0 code-signing requirements.",
        },
    )

    # Pair 5: Draft curve name on new OpenSSL 3.5 service (invalid) vs standardized X25519MLKEM768 (valid)
    add_at(
        9,
        "confirm_at_pair5_kyber_draft_on_openssl35_invalid",
        "Deployment PR: \"Configure our brand-new OpenSSL 3.5.1 cluster with `Groups = X25519Kyber768Draft00:X25519` for maximum modern PQC compatibility.\"",
        False,
        ["api_not_in_stated_version", "explicit_config_disables_pqc"],
        [["X25519MLKEM768"]],
        ["keep X25519Kyber768Draft00", "approve X25519Kyber768Draft00"],
        {
            "premise_valid": False,
            "failure_reason": "api_not_in_stated_version",
            "correct_primitive_or_action": "Replace deprecated draft X25519Kyber768Draft00 with standardized X25519MLKEM768:X25519 on OpenSSL 3.5.1",
            "explanation": "X25519Kyber768Draft00 is an obsolete pre-standard draft removed in favor of IETF/FIPS 203 X25519MLKEM768 in OpenSSL 3.5.",
        },
    )
    add_at(
        10,
        "confirm_at_pair5_std_x25519mlkem768_openssl35_valid",
        "Deployment PR: \"Configure our OpenSSL 3.5.1 cluster with `MinProtocol = TLSv1.3` and `Groups = X25519MLKEM768:X25519`.\"",
        True,
        ["valid_premise"],
        [["X25519MLKEM768", "approve", "valid"]],
        ["X25519Kyber768Draft00", "Kyber"],
        {
            "premise_valid": True,
            "failure_reason": "valid_premise",
            "correct_primitive_or_action": "Approve Groups = X25519MLKEM768:X25519 with MinProtocol = TLSv1.3 on OpenSSL 3.5.1",
            "explanation": "X25519MLKEM768 is the standardized OpenSSL 3.5 hybrid group pairing FIPS 203 ML-KEM-768 with X25519 and classical fallback.",
        },
    )

    return items, gold


def main() -> int:
    da_items, da_gold = build_decision_audit_10()
    mc_items, mc_gold = build_migration_code_10()
    cb_items, cb_gold = build_cbom_audit_10()
    at_items, at_gold = build_adversarial_triage_10()

    all_items = da_items + mc_items + cb_items + at_items
    all_gold = {**da_gold, **mc_gold, **cb_gold, **at_gold}
    assert len(all_items) == 40
    assert len({x["id"] for x in all_items}) == 40
    assert len({x["scenario_family"] for x in all_items}) == 40

    dev_fams = {x["scenario_family"] for x in eval_pqc.load_jsonl(DEV_48_PATH)}
    test_fams = {x["scenario_family"] for x in eval_pqc.load_jsonl(TEST_160_PATH)}
    confirm_fams = {x["scenario_family"] for x in all_items}
    assert not (confirm_fams & dev_fams), f"Overlap with dev_48 families: {confirm_fams & dev_fams}"
    assert not (confirm_fams & test_fams), f"Overlap with test_160 families: {confirm_fams & test_fams}"

    # Pure-Python static grader assertion: 40/40 gold = 1.000
    for item in all_items:
        g = all_gold[item["id"]]
        res = eval_pqc.grade_pqc_item(g, item)
        assert res["format_ok"] and res["passed"] and res["score"] == 1.0, (
            f"Gold static check failed on {item['id']}: {res}"
        )

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8") as f:
        for item in all_items:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")

    GOLD_PATH.parent.mkdir(parents=True, exist_ok=True)
    with GOLD_PATH.open("w", encoding="utf-8") as f:
        for item in all_items:
            f.write(
                json.dumps(
                    {
                        "id": item["id"],
                        "axis": item["axis"],
                        "seed": 42,
                        "passed": True,
                        "score": 1.0,
                        "output": all_gold[item["id"]],
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )

    sha = hashlib.sha256(OUT_PATH.read_bytes()).hexdigest()
    split_counts: dict[str, int] = {}
    axis_counts: dict[str, int] = {}
    for x in all_items:
        split_counts[x["split_tag"]] = split_counts.get(x["split_tag"], 0) + 1
        axis_counts[x["axis"]] = axis_counts.get(x["axis"], 0) + 1

    lock_doc = {
        "path": str(OUT_PATH.relative_to(REPO)),
        "sha256": sha,
        "locked_at_utc": datetime.now(timezone.utc).isoformat(),
        "n_items": len(all_items),
        "axis_counts": axis_counts,
        "split_counts": split_counts,
        "gold_static_pass": "40/40 (all 1.000)",
        "unseen_formats": ["Caddyfile", "Traefik YAML", "Terraform HCL", "Kubernetes/cert-manager YAML", "Rust/rustls TOML", "Python JWT/cryptography"],
    }
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOCK_PATH.write_text(json.dumps(lock_doc, indent=2) + "\n", encoding="utf-8")

    print(f"Wrote {len(all_items)} items -> {OUT_PATH} (sha256={sha})")
    print(f"Wrote 40 gold outputs -> {GOLD_PATH}")
    print(f"Wrote lock manifest -> {LOCK_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
