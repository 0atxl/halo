#!/usr/bin/env python3
"""Build locked 160-item benchmark pqc/data/test_160.jsonl (40 per axis x 4 axes).

Strict isolation rules:
- Strictly independent of Nebius teacher models (curated from ground_truth.json & real toolchains).
- Zero scenario_family overlap with dev_48.jsonl.
- cbom_audit includes 12 held-out unseen-format transfer items (4 HAProxy, 4 Envoy, 4 Java/BouncyCastle)
  paired 1-to-1 with 12 familiar-format counterparts testing the exact same migration decision.
- All 160 gold answers must pass eval_pqc.grade_pqc_item at 1.000, AND all 40 migration_code gold
  answers must compile/execute against local Go / OpenSSL / GCC toolchains.
- Records SHA-256 lock hash in pqc/reports/test_160_lock.json.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_dev_48  # noqa: E402
import eval_pqc  # noqa: E402
import verify_code_exec  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
DEV_48_PATH = REPO / "pqc" / "data" / "dev_48.jsonl"
OUT_PATH = REPO / "pqc" / "data" / "test_160.jsonl"
LOCK_PATH = REPO / "pqc" / "reports" / "test_160_lock.json"

DA_SCHEMA = build_dev_48.DA_SCHEMA
CBOM_SCHEMA = build_dev_48.CBOM_SCHEMA
AT_SCHEMA = build_dev_48.AT_SCHEMA


# ---------------------------------------------------------------------------
# Axis 1: decision_audit (40 items)
# ---------------------------------------------------------------------------


def build_decision_audit_40() -> tuple[list[dict[str, Any]], dict[str, str]]:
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
        item_id = f"test_da_{idx:02d}"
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
            "split_tag": "test_core",
            "scenario_family": family,
            "max_new_tokens": 512,
            "prompt": f"{prompt_body}\n\n{DA_SCHEMA}",
            "rubric": rubric,
        })
        gold[item_id] = json.dumps(gold_obj)

    # --- Go 1.24 / 1.25 / 1.26 version & flag boundaries (16 cases) ---
    add(1, "go124_client_dialer_nil_curveprefs_rsa_mtls",
        "Audit this Go 1.24.6 outbound mTLS client configuration (no GODEBUG set).\n\n"
        "File: client.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:   tls.VersionTLS13,\n"
        "    Certificates: []tls.Certificate{clientRSACert},\n"
        "}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["CurvePreferences", "go 1.24", "tls.Config", "clientRSACert"],
        ["openssl s_client", "tshark", "wireshark", "tcpdump", "server logs"],
        ["X25519MLKEM768", "default", "RSA", "classical"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Go 1.24.6 tls.Config with nil CurvePreferences + clientRSACert",
         "verification_command": "Inspect peer logs or run tshark / openssl s_client against server to confirm negotiated X25519MLKEM768",
         "summary": "Go 1.24 client TLS 1.3 enables X25519MLKEM768 by default when CurvePreferences is nil; client RSA cert remains classically vulnerable."},
        verification_forbidden=["ConnectionState().CurveID", "state.CurveID"])

    add(2, "go124_minversion_default_allows_tls12_clients",
        "Audit this Go 1.24.1 HTTPS server where `MinVersion` is left unset (defaults to TLS 1.2 in Go) and `CurvePreferences` is nil.\n\n"
        "File: ingress.go (no GODEBUG overrides)\n```go\ncfg := &tls.Config{\n"
        "    Certificates: []tls.Certificate{rsa2048LeafCert},\n}\n```",
        ["migrated_hybrid", "vulnerable_classical"], ["vulnerable_classical"],
        ["MinVersion", "TLS 1.2", "go 1.24", "rsa2048LeafCert"],
        ["openssl s_client", "tshark", "wireshark", "MinVersion"],
        ["X25519MLKEM768", "TLS 1.3", "TLS 1.2", "RSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Go 1.24.1 unset MinVersion allows TLS 1.2 downgrade; nil CurvePreferences enables X25519MLKEM768 for TLS 1.3 clients",
         "verification_command": "openssl s_client -connect host:443 -brief </dev/null (check TLS 1.3 X25519MLKEM768 and reject TLS 1.2)",
         "summary": "TLS 1.3 clients negotiate default X25519MLKEM768 in Go 1.24, but omitting MinVersion: VersionTLS13 permits classical TLS 1.2 fallback and RSA-2048 cert is vulnerable."},
        verification_forbidden=["ConnectionState().CurveID", "state.CurveID"])

    add(3, "go125_empty_curveprefs_slice_ecdsa_p256",
        "Audit this Go 1.25.2 TLS listener with an explicitly empty `CurvePreferences: []tls.CurveID{}` and no GODEBUG overrides.\n\n"
        "File: auth_proxy.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{},\n"
        "    Certificates:     []tls.Certificate{ecdsaP256Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["CurvePreferences: []tls.CurveID{}", "MinVersion", "ecdsaP256Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["X25519MLKEM768", "empty", "ECDSA", "default"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences: []tls.CurveID{} on Go 1.25.2 + ecdsaP256Cert",
         "verification_command": "Check conn.ConnectionState().CurveID == tls.X25519MLKEM768 or run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "An empty CurvePreferences slice in Go 1.25 leaves default X25519MLKEM768 active; ECDSA-P256 certificate authentication remains classical."})

    add(4, "go125_explicit_curveprefs_with_x25519mlkem768_and_connstate",
        "Audit this Go 1.25.4 internal gRPC server (no GODEBUG overrides).\n\n"
        "File: grpc_tls.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768},\n"
        "    Certificates:     []tls.Certificate{ed25519Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["X25519MLKEM768", "CurvePreferences", "ed25519Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["X25519MLKEM768", "order", "Ed25519", "classical"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768} + ed25519Cert",
         "verification_command": "Log conn.ConnectionState().CurveID in Go 1.25+ or run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Explicitly listing tls.X25519MLKEM768 keeps hybrid KEX enabled (Go ignores slice order); Ed25519 cert auth is classically vulnerable."})

    add(5, "go125_explicit_classical_only_overrides_default",
        "Audit this Go 1.25.1 payment webhook server (no GODEBUG set).\n\n"
        "File: pay_tls.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},\n"
        "    Certificates:     []tls.Certificate{ecdsaP384Cert},\n}\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["CurvePreferences", "CurveP256", "CurveP384", "ecdsaP384Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["disable", "X25519MLKEM768", "classical", "CurvePreferences"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384} on Go 1.25.1",
         "verification_command": "Check conn.ConnectionState().CurveID (expect CurveP256/CurveP384) or run openssl s_client -connect host:443 -groups X25519MLKEM768 -brief",
         "summary": "Specifying classical-only CurvePreferences disables Go 1.25 default X25519MLKEM768; ECDSA-P384 cert is also classical."})

    add(6, "go126_default_secp256r1mlkem768_and_x25519mlkem768",
        "Audit this Go 1.26.0 zero-config TLS 1.3 ingress service (`go.mod` specifies `go 1.26`, no GODEBUG set).\n\n"
        "File: ingress126.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:   tls.VersionTLS13,\n"
        "    Certificates: []tls.Certificate{rsa4096Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["go 1.26", "MinVersion:   tls.VersionTLS13", "rsa4096Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "RSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "go 1.26 default TLS 1.3 CurvePreferences + rsa4096Cert",
         "verification_command": "Check conn.ConnectionState().CurveID in Go 1.26 or run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Go 1.26 enables X25519MLKEM768, SecP256r1MLKEM768, and SecP384r1MLKEM1024 by default; RSA-4096 certificate auth stays Shor-vulnerable."})

    add(7, "go126_godebug_tlsmlkem_zero_disables_all_mlkem",
        "Audit this Go 1.26.1 microservice running with `GODEBUG=tlsmlkem=0`.\n\n"
        "File: env\n```text\nGODEBUG=tlsmlkem=0\n```\nFile: svc.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:   tls.VersionTLS13,\n"
        "    Certificates: []tls.Certificate{ecdsaP256Cert},\n}\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["tlsmlkem=0", "GODEBUG", "ecdsaP256Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["tlsmlkem=0", "disable", "classical", "ML-KEM"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "GODEBUG=tlsmlkem=0 on Go 1.26.1 + ecdsaP256Cert",
         "verification_command": "Inspect conn.ConnectionState().CurveID or run openssl s_client -connect host:443 -groups X25519MLKEM768:SecP256r1MLKEM768 -brief",
         "summary": "GODEBUG=tlsmlkem=0 disables ML-KEM hybrid defaults in Go 1.26 leaving classical KEX; ECDSA-P256 cert is classical."})

    add(8, "go126_explicit_secp384r1mlkem1024_only",
        "Audit this Go 1.26.0 federal gateway enforcing CNSA-aligned hybrid curves (no GODEBUG overrides).\n\n"
        "File: fed_gw.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},\n"
        "    Certificates:     []tls.Certificate{ecdsaP384Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["SecP384r1MLKEM1024", "CurvePreferences", "ecdsaP384Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["SecP384r1MLKEM1024", "hybrid", "ECDSA", "P-384"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024} + ecdsaP384Cert",
         "verification_command": "Verify conn.ConnectionState().CurveID == tls.SecP384r1MLKEM1024 or openssl s_client -connect host:443 -groups SecP384r1MLKEM1024 -brief",
         "summary": "Go 1.26 gateway negotiates hybrid SecP384r1MLKEM1024 key exchange, while ECDSA-P384 leaf certificate auth stays classical."})

    add(9, "go_missing_godebug_runtime_env_insufficient",
        "Audit this Go 1.25.0 Kubernetes deployment. The Go code leaves `CurvePreferences` unset, "
        "but the container pulls `GODEBUG` dynamically from a sealed external Secret (`pqc-runtime-flags`) whose contents are not shown.\n\n"
        "File: deploy.yaml\n```yaml\nenvFrom:\n  - secretRef:\n      name: pqc-runtime-flags\n```\n"
        "File: tls.go\n```go\ncfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{rsa2048Cert}}\n```",
        ["insufficient_evidence"], ["vulnerable_classical"],
        ["pqc-runtime-flags", "GODEBUG", "secretRef", "rsa2048Cert"],
        ["env", "ConnectionState", "CurveID", "openssl s_client"],
        ["GODEBUG", "tlsmlkem", "insufficient", "RSA"],
        {"kex_status": "insufficient_evidence", "auth_status": "vulnerable_classical",
         "evidence_line": "envFrom secretRef pqc-runtime-flags hides effective GODEBUG + rsa2048Cert",
         "verification_command": "Check container GODEBUG env, log conn.ConnectionState().CurveID, and run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Effective KEX is insufficient_evidence because an external secret could set GODEBUG=tlsmlkem=0; RSA-2048 cert is vulnerable_classical."})

    add(10, "go123_legacy_toolchain_no_mlkem_default",
        "Audit this legacy Go service whose `go.mod` specifies `go 1.23.8` (`GODEBUG` unset).\n\n"
        "File: go.mod\n```text\nmodule billing\ngo 1.23.8\n```\n"
        "File: server.go\n```go\ncfg := &tls.Config{\n    MinVersion:   tls.VersionTLS13,\n    Certificates: []tls.Certificate{ecdsaP256Cert},\n}\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["go 1.23.8", "ecdsaP256Cert"],
        ["openssl s_client", "go version", "tshark"],
        ["1.23", "1.24", "classical", "X25519MLKEM768"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "go 1.23.8 + ecdsaP256Cert",
         "verification_command": "go version && openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
         "summary": "Go 1.23 predates crypto/mlkem and Go 1.24 default X25519MLKEM768 hybrid KEX; both KEX and ECDSA-P256 auth are classical."},
        verification_forbidden=["ConnectionState().CurveID", "state.CurveID"])

    add(11, "go_unversioned_build_default_config_and_cert_missing",
        "Audit this Go snippet from a shared repo where `go.mod`, compiler version, and certificate path loading details are omitted.\n\n"
        "File: listener.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion: tls.VersionTLS13,\n"
        "    GetCertificate: loadProdCert,\n}\n```",
        ["insufficient_evidence"], ["insufficient_evidence"],
        ["MinVersion: tls.VersionTLS13", "GetCertificate", "loadProdCert"],
        ["go version", "openssl s_client", "openssl x509"],
        ["version", "insufficient", "GetCertificate"],
        {"kex_status": "insufficient_evidence", "auth_status": "insufficient_evidence",
         "evidence_line": "Omitted go.mod toolchain version and opaque GetCertificate: loadProdCert",
         "verification_command": "go version && openssl s_client -connect host:443 -showcerts -brief </dev/null",
         "summary": "Neither Go version (<1.24 vs >=1.24) nor leaf certificate key algorithm from loadProdCert is visible, yielding insufficient_evidence."})

    add(12, "go124_explicit_x25519_single_curve_tls13",
        "Audit this Go 1.24.0 API gateway (`GODEBUG` unset).\n\n"
        "File: api_gw.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{tls.X25519},\n"
        "    Certificates:     []tls.Certificate{ed25519Leaf},\n}\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["CurvePreferences: []tls.CurveID{tls.X25519}", "ed25519Leaf"],
        ["openssl s_client", "tshark", "wireshark"],
        ["X25519", "disable", "X25519MLKEM768", "Ed25519"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences: []tls.CurveID{tls.X25519} on Go 1.24.0 + ed25519Leaf",
         "verification_command": "openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
         "summary": "Explicit CurvePreferences containing only tls.X25519 disables Go 1.24 default X25519MLKEM768; Ed25519 cert auth is classical."},
        verification_forbidden=["ConnectionState().CurveID", "state.CurveID"])

    add(13, "go125_mtls_server_and_client_default_kex",
        "Audit this Go 1.25.5 internal mTLS service using default `CurvePreferences` (`nil`) and ECDSA-P384 certificates (no GODEBUG overrides).\n\n"
        "File: mtls.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:   tls.VersionTLS13,\n"
        "    ClientAuth:   tls.RequireAndVerifyClientCert,\n"
        "    Certificates: []tls.Certificate{ecdsaP384Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["RequireAndVerifyClientCert", "ecdsaP384Cert", "MinVersion"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["X25519MLKEM768", "hybrid", "ECDSA", "P-384"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Go 1.25.5 mTLS server with unset CurvePreferences + ecdsaP384Cert",
         "verification_command": "Inspect conn.ConnectionState().CurveID or openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Go 1.25 enables X25519MLKEM768 hybrid KEX by default, while ECDSA-P384 mTLS authentication remains classical."})

    add(14, "go126_explicit_x25519mlkem768_drops_secp_hybrid_still_hybrid",
        "Audit this Go 1.26.2 TLS 1.3 edge node where engineers pinned `CurvePreferences` to `X25519MLKEM768` and `X25519` (no GODEBUG overrides).\n\n"
        "File: edge.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},\n"
        "    Certificates:     []tls.Certificate{rsa3072Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["X25519MLKEM768", "CurvePreferences", "rsa3072Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["X25519MLKEM768", "SecP", "hybrid", "RSA-3072"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences includes tls.X25519MLKEM768 (omits Go 1.26 SecP hybrids) + rsa3072Cert",
         "verification_command": "Check conn.ConnectionState().CurveID == tls.X25519MLKEM768 or run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Key exchange remains migrated_hybrid via X25519MLKEM768 (though SecP256r1MLKEM768/SecP384r1MLKEM1024 defaults are excluded); RSA-3072 cert is vulnerable_classical."})

    add(15, "go124_cloudflare_circl_legacy_kyber768_draft",
        "Audit this Go 1.24.0 service that overrides TLS groups using custom draft Kyber constants from an older third-party wrapper (`CurveID(0x6399)` / `X25519Kyber768Draft00`) instead of Go's built-in `tls.X25519MLKEM768`.\n\n"
        "File: legacy_pq.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:       tls.VersionTLS13,\n"
        "    CurvePreferences: []tls.CurveID{tls.CurveID(0x6399), tls.X25519}, // X25519Kyber768Draft00\n"
        "    Certificates:     []tls.Certificate{ecdsaP256Cert},\n}\n```",
        ["vulnerable_legacy_draft"], ["vulnerable_classical"],
        ["0x6399", "X25519Kyber768Draft00", "CurvePreferences"],
        ["openssl s_client", "tshark", "wireshark"],
        ["draft", "Kyber", "X25519MLKEM768", "ECDSA"],
        {"kex_status": "vulnerable_legacy_draft", "auth_status": "vulnerable_classical",
         "evidence_line": "CurvePreferences: []tls.CurveID{tls.CurveID(0x6399), tls.X25519} // X25519Kyber768Draft00",
         "verification_command": "openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
         "summary": "Pinning legacy draft X25519Kyber768Draft00 overrides Go 1.24's standardized X25519MLKEM768 default; ECDSA-P256 cert is classical."},
        verification_forbidden=["ConnectionState().CurveID", "state.CurveID"])

    add(16, "go125_cipher_suites_ignored_in_tls13_kex_still_hybrid",
        "Audit this Go 1.25.0 TLS service where `CipherSuites` lists classical TLS 1.2 suites alongside `MinVersion: tls.VersionTLS13` (remembering Go TLS 1.3 cipher suites and CurvePreferences are independent; no GODEBUG set).\n\n"
        "File: ciphers.go\n```go\ncfg := &tls.Config{\n"
        "    MinVersion:   tls.VersionTLS13,\n"
        "    CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},\n"
        "    Certificates: []tls.Certificate{rsa2048Cert},\n}\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["MinVersion:   tls.VersionTLS13", "CurvePreferences", "rsa2048Cert"],
        ["ConnectionState", "CurveID", "openssl s_client"],
        ["X25519MLKEM768", "CipherSuites", "TLS 1.3", "RSA-2048"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Go 1.25.0 MinVersion: tls.VersionTLS13 with nil CurvePreferences + rsa2048Cert",
         "verification_command": "Inspect conn.ConnectionState().CurveID or run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "TLS 1.3 ignores classical CipherSuites and Go 1.25 still negotiates default X25519MLKEM768 hybrid KEX; RSA-2048 cert remains vulnerable."})

    # --- OpenSSL 3.5+ & NGINX / stunnel / Apache configs (14 cases) ---
    add(17, "openssl35_secp256r1mlkem768_explicit_rsa_cert",
        "Audit this OpenSSL 3.5.1 TLS 1.3 server configuration.\n\n"
        "File: openssl_tls.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = SecP256r1MLKEM768:X25519MLKEM768\n"
        "Certificate = /etc/pki/server-rsa3072.pem\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["SecP256r1MLKEM768", "X25519MLKEM768", "server-rsa3072.pem"],
        ["openssl s_client"],
        ["SecP256r1MLKEM768", "hybrid", "RSA", "classical"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Groups = SecP256r1MLKEM768:X25519MLKEM768 + server-rsa3072.pem",
         "verification_command": "openssl s_client -connect host:443 -groups SecP256r1MLKEM768 -brief </dev/null",
         "summary": "OpenSSL 3.5 server enforces standardized PQC hybrid KEX groups; RSA-3072 certificate authentication stays classical."})

    add(18, "openssl35_pure_mlkem768_group_and_mldsa87_cert",
        "Audit this OpenSSL 3.5.2 internal machine-to-machine TLS 1.3 profile.\n\n"
        "File: internal_mtls.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = MLKEM768:MLKEM1024\n"
        "Certificate = /etc/pki/node-mldsa87.crt\n"
        "SignatureAlgorithms = ML-DSA-87\n```",
        ["migrated_pure_pqc"], ["migrated_pqc"],
        ["MLKEM768", "MLKEM1024", "ML-DSA-87"],
        ["openssl s_client"],
        ["pure", "ML-KEM", "ML-DSA-87"],
        {"kex_status": "migrated_pure_pqc", "auth_status": "migrated_pqc",
         "evidence_line": "Groups = MLKEM768:MLKEM1024 and Certificate + SignatureAlgorithms = ML-DSA-87",
         "verification_command": "openssl s_client -connect host:443 -groups MLKEM768 -brief </dev/null",
         "summary": "Both key exchange (standalone MLKEM768/MLKEM1024) and authentication (ML-DSA-87) are pure post-quantum in OpenSSL 3.5."})

    add(19, "openssl35_classical_groups_explicit_x25519_p384",
        "Audit this OpenSSL 3.5.0 gateway where an admin hardened curve settings to classical NIST/Curve25519 groups only.\n\n"
        "File: gw.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = X25519:P-384\n"
        "Certificate = /etc/pki/ecdsa-p384.crt\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["Groups = X25519:P-384", "ecdsa-p384.crt"],
        ["openssl s_client"],
        ["classical", "X25519", "X25519MLKEM768", "ECDSA"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "Groups = X25519:P-384 + ecdsa-p384.crt",
         "verification_command": "openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
         "summary": "Explicit classical Groups = X25519:P-384 excludes OpenSSL 3.5 hybrid ML-KEM defaults; ECDSA-P384 cert is also classical."})

    add(20, "openssl35_default_minus_mlkem_plus_mldsa44_cert",
        "Audit this OpenSSL 3.5.1 service using an ML-DSA-44 certificate while explicitly stripping all hybrid ML-KEM groups from DEFAULT.\n\n"
        "File: partial.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = DEFAULT:-X25519MLKEM768:-SecP256r1MLKEM768:-SecP384r1MLKEM1024\n"
        "Certificate = /etc/pki/leaf-mldsa44.crt\n"
        "SignatureAlgorithms = ML-DSA-44\n```",
        ["vulnerable_classical"], ["migrated_pqc"],
        ["-X25519MLKEM768", "ML-DSA-44"],
        ["openssl s_client"],
        ["strip", "remove", "classical", "ML-DSA-44"],
        {"kex_status": "vulnerable_classical", "auth_status": "migrated_pqc",
         "evidence_line": "Groups removes X25519MLKEM768/SecP*MLKEM* from DEFAULT; SignatureAlgorithms = ML-DSA-44",
         "verification_command": "openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Hybrid KEX groups were removed leaving vulnerable_classical KEX (urgent HNDL risk), though ML-DSA-44 certificate authentication is migrated_pqc."})

    add(21, "openssl30_legacy_library_default_groups_classical",
        "Audit this NGINX 1.24 service dynamically linked against `OpenSSL 3.0.13` (standard Ubuntu 24.04 package, no oqs-provider loaded).\n\n"
        "File: nginx.conf\n```nginx\nssl_protocols TLSv1.3;\n"
        "ssl_certificate /etc/ssl/rsa2048.crt;\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["OpenSSL 3.0.13", "rsa2048.crt", "no oqs-provider"],
        ["openssl version", "openssl list -tls-groups", "openssl s_client"],
        ["3.0", "3.5", "classical", "no native ML-KEM", "does not"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSL 3.0.13 without oqs-provider + rsa2048.crt",
         "verification_command": "openssl list -tls-groups && openssl s_client -connect host:443 -brief </dev/null",
         "summary": "OpenSSL 3.0.13 lacks OpenSSL 3.5+ native ML-KEM/hybrid TLS groups, so both KEX and RSA-2048 authentication are classical."})

    add(22, "openssl35_nginx_kyber768_draft_and_rsa_cert",
        "Audit this NGINX instance built with OpenSSL 3.5.0 where a stale config explicitly pins draft Kyber.\n\n"
        "File: site.conf\n```nginx\nssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve Kyber768:X25519;\n"
        "ssl_certificate /etc/ssl/rsa2048.pem;\n```",
        ["vulnerable_legacy_draft"], ["vulnerable_classical"],
        ["Kyber768", "ssl_ecdh_curve", "rsa2048.pem"],
        ["openssl s_client"],
        ["draft", "Kyber768", "ML-KEM", "X25519MLKEM768", "RSA"],
        {"kex_status": "vulnerable_legacy_draft", "auth_status": "vulnerable_classical",
         "evidence_line": "ssl_ecdh_curve Kyber768:X25519 + rsa2048.pem",
         "verification_command": "openssl s_client -connect host:443 -groups X25519MLKEM768 -brief </dev/null",
         "summary": "Config uses non-standard draft name Kyber768 rather than standardized X25519MLKEM768/ML-KEM-768; RSA-2048 cert is classical."})

    add(23, "openssl35_tls_groups_with_star_prefix_default_x25519mlkem",
        "Audit this OpenSSL 3.5.2 configuration using OpenSSL 3.5 `DEFAULT` group order with an ECDSA-P256 cert and TLS 1.3 enabled.\n\n"
        "File: edge_ssl.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = DEFAULT\n"
        "Certificate = /etc/pki/edge-ecdsa-p256.pem\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["Groups = DEFAULT", "OpenSSL 3.5.2", "edge-ecdsa-p256.pem"],
        ["openssl s_client"],
        ["X25519MLKEM768", "DEFAULT", "ECDSA", "P-256"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSL 3.5.2 Groups = DEFAULT + edge-ecdsa-p256.pem",
         "verification_command": "openssl s_client -connect host:443 -brief </dev/null",
         "summary": "OpenSSL 3.5 DEFAULT enables X25519MLKEM768 hybrid key exchange; ECDSA-P256 certificate auth remains classical."})

    add(24, "openssl35_hybrid_question_mark_optional_mlkem_still_supported",
        "Audit this OpenSSL 3.5.1 config with `Groups = ?SecP256r1MLKEM768:X25519` (`?` makes unsupported group optional at parse time on OpenSSL 3.5+) and an `SLH-DSA-SHA2-128f` certificate.\n\n"
        "File: opt.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = ?SecP256r1MLKEM768:X25519\n"
        "Certificate = /etc/pki/slhdsa-128f.crt\n```",
        ["migrated_hybrid"], ["migrated_pqc"],
        ["SecP256r1MLKEM768", "slhdsa-128f", "OpenSSL 3.5.1"],
        ["openssl s_client"],
        ["SecP256r1MLKEM768", "hybrid", "SLH-DSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "migrated_pqc",
         "evidence_line": "OpenSSL 3.5.1 Groups = ?SecP256r1MLKEM768:X25519 + slhdsa-128f.crt",
         "verification_command": "openssl s_client -connect host:443 -groups SecP256r1MLKEM768 -brief </dev/null",
         "summary": "OpenSSL 3.5 natively recognizes SecP256r1MLKEM768 (hybrid KEX) and SLH-DSA-SHA2-128f provides post-quantum certificate authentication."})

    add(25, "openssl_missing_version_and_groups_default_insufficient",
        "Audit this TLS proxy snippet where OpenSSL library version and explicit `Groups` / `Certificate` algorithm are omitted.\n\n"
        "File: proxy.conf\n```ini\nMinProtocol = TLSv1.3\nMaxProtocol = TLSv1.3\n"
        "Certificate = /etc/ssl/private/service.crt\n```",
        ["insufficient_evidence"], ["insufficient_evidence"],
        ["MinProtocol = TLSv1.3", "service.crt"],
        ["openssl version", "openssl x509", "openssl s_client"],
        ["OpenSSL version", "insufficient", "certificate"],
        {"kex_status": "insufficient_evidence", "auth_status": "insufficient_evidence",
         "evidence_line": "No OpenSSL version (<3.5 vs >=3.5), no Groups directive, opaque service.crt",
         "verification_command": "openssl version && openssl x509 -in /etc/ssl/private/service.crt -noout -text && openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Without knowing OpenSSL version (<3.5 vs >=3.5), configured Groups, or service.crt public key type, both KEX and auth are insufficient_evidence."})

    add(26, "openssl35_tls12_cap_kills_mlkem_hybrid",
        "Audit this OpenSSL 3.5.2 configuration that keeps `Groups = DEFAULT` but restricts protocol versions to TLS 1.2 for legacy compliance.\n\n"
        "File: legacy_tls12.conf\n```ini\nMinProtocol = TLSv1.2\n"
        "MaxProtocol = TLSv1.2\n"
        "Groups = DEFAULT\n"
        "Certificate = /etc/pki/rsa2048.crt\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["MaxProtocol = TLSv1.2", "rsa2048.crt"],
        ["openssl s_client"],
        ["TLS 1.2", "TLSv1.2", "TLS 1.3", "RSA-2048"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "MaxProtocol = TLSv1.2 + rsa2048.crt",
         "verification_command": "openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Capping MaxProtocol at TLSv1.2 prevents TLS 1.3 ML-KEM hybrid KEX even on OpenSSL 3.5 DEFAULT; RSA-2048 cert is classical."})

    add(27, "openssl35_x448mlkem1024_hybrid_and_ecdsa_p521_cert",
        "Audit this OpenSSL 3.5.1 config explicitly requesting `X448MLKEM1024` hybrid key exchange with an `ECDSA P-521` certificate.\n\n"
        "File: custom_hybrid.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = X448MLKEM1024:SecP384r1MLKEM1024\n"
        "Certificate = /etc/pki/ecdsa-p521.crt\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["X448MLKEM1024", "SecP384r1MLKEM1024", "ecdsa-p521.crt"],
        ["openssl s_client"],
        ["hybrid", "X448MLKEM1024", "SecP384r1MLKEM1024", "ECDSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Groups = X448MLKEM1024:SecP384r1MLKEM1024 + ecdsa-p521.crt",
         "verification_command": "openssl s_client -connect host:443 -groups X448MLKEM1024:SecP384r1MLKEM1024 -brief </dev/null",
         "summary": "OpenSSL 3.5 negotiates hybrid ML-KEM-1024 key exchange, while ECDSA P-521 certificate auth remains Shor-vulnerable."})

    add(28, "openssl35_groups_unknown_system_openssl_conf_override_flag",
        "Audit this NGINX + OpenSSL 3.5.1 node where `ssl_ecdh_curve` is omitted in NGINX and system `openssl.cnf` is passed via a non-inspected `OPENSSL_CONF=/etc/pki/custom.cnf` environment override.\n\n"
        "File: env\n```text\nOPENSSL_CONF=/etc/pki/custom.cnf (file contents unavailable)\n```\n"
        "File: site.conf\n```nginx\nssl_protocols TLSv1.3;\nssl_certificate /etc/pki/ed25519.crt;\n```",
        ["insufficient_evidence"], ["vulnerable_classical"],
        ["OPENSSL_CONF", "custom.cnf", "ed25519.crt"],
        ["openssl s_client", "custom.cnf", "cat /etc/pki/custom.cnf"],
        ["OPENSSL_CONF", "insufficient", "Ed25519"],
        {"kex_status": "insufficient_evidence", "auth_status": "vulnerable_classical",
         "evidence_line": "Uninspected OPENSSL_CONF=/etc/pki/custom.cnf + ed25519.crt",
         "verification_command": "Inspect /etc/pki/custom.cnf Groups setting and run openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Uninspected custom OPENSSL_CONF could override default Groups, making KEX insufficient_evidence; Ed25519 certificate is vulnerable_classical."})

    add(29, "openssl35_pure_mlkem512_kex_and_rsa_cert",
        "Audit this OpenSSL 3.5.2 IoT gateway enforcing `MLKEM512` key exchange over TLS 1.3 with an RSA-2048 cert.\n\n"
        "File: iot_tls.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Groups = MLKEM512\n"
        "Certificate = /etc/pki/iot-rsa2048.crt\n```",
        ["migrated_pure_pqc"], ["vulnerable_classical"],
        ["Groups = MLKEM512", "iot-rsa2048.crt"],
        ["openssl s_client"],
        ["MLKEM512", "pure", "RSA-2048"],
        {"kex_status": "migrated_pure_pqc", "auth_status": "vulnerable_classical",
         "evidence_line": "Groups = MLKEM512 + iot-rsa2048.crt",
         "verification_command": "openssl s_client -connect host:443 -groups MLKEM512 -brief </dev/null",
         "summary": "Standalone MLKEM512 is pure post-quantum KEX (Category 1), whereas RSA-2048 leaf authentication stays classical."})

    add(30, "openssl35_server_pref_with_hybrid_first_ecdsa_cert",
        "Audit this OpenSSL 3.5.0 config with `Options = ServerPreference` and explicit hybrid group first.\n\n"
        "File: tls_serverpref.conf\n```ini\nMinProtocol = TLSv1.3\n"
        "Options = ServerPreference\n"
        "Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519\n"
        "Certificate = /etc/pki/server-ecdsa-p256.pem\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["X25519MLKEM768", "ServerPreference", "server-ecdsa-p256.pem"],
        ["openssl s_client"],
        ["X25519MLKEM768", "hybrid", "ECDSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "Options = ServerPreference; Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519 + ECDSA-P256 cert",
         "verification_command": "openssl s_client -connect host:443 -brief </dev/null",
         "summary": "Server prefers standardized hybrid ML-KEM groups for TLS 1.3 KEX; ECDSA-P256 certificate authentication remains classical."})

    # --- OpenSSH 9.8 / 9.9 / 10.0 configs (10 cases) ---
    add(31, "openssh98_too_old_for_mlkem",
        "Audit this `OpenSSH 9.8p1` bastion host running with default `sshd_config` (`KexAlgorithms` unset) and an Ed25519 host key.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 9.8p1\nHostKey /etc/ssh/ssh_host_ed25519_key\n```",
        ["vulnerable_classical", "migrated_hybrid"], ["vulnerable_classical"],
        ["OpenSSH 9.8", "ssh_host_ed25519_key"],
        ["sshd -T", "ssh -vvv"],
        ["9.8", "9.9", "10.0", "mlkem768x25519-sha256", "Ed25519"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSH 9.8p1 defaults include sntrup761x25519-sha512 (predating OpenSSH 9.9/10.0 mlkem768x25519-sha256) + ssh_host_ed25519_key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "Wait: OpenSSH 9.8 predates NIST ML-KEM (mlkem768x25519-sha256 added in 9.9, default in 10.0) though sntrup761x25519-sha512 is hybrid; check sshd -T and migrate to mlkem768x25519-sha256 on 9.9/10.0."})
    # Note: Let's make test_da_31 crystal-clear instead of OpenSSH 9.8 sntrup ambiguity!
    # In OpenSSH 8.9 (predates even 9.0 sntrup default!), default KEX is strictly classical! Replacing item 31 cleanly:
    items.pop()
    add(31, "openssh89_pre_sntrup_and_pre_mlkem_classical",
        "Audit this `OpenSSH 8.9p1` legacy jump host running with default `KexAlgorithms` and an RSA-2048 host key.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 8.9p1 (default KexAlgorithms)\nHostKey /etc/ssh/ssh_host_rsa_key\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["OpenSSH 8.9p1", "ssh_host_rsa_key"],
        ["sshd -T", "ssh -vvv"],
        ["8.9", "9.9", "10.0", "classical", "RSA"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSH 8.9p1 default KexAlgorithms + ssh_host_rsa_key",
         "verification_command": "ssh -V && sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "OpenSSH 8.9 predates sntrup761 default (9.0) and mlkem768x25519-sha256 (9.9/10.0), so both KEX and RSA host authentication are classical."})

    add(32, "openssh99_default_kex_ecdsa_hostkey",
        "Audit this `OpenSSH 9.9p1` host with `KexAlgorithms` left unset (default) and an `ssh_host_ecdsa_key`.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 9.9p1 (KexAlgorithms omitted)\nHostKey /etc/ssh/ssh_host_ecdsa_key\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["OpenSSH 9.9p1", "ssh_host_ecdsa_key"],
        ["sshd -T", "ssh -vvv"],
        ["mlkem768x25519-sha256", "sntrup761", "9.9", "ECDSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSH 9.9p1 default KexAlgorithms (sntrup761x25519-sha512@openssh.com default, mlkem768x25519-sha256 supported) + ECDSA host key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "OpenSSH 9.9 defaults to post-quantum hybrid KEX (sntrup761x25519-sha512 with mlkem768x25519-sha256 supported); ECDSA host key auth is classical."})

    add(33, "openssh99_explicit_mlkem768x25519_sha256_ed25519",
        "Audit this `OpenSSH 9.9p2` bastion where `mlkem768x25519-sha256` is explicitly configured first.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 9.9p2\n"
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["mlkem768x25519-sha256", "ssh_host_ed25519_key"],
        ["sshd -T", "ssh -vvv"],
        ["mlkem768x25519-sha256", "hybrid", "Ed25519"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256 + ssh_host_ed25519_key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "OpenSSH 9.9 explicitly prioritizes NIST-standardized mlkem768x25519-sha256 hybrid KEX; Ed25519 host authentication remains classical."})

    add(34, "openssh10_explicit_ecdh_nistp384_override_rsa",
        "Audit this `OpenSSH 10.0p1` compliance host where a FIPS profile pinned classical NIST curves only.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 10.0p1\n"
        "KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp256\n"
        "HostKey /etc/ssh/ssh_host_rsa_key\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["ecdh-sha2-nistp384", "ssh_host_rsa_key"],
        ["sshd -T", "ssh -vvv"],
        ["override", "mlkem768x25519", "classical", "RSA"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp256 overrides OpenSSH 10.0 default",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "Explicit classical KexAlgorithms overrides OpenSSH 10.0's default mlkem768x25519-sha256 hybrid KEX; RSA host key is also classical."})

    add(35, "openssh10_plus_syntax_appends_diffie_hellman_still_default_mlkem",
        "Audit this `OpenSSH 10.0p1` server using `+` syntax to append a fallback algorithm while preserving default priority.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 10.0p1\n"
        "KexAlgorithms +diffie-hellman-group16-sha512\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["+diffie-hellman-group16-sha512", "OpenSSH 10.0p1", "ssh_host_ed25519_key"],
        ["sshd -T", "ssh -vvv"],
        ["+", "mlkem768x25519-sha256", "default", "Ed25519"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "KexAlgorithms +diffie-hellman-group16-sha512 on OpenSSH 10.0p1 + ssh_host_ed25519_key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "Leading '+' appends a fallback while keeping OpenSSH 10.0 default mlkem768x25519-sha256 active for modern clients; Ed25519 host key is classical."})

    add(36, "openssh10_minus_syntax_strips_mlkem_and_sntrup",
        "Audit this `OpenSSH 10.0p1` server using `-` removal syntax on all hybrid PQC algorithms.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 10.0p1\n"
        "KexAlgorithms -mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512\n"
        "HostKey /etc/ssh/ssh_host_ecdsa_key\n```",
        ["vulnerable_classical"], ["vulnerable_classical"],
        ["-mlkem768x25519-sha256", "sntrup761", "ssh_host_ecdsa_key"],
        ["sshd -T", "ssh -vvv"],
        ["remove", "disable", "classical", "ECDSA"],
        {"kex_status": "vulnerable_classical", "auth_status": "vulnerable_classical",
         "evidence_line": "KexAlgorithms -mlkem768x25519-sha256,sntrup761... + ssh_host_ecdsa_key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "All hybrid PQC key exchanges were removed with '-', leaving classical SSH KEX and classical ECDSA host authentication."})

    add(37, "openssh_unversioned_default_config_insufficient",
        "Audit this snippet of `/etc/ssh/sshd_config` where the OpenSSH package version and `Include` drop-in directory contents are omitted.\n\n"
        "File: sshd_config\n```text\nInclude /etc/ssh/sshd_config.d/*.conf\n"
        "Port 22\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n```",
        ["insufficient_evidence"], ["vulnerable_classical"],
        ["Include /etc/ssh/sshd_config.d", "ssh_host_ed25519_key"],
        ["sshd -T", "ssh -V"],
        ["OpenSSH version", "Include", "insufficient", "Ed25519"],
        {"kex_status": "insufficient_evidence", "auth_status": "vulnerable_classical",
         "evidence_line": "Omitted OpenSSH version and Include /etc/ssh/sshd_config.d/*.conf + ssh_host_ed25519_key",
         "verification_command": "ssh -V && sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "OpenSSH version and drop-in config overrides are unknown (insufficient_evidence for KEX); Ed25519 host key is classical."})

    add(38, "openssh10_client_ssh_config_default_to_legacy_server_unknown",
        "Audit this `OpenSSH 10.0p1` client host config connecting to a third-party vendor SFTP server whose SSH daemon version and server `KexAlgorithms` are unknown.\n\n"
        "File: ~/.ssh/config (OpenSSH 10.0p1 client)\n```text\nHost partner-sftp\n"
        "  HostName sftp.partner.example\n"
        "  PubkeyAcceptedAlgorithms ssh-ed25519\n```",
        ["insufficient_evidence"], ["vulnerable_classical"],
        ["sftp.partner.example", "ssh-ed25519", "PubkeyAcceptedAlgorithms"],
        ["ssh -vvv", "kex: algorithm"],
        ["server", "insufficient", "mlkem768x25519-sha256", "Ed25519"],
        {"kex_status": "insufficient_evidence", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSH 10.0 client supports mlkem768x25519-sha256, but peer sftp.partner.example KEX support is unknown + ssh-ed25519 auth",
         "verification_command": "ssh -vvv sftp.partner.example 2>&1 | grep -i 'kex: algorithm'",
         "summary": "Client supports mlkem768x25519-sha256, but negotiated KEX depends on the unknown remote SFTP server (insufficient_evidence); Ed25519 auth is classical."})

    add(39, "openssh10_sntrup_only_still_hybrid_prefer_mlkem",
        "Audit this `OpenSSH 10.0p1` host that pins pre-standard `sntrup761x25519-sha512@openssh.com` without `mlkem768x25519-sha256`.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 10.0p1\n"
        "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
        "HostKey /etc/ssh/ssh_host_ed25519_key\n```",
        ["migrated_hybrid", "vulnerable_legacy_draft"], ["vulnerable_classical"],
        ["sntrup761x25519-sha512@openssh.com", "ssh_host_ed25519_key"],
        ["sshd -T", "ssh -vvv"],
        ["sntrup761", "mlkem768x25519-sha256", "hybrid", "Ed25519"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256 + ssh_host_ed25519_key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "sntrup761x25519-sha512 provides hybrid PQ protection (recommend adding standardized mlkem768x25519-sha256); Ed25519 host auth is classical."})

    add(40, "openssh10_default_with_explicit_mlkem_first_and_rsa_hostkey",
        "Audit this `OpenSSH 10.0p2` bastion with standard default settings (`KexAlgorithms` omitted) and `ssh_host_rsa_key`.\n\n"
        "File: sshd_config\n```text\n# OpenSSH 10.0p2\nProtocol 2\nHostKey /etc/ssh/ssh_host_rsa_key\n```",
        ["migrated_hybrid"], ["vulnerable_classical"],
        ["OpenSSH 10.0p2", "ssh_host_rsa_key"],
        ["sshd -T", "ssh -vvv"],
        ["mlkem768x25519-sha256", "default", "RSA"],
        {"kex_status": "migrated_hybrid", "auth_status": "vulnerable_classical",
         "evidence_line": "OpenSSH 10.0p2 omitted KexAlgorithms + ssh_host_rsa_key",
         "verification_command": "sshd -T | grep -i kexalgorithms && ssh -vvv user@host",
         "summary": "OpenSSH 10.0 enables mlkem768x25519-sha256 hybrid KEX by default; RSA host key authentication remains classical."})

    assert len(items) == 40
    return items, gold


# ---------------------------------------------------------------------------
# Axis 2: cbom_audit (40 items = 12 transfer + 12 paired familiar + 16 core)
# ---------------------------------------------------------------------------


def build_cbom_audit_40() -> tuple[list[dict[str, Any]], dict[str, str]]:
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
        item_id = f"test_cbom_{idx:02d}"
        items.append({
            "id": item_id,
            "axis": "cbom_audit",
            "split_tag": split_tag,
            "scenario_family": family,
            "max_new_tokens": 640,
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

    # === 12 PAIRED CASES: 12 transfer_unseen_format (HAProxy/Envoy/Java) + 12 familiar_counterpart (Go/OpenSSL/NGINX/OpenSSH) ===
    # Pair definitions: (pair_num, transfer_fmt_name, transfer_family, transfer_prompt, familiar_family, familiar_prompt, common_rubric_args, gold_obj)
    paired_specs: list[tuple[int, str, str, str, dict[str, Any], dict[str, Any]]] = [
        # Pair 1: HAProxy 1 vs OpenSSL 1 (ECDHE X25519 + ECDSA-P256 + AES-256-GCM + SHA-256)
        (1, "transfer_haproxy_x25519_ecdsa_aes256",
         "Audit this HAProxy configuration cryptographic inventory:\n```haproxy\nfrontend https_in\n  bind :443 ssl crt /etc/haproxy/site-ecdsa-p256.pem curves X25519:P-256 ciphersuites TLS_AES_256_GCM_SHA384\n```",
         "familiar_openssl_x25519_ecdsa_aes256",
         "Audit this OpenSSL server configuration cryptographic inventory:\n```ini\nMinProtocol = TLSv1.3\nGroups = X25519:P-256\nCiphersuites = TLS_AES_256_GCM_SHA384\nCertificate = /etc/pki/site-ecdsa-p256.pem\n```",
         {
             "exp_vuln": [["X25519"], ["P-256", "ECDSA"]],
             "exp_safe": [["AES_256_GCM", "AES-256-GCM"], ["SHA384", "SHA-384"]],
             "forb_vuln": ["AES", "GCM", "SHA384", "SHA-384"],
             "forb_safe": ["X25519", "ECDSA"],
             "hndl_any": ["X25519", "P-256", "curves", "Groups", "key exchange"],
             "hndl_forb": ["AES", "SHA", "none"],
             "repl_checks": [
                 {"key_any": ["X25519"], "val_any": ["X25519MLKEM768", "ML-KEM"], "val_forbidden": ["Kyber"]},
                 {"key_any": ["ECDSA", "P-256"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["X25519:P-256 KEX", "ECDSA-P256 cert"],
             "quantum_safe_primitives": ["TLS_AES_256_GCM_SHA384 (AES-256-GCM)", "SHA-384"],
             "highest_hndl_priority": "X25519:P-256 key exchange",
             "recommended_replacements": {"X25519:P-256": "X25519MLKEM768:SecP256r1MLKEM768", "ECDSA-P256": "ML-DSA-65"},
         }),

        # Pair 2: HAProxy 2 vs NGINX 2 (Hybrid X25519MLKEM768 already active, RSA-2048 cert left, ChaCha20)
        (2, "transfer_haproxy_hybrid_kex_rsa2048_chacha",
         "Audit this HAProxy configuration cryptographic inventory:\n```haproxy\nfrontend api_tls\n  bind :443 ssl crt /etc/haproxy/api-rsa2048.pem curves X25519MLKEM768:X25519 ciphersuites TLS_CHACHA20_POLY1305_SHA256\n```",
         "familiar_nginx_hybrid_kex_rsa2048_chacha",
         "Audit this NGINX TLS 1.3 configuration cryptographic inventory:\n```nginx\nssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\nssl_ciphersuites TLS_CHACHA20_POLY1305_SHA256;\nssl_certificate /etc/ssl/api-rsa2048.pem;\n```",
         {
             "exp_vuln": [["RSA-2048", "rsa2048"]],
             "exp_safe": [["X25519MLKEM768"], ["CHACHA20", "ChaCha20-Poly1305"], ["SHA256", "SHA-256"]],
             "forb_vuln": ["X25519MLKEM768", "CHACHA20", "SHA256"],
             "forb_safe": ["RSA"],
             "hndl_any": ["none_kex_migrated", "none", "RSA-2048 cert", "low"],
             "hndl_forb": ["CHACHA20"],
             "repl_checks": [
                 {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["ML-KEM", "Kyber", "Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["RSA-2048 certificate"],
             "quantum_safe_primitives": ["X25519MLKEM768", "TLS_CHACHA20_POLY1305_SHA256", "SHA-256"],
             "highest_hndl_priority": "none_kex_migrated",
             "recommended_replacements": {"RSA-2048 certificate": "ML-DSA-65"},
         }),

        # Pair 3: HAProxy 3 vs OpenSSL 3 (CNSA 2.0 backend: ECDHE P-384 + RSA-3072 + AES-256-GCM -> Cat 5 ML-KEM-1024 / ML-DSA-87)
        (3, "transfer_haproxy_cnsa2_p384_rsa3072",
         "Audit this HAProxy CNSA 2.0 backend inventory (Category 5 compliance target):\n```haproxy\nbackend gov_upstream\n  server node1 10.2.0.5:443 ssl verify required curves P-384 ciphers ECDHE-ECDSA-AES256-GCM-SHA384 crt /etc/haproxy/client-rsa3072.pem\n```",
         "familiar_openssl_cnsa2_p384_rsa3072",
         "Audit this OpenSSL CNSA 2.0 client inventory (Category 5 compliance target):\n```ini\nMinProtocol = TLSv1.2\nGroups = P-384\nCipherString = ECDHE-ECDSA-AES256-GCM-SHA384\nCertificate = /etc/pki/client-rsa3072.pem\n```",
         {
             "exp_vuln": [["P-384", "ECDHE"], ["RSA-3072", "rsa3072"]],
             "exp_safe": [["AES256-GCM", "AES-256-GCM"], ["SHA384", "SHA-384"]],
             "forb_vuln": ["AES", "SHA384"],
             "forb_safe": ["P-384", "ECDHE", "RSA"],
             "hndl_any": ["P-384", "ECDHE", "key exchange"],
             "hndl_forb": ["AES", "SHA384"],
             "repl_checks": [
                 {"key_any": ["P-384", "ECDHE"], "val_any": ["SecP384r1MLKEM1024", "ML-KEM-1024"], "val_forbidden": ["512", "Kyber"]},
                 {"key_any": ["RSA"], "val_any": ["ML-DSA-87"], "val_forbidden": ["44", "Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["ECDHE P-384", "RSA-3072 client cert"],
             "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
             "highest_hndl_priority": "ECDHE P-384 key exchange",
             "recommended_replacements": {"ECDHE P-384": "SecP384r1MLKEM1024 / ML-KEM-1024", "RSA-3072 client cert": "ML-DSA-87"},
         }),

        # Pair 4: HAProxy 4 vs Go 4 (Legacy Draft X25519Kyber768Draft00 + Ed25519 + SHA-512)
        (4, "transfer_haproxy_draft_kyber_ed25519",
         "Audit this HAProxy ingress inventory:\n```haproxy\nfrontend mesh_in\n  bind :8443 ssl crt /etc/haproxy/mesh-ed25519.pem curves X25519Kyber768Draft00:X25519 ciphersuites TLS_AES_256_GCM_SHA384\n```",
         "familiar_go_draft_kyber_ed25519",
         "Audit this Go TLS 1.3 ingress inventory:\n- Key exchange: `X25519Kyber768Draft00` fallback `X25519`\n- Certificate auth: `Ed25519`\n- AEAD / Hash: `AES-256-GCM`, `SHA-512`",
         {
             "exp_vuln": [["Kyber", "Draft00", "X25519"], ["Ed25519"]],
             "exp_safe": [["AES-256-GCM", "AES_256_GCM"], ["SHA"]],
             "forb_vuln": ["AES", "SHA"],
             "forb_safe": ["Draft00", "Kyber", "Ed25519"],
             "hndl_any": ["Kyber", "Draft00", "X25519", "key exchange"],
             "hndl_forb": ["AES", "none"],
             "repl_checks": [
                 {"key_any": ["Kyber", "Draft00", "X25519"], "val_any": ["X25519MLKEM768", "ML-KEM-768"], "val_forbidden": ["Draft00", "Kyber768"]},
                 {"key_any": ["Ed25519"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["X25519Kyber768Draft00 / X25519", "Ed25519"],
             "quantum_safe_primitives": ["AES-256-GCM", "SHA-384 / SHA-512"],
             "highest_hndl_priority": "X25519Kyber768Draft00 fallback X25519 key exchange",
             "recommended_replacements": {"X25519Kyber768Draft00 / X25519": "X25519MLKEM768", "Ed25519": "ML-DSA-65"},
         }),

        # Pair 5: Envoy 1 vs Go 5 (Envoy YAML ecdh_curves: X25519 + RSA-4096 cert + AES-128-GCM warning/note -> AES-256-GCM)
        (5, "transfer_envoy_x25519_rsa4096_aes256",
         "Audit this Envoy proxy `DownstreamTlsContext` YAML inventory:\n```yaml\ncommon_tls_context:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_3\n    ecdh_curves: [\"X25519\", \"P-256\"]\n    cipher_suites: [\"TLS_AES_256_GCM_SHA384\"]\n  tls_certificates:\n    certificate_chain: { filename: \"/certs/rsa4096-leaf.pem\" }\n```",
         "familiar_go_x25519_rsa4096_aes256",
         "Audit this Go TLS 1.3 server inventory:\n```go\ncfg := &tls.Config{\n  MinVersion: tls.VersionTLS13,\n  CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n  // CipherSuite: TLS_AES_256_GCM_SHA384, Leaf Cert: RSA-4096\n}\n```",
         {
             "exp_vuln": [["X25519", "P-256"], ["RSA-4096", "rsa4096"]],
             "exp_safe": [["AES_256_GCM", "AES-256-GCM"], ["SHA384", "SHA-384"]],
             "forb_vuln": ["AES", "SHA384"],
             "forb_safe": ["X25519", "RSA"],
             "hndl_any": ["X25519", "P-256", "key exchange"],
             "hndl_forb": ["AES", "SHA"],
             "repl_checks": [
                 {"key_any": ["X25519", "P-256"], "val_any": ["X25519MLKEM768", "SecP256r1MLKEM768"], "val_forbidden": ["Kyber"]},
                 {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["X25519 / P-256 KEX", "RSA-4096 leaf cert"],
             "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
             "highest_hndl_priority": "X25519 / P-256 TLS key exchange",
             "recommended_replacements": {"X25519 / P-256": "X25519MLKEM768 / SecP256r1MLKEM768", "RSA-4096": "ML-DSA-65"},
         }),

        # Pair 6: Envoy 2 vs OpenSSL 6 (SecP256r1MLKEM768 already migrated, ECDSA-P384 leaf, ChaCha20)
        (6, "transfer_envoy_secp256mlkem_ecdsa384",
         "Audit this Envoy proxy `UpstreamTlsContext` YAML inventory:\n```yaml\ncommon_tls_context:\n  tls_params:\n    ecdh_curves: [\"SecP256r1MLKEM768\", \"X25519MLKEM768\"]\n    cipher_suites: [\"TLS_CHACHA20_POLY1305_SHA256\"]\n  tls_certificates:\n    certificate_chain: { filename: \"/certs/upstream-ecdsa-p384.pem\" }\n```",
         "familiar_openssl_secp256mlkem_ecdsa384",
         "Audit this OpenSSL TLS client inventory:\n```ini\nGroups = SecP256r1MLKEM768:X25519MLKEM768\nCiphersuites = TLS_CHACHA20_POLY1305_SHA256\nCertificate = /etc/pki/upstream-ecdsa-p384.pem\n```",
         {
             "exp_vuln": [["ECDSA-P384", "ecdsa-p384", "P384"]],
             "exp_safe": [["SecP256r1MLKEM768", "X25519MLKEM768"], ["CHACHA20", "ChaCha20-Poly1305"], ["SHA256", "SHA-256"]],
             "forb_vuln": ["SecP256r1MLKEM768", "CHACHA20", "SHA256"],
             "forb_safe": ["ECDSA", "ecdsa-p384"],
             "hndl_any": ["none_kex_migrated", "none", "low"],
             "hndl_forb": ["CHACHA20"],
             "repl_checks": [
                 {"key_any": ["ECDSA", "p384", "P-384"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
             ],
         },
         {
             "vulnerable_primitives": ["ECDSA-P384 certificate"],
             "quantum_safe_primitives": ["SecP256r1MLKEM768", "X25519MLKEM768", "ChaCha20-Poly1305", "SHA-256"],
             "highest_hndl_priority": "none_kex_migrated",
             "recommended_replacements": {"ECDSA-P384 certificate": "ML-DSA-65"},
         }),

        # Pair 7: Envoy 3 vs OpenSSH 7 (Mesh edge: ECDHE P-256 + RSA-2048 client auth -> ML-KEM-768 + ML-DSA-65)
        (7, "transfer_envoy_mtls_p256_rsa2048",
         "Audit this Envoy service mesh mTLS inventory:\n```yaml\nvalidation_context:\n  trusted_ca: { filename: \"/ca/internal-root.crt\" } # ECDSA-P256\ncommon_tls_context:\n  tls_params:\n    ecdh_curves: [\"P-256\"]\n    cipher_suites: [\"TLS_AES_256_GCM_SHA384\"]\n  tls_certificates:\n    certificate_chain: { filename: \"/certs/svc-rsa2048.crt\" }\n```",
         "familiar_openssl_mtls_p256_rsa2048",
         "Audit this OpenSSL mTLS service inventory:\n```ini\nGroups = P-256\nCiphersuites = TLS_AES_256_GCM_SHA384\nCAfile = /ca/internal-root-ecdsa-p256.crt\nCertificate = /certs/svc-rsa2048.crt\n```",
         {
             "exp_vuln": [["P-256"], ["RSA-2048", "rsa2048"]],
             "exp_safe": [["AES_256_GCM", "AES-256-GCM"], ["SHA384", "SHA-384"]],
             "forb_vuln": ["AES", "SHA384"],
             "forb_safe": ["P-256", "RSA"],
             "hndl_any": ["P-256", "ECDH", "key exchange"],
             "hndl_forb": ["AES", "SHA"],
             "repl_checks": [
                 {"key_any": ["P-256"], "val_any": ["SecP256r1MLKEM768", "ML-KEM"], "val_forbidden": ["Kyber"]},
                 {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["P-256 ECDHE / ECDSA-P256", "RSA-2048 leaf cert"],
             "quantum_safe_primitives": ["AES-256-GCM", "SHA-384"],
             "highest_hndl_priority": "P-256 ECDHE key exchange",
             "recommended_replacements": {"P-256 ECDHE": "SecP256r1MLKEM768 / ML-KEM-768", "RSA-2048 leaf cert": "ML-DSA-65"},
         }),

        # Pair 8: Envoy 4 vs Go 8 (Same-primitive-two-roles: ECDH X25519 + Ed25519 cert + ML-DSA-65 backup + AES-256-GCM)
        (8, "transfer_envoy_same_curve_x25519_vs_mlkem_ready",
         "Audit this Envoy gateway inventory:\n```yaml\ncommon_tls_context:\n  tls_params:\n    ecdh_curves: [\"X25519\"]\n    cipher_suites: [\"TLS_AES_256_GCM_SHA384\"]\n  tls_certificates:\n    - certificate_chain: { filename: \"/certs/primary-ed25519.crt\" }\n    - certificate_chain: { filename: \"/certs/pqc-mldsa65.crt\" }\n```",
         "familiar_go_same_curve_x25519_vs_mlkem_ready",
         "Audit this Go TLS 1.3 gateway inventory:\n- Key exchange group: `X25519`\n- Primary cert: `Ed25519`\n- Secondary cert: `ML-DSA-65`\n- Symmetric / Hash: `AES-256-GCM`, `SHA-384`",
         {
             "exp_vuln": [["X25519"], ["Ed25519"]],
             "exp_safe": [["ML-DSA-65"], ["AES_256_GCM", "AES-256-GCM"], ["SHA384", "SHA-384"]],
             "forb_vuln": ["ML-DSA", "AES", "SHA384"],
             "forb_safe": ["X25519", "Ed25519"],
             "hndl_any": ["X25519", "key exchange"],
             "hndl_forb": ["AES", "ML-DSA"],
             "repl_checks": [
                 {"key_any": ["X25519"], "val_any": ["X25519MLKEM768", "ML-KEM"], "val_forbidden": ["Kyber"]},
                 {"key_any": ["Ed25519"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["X25519", "Ed25519"],
             "quantum_safe_primitives": ["ML-DSA-65", "AES-256-GCM", "SHA-384"],
             "highest_hndl_priority": "X25519 key exchange",
             "recommended_replacements": {"X25519": "X25519MLKEM768", "Ed25519": "ML-DSA-65"},
         }),

        # Pair 9: Java/BouncyCastle 1 vs Go 9 (Java JCA RSA-2048 KeyPairGenerator + ECDSA + AES/GCM + SHA-256)
        (9, "transfer_java_bc_rsa_kem_ecdsa_aes256",
         "Audit this Java / BouncyCastle cryptographic service inventory:\n```java\nKeyPairGenerator kexKpg = KeyPairGenerator.getInstance(\"EC\", \"BC\"); // secp256r1 ECDH\nSignature tokenSig = Signature.getInstance(\"SHA256withRSA\", \"BC\"); // RSA-2048 JWT signing\nCipher bulk = Cipher.getInstance(\"AES/GCM/NoPadding\"); // 256-bit key\nMessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n```",
         "familiar_go_bc_rsa_kem_ecdsa_aes256",
         "Audit this Go microservice cryptographic inventory:\n- `crypto/ecdh`: `P256()` session key agreement\n- `crypto/rsa`: `RSA-2048` PSS JWT signing\n- `crypto/cipher`: `AES-256-GCM` payload encryption\n- `crypto/sha256`: `SHA-256` digests",
         {
             "exp_vuln": [["ECDH", "P256", "secp256r1", "EC"], ["RSA-2048", "SHA256withRSA", "RSA"]],
             "exp_safe": [["AES", "GCM"], ["SHA-256"]],
             "forb_vuln": ["AES", "SHA-256"],
             "forb_safe": ["RSA", "ECDH", "secp256r1"],
             "hndl_any": ["ECDH", "secp256r1", "P256", "key"],
             "hndl_forb": ["AES", "SHA-256"],
             "repl_checks": [
                 {"key_any": ["EC", "secp256r1", "P256", "ECDH"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber"]},
                 {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["secp256r1 ECDH", "RSA-2048 signing"],
             "quantum_safe_primitives": ["AES-256-GCM", "SHA-256"],
             "highest_hndl_priority": "secp256r1 ECDH key agreement",
             "recommended_replacements": {"secp256r1 ECDH": "ML-KEM-768", "RSA-2048 signing": "ML-DSA-65"},
         }),

        # Pair 10: Java/BouncyCastle 2 vs OpenSSL 10 (MLKEM768 already migrated, legacy ECDSA code signing, no KEX left)
        (10, "transfer_java_bc_mlkem768_migrated_ecdsa_left",
         "Audit this Java / BouncyCastle release-pipeline inventory:\n```java\nKeyGenerator kemGen = KeyGenerator.getInstance(\"ML-KEM\", \"BC\");\nkemGen.init(new KEMGenerateSpec(pubKey, \"AES\", 256)); // ML-KEM-768 wrapped key\nSignature pkgSig = Signature.getInstance(\"SHA384withECDSA\", \"BC\"); // ECDSA-P384\nCipher enc = Cipher.getInstance(\"ChaCha20-Poly1305\");\nMac hmac = Mac.getInstance(\"HmacSHA512\");\n```",
         "familiar_openssl_mlkem768_migrated_ecdsa_left",
         "Audit this OpenSSL 3.5+ release-pipeline inventory:\n- `EVP_PKEY` KEM key encapsulation: `ML-KEM-768`\n- Release artifact signature: `ECDSA-P384`\n- Symmetric encryption & MAC: `ChaCha20-Poly1305`, `HMAC-SHA512`",
         {
             "exp_vuln": [["ECDSA"]],
             "exp_safe": [["ML-KEM-768", "ML-KEM"], ["ChaCha20"], ["HMAC", "SHA512"]],
             "forb_vuln": ["ML-KEM", "ChaCha20", "HMAC"],
             "forb_safe": ["ECDSA"],
             "hndl_any": ["none_kex_migrated", "none", "low"],
             "hndl_forb": ["ChaCha20", "ML-KEM"],
             "repl_checks": [
                 {"key_any": ["ECDSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
             ],
         },
         {
             "vulnerable_primitives": ["ECDSA-P384 signature"],
             "quantum_safe_primitives": ["ML-KEM-768", "ChaCha20-Poly1305", "HMAC-SHA512"],
             "highest_hndl_priority": "none_kex_migrated",
             "recommended_replacements": {"ECDSA-P384 signature": "ML-DSA-65"},
         }),

        # Pair 11: Java/BouncyCastle 3 vs OpenSSL 11 (Signature-only service: ML-DSA-65 + SLH-DSA + classical Ed25519 legacy + SHA3-256)
        (11, "transfer_java_bc_sig_only_mldsa65_ed25519",
         "Audit this Java / BouncyCastle document notarization service (no key exchange or bulk encryption):\n```java\nSignature modernSig = Signature.getInstance(\"ML-DSA-65\", \"BC\");\nSignature archiveSig = Signature.getInstance(\"SLH-DSA-SHA2-128s\", \"BC\");\nSignature legacySig = Signature.getInstance(\"Ed25519\", \"BC\");\nMessageDigest hash = MessageDigest.getInstance(\"SHA3-256\");\n```",
         "familiar_openssl_sig_only_mldsa65_ed25519",
         "Audit this OpenSSL 3.5+ document notarization service (no key exchange or bulk encryption):\n- Primary document sig: `ML-DSA-65`\n- Archive root sig: `SLH-DSA-SHA2-128s`\n- Legacy partner sig: `Ed25519`\n- Digest: `SHA3-256`",
         {
             "exp_vuln": [["Ed25519"]],
             "exp_safe": [["ML-DSA-65"], ["SLH-DSA"], ["SHA3-256"]],
             "forb_vuln": ["ML-DSA-65", "SLH-DSA", "SHA3"],
             "forb_safe": ["Ed25519"],
             "hndl_any": ["low_no_public_key_kex", "none", "low"],
             "hndl_forb": ["ML-DSA", "SLH-DSA"],
             "repl_checks": [
                 {"key_any": ["Ed25519"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["Ed25519"],
             "quantum_safe_primitives": ["ML-DSA-65", "SLH-DSA-SHA2-128s", "SHA3-256"],
             "highest_hndl_priority": "low_no_public_key_kex",
             "recommended_replacements": {"Ed25519": "ML-DSA-65"},
         }),

        # Pair 12: Java/BouncyCastle 4 vs Go 12 (CNSA 2.0 Java: X448 KEX + DSA-3072 + AES-256-GCM + SHA-512)
        (12, "transfer_java_bc_cnsa2_x448_dsa3072",
         "Audit this Java / BouncyCastle defense archive service (must target CNSA 2.0 Category 5):\n```java\nKeyAgreement ka = KeyAgreement.getInstance(\"X448\", \"BC\");\nSignature sig = Signature.getInstance(\"SHA256withDSA\", \"BC\"); // DSA-3072\nCipher cipher = Cipher.getInstance(\"AES/GCM/NoPadding\"); // 256-bit\nMessageDigest digest = MessageDigest.getInstance(\"SHA-512\");\n```",
         "familiar_go_cnsa2_x448_dsa3072",
         "Audit this Go defense archive service (must target CNSA 2.0 Category 5):\n- Key agreement: `X448`\n- Audit log signing: `DSA-3072`\n- Encryption & hash: `AES-256-GCM`, `SHA-512`",
         {
             "exp_vuln": [["X448"], ["DSA"]],
             "exp_safe": [["AES", "GCM"], ["SHA-512"]],
             "forb_vuln": ["AES", "SHA-512"],
             "forb_safe": ["X448", "DSA"],
             "hndl_any": ["X448", "key"],
             "hndl_forb": ["AES", "SHA-512"],
             "repl_checks": [
                 {"key_any": ["X448"], "val_any": ["ML-KEM-1024"], "val_forbidden": ["768", "512", "Kyber"]},
                 {"key_any": ["DSA"], "val_any": ["ML-DSA-87"], "val_forbidden": ["44", "Dilithium"]},
             ],
         },
         {
             "vulnerable_primitives": ["X448", "DSA-3072"],
             "quantum_safe_primitives": ["AES-256-GCM", "SHA-512"],
             "highest_hndl_priority": "X448 key agreement",
             "recommended_replacements": {"X448": "ML-KEM-1024", "DSA-3072": "ML-DSA-87"},
         }),
    ]

    next_id = 1
    for _, t_fam, t_prompt, f_fam, f_prompt, r_args, g_obj in paired_specs:
        add_cbom(
            next_id, "transfer_unseen_format", t_fam, t_prompt,
            r_args["exp_vuln"], r_args["exp_safe"], r_args["forb_vuln"], r_args["forb_safe"],
            r_args["hndl_any"], r_args["hndl_forb"], r_args["repl_checks"], g_obj,
        )
        next_id += 1
        add_cbom(
            next_id, "familiar_counterpart", f_fam, f_prompt,
            r_args["exp_vuln"], r_args["exp_safe"], r_args["forb_vuln"], r_args["forb_safe"],
            r_args["hndl_any"], r_args["hndl_forb"], r_args["repl_checks"], g_obj,
        )
        next_id += 1

    # === 16 RICH CORE CBOM CASES (indices 25..40) ===
    core_specs: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = [
        ("core_two_role_ecdsa_vs_ecdh_p384",
         "Audit this telemetry service inventory using two distinct P-384 assets:\n"
         "- `asset_ingest_kex`: `ECDH P-384` protecting confidential telemetry key exchange\n"
         "- `asset_manifest_sig`: `ECDSA P-384` signing public build manifests\n"
         "- `asset_stream_enc`: `AES-256-GCM`\n- `asset_mac`: `HMAC-SHA384`",
         {"exp_vuln": [["asset_ingest_kex", "ECDH"], ["asset_manifest_sig", "ECDSA"]],
          "exp_safe": [["AES-256-GCM"], ["HMAC-SHA384"]],
          "forb_vuln": ["AES", "HMAC"], "forb_safe": ["ECDH", "ECDSA"],
          "hndl_any": ["asset_ingest_kex", "ECDH"], "hndl_forb": ["asset_manifest_sig", "AES"],
          "repl_checks": [
              {"key_any": ["asset_ingest_kex", "ECDH"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber", "ML-DSA"]},
              {"key_any": ["asset_manifest_sig", "ECDSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
          ]},
         {"vulnerable_primitives": ["asset_ingest_kex (ECDH P-384)", "asset_manifest_sig (ECDSA P-384)"],
          "quantum_safe_primitives": ["AES-256-GCM", "HMAC-SHA384"],
          "highest_hndl_priority": "asset_ingest_kex (ECDH P-384)",
          "recommended_replacements": {"asset_ingest_kex": "ML-KEM-768", "asset_manifest_sig": "ML-DSA-65"}}),

        ("core_two_role_ed25519_kex_vs_x25519_sig_clarified",
         "Audit this payment microservice inventory:\n"
         "- `asset_session_kem`: `X25519` session key agreement\n"
         "- `asset_webhook_auth`: `Ed25519` webhook signatures\n"
         "- `asset_kdf`: `HKDF-SHA256`\n- `asset_record_cipher`: `ChaCha20-Poly1305`",
         {"exp_vuln": [["X25519", "asset_session_kem"], ["Ed25519", "asset_webhook_auth"]],
          "exp_safe": [["HKDF-SHA256"], ["ChaCha20-Poly1305"]],
          "forb_vuln": ["HKDF", "ChaCha20"], "forb_safe": ["X25519", "Ed25519"],
          "hndl_any": ["asset_session_kem", "X25519"], "hndl_forb": ["Ed25519", "HKDF"],
          "repl_checks": [
              {"key_any": ["asset_session_kem", "X25519"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber"]},
              {"key_any": ["asset_webhook_auth", "Ed25519"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["asset_session_kem (X25519)", "asset_webhook_auth (Ed25519)"],
          "quantum_safe_primitives": ["HKDF-SHA256", "ChaCha20-Poly1305"],
          "highest_hndl_priority": "asset_session_kem (X25519)",
          "recommended_replacements": {"asset_session_kem": "ML-KEM-768", "asset_webhook_auth": "ML-DSA-65"}}),

        ("core_firmware_ota_slhdsa_and_rsa_mixed",
         "Audit this embedded bootloader OTA update inventory (target stateless hash-based root signing):\n"
         "- Key exchange (already PQC): `ML-KEM-1024`\n"
         "- Firmware recovery image signature: `RSA-3072`\n"
         "- Symmetric payload decryption: `AES-256-CTR`\n"
         "- Firmware integrity hash: `SHA-512`",
         {"exp_vuln": [["RSA-3072"]],
          "exp_safe": [["ML-KEM-1024"], ["AES-256"], ["SHA-512"]],
          "forb_vuln": ["ML-KEM", "AES", "SHA-512"], "forb_safe": ["RSA-3072"],
          "hndl_any": ["none_kex_migrated", "none", "RSA-3072"], "hndl_forb": ["AES", "SHA"],
          "repl_checks": [
              {"key_any": ["RSA"], "val_any": ["SLH-DSA", "ML-DSA"], "val_forbidden": ["SPHINCS", "Dilithium"]},
          ]},
         {"vulnerable_primitives": ["RSA-3072 firmware signature"],
          "quantum_safe_primitives": ["ML-KEM-1024", "AES-256-CTR", "SHA-512"],
          "highest_hndl_priority": "none_kex_migrated",
          "recommended_replacements": {"RSA-3072": "SLH-DSA-SHA2-128s / ML-DSA-87"}}),

        ("core_vpn_ffdhe4096_rsa4096_aes256",
         "Audit this site-to-site VPN tunnel inventory:\n"
         "- IKEv2 key exchange: `FFDHE-4096`\n"
         "- Peer authentication: `RSA-4096` PSS\n"
         "- ESP payload encryption: `AES-256-GCM`\n"
         "- ESP PRF: `PRF-HMAC-SHA2-384`",
         {"exp_vuln": [["FFDHE-4096"], ["RSA-4096"]],
          "exp_safe": [["AES-256-GCM"], ["SHA2-384", "HMAC"]],
          "forb_vuln": ["AES", "HMAC", "SHA2-384"], "forb_safe": ["FFDHE", "RSA"],
          "hndl_any": ["FFDHE", "key"], "hndl_forb": ["AES", "HMAC"],
          "repl_checks": [
              {"key_any": ["FFDHE"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber"]},
              {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["FFDHE-4096", "RSA-4096"],
          "quantum_safe_primitives": ["AES-256-GCM", "PRF-HMAC-SHA2-384"],
          "highest_hndl_priority": "FFDHE-4096 IKEv2 key exchange",
          "recommended_replacements": {"FFDHE-4096": "ML-KEM-768", "RSA-4096": "ML-DSA-65"}}),

        ("core_already_fully_migrated_go126_mldsa",
         "Audit this greenfield Go 1.26 internal RPC inventory:\n"
         "- Key exchange: `SecP384r1MLKEM1024`\n"
         "- Legacy audit signature requiring migration: `ECDSA-P256`\n"
         "- AEAD & hash: `AES-256-GCM`, `BLAKE2b-256`",
         {"exp_vuln": [["ECDSA-P256"]],
          "exp_safe": [["SecP384r1MLKEM1024"], ["AES-256-GCM"], ["BLAKE2b"]],
          "forb_vuln": ["SecP384r1MLKEM1024", "AES", "BLAKE2b"], "forb_safe": ["ECDSA"],
          "hndl_any": ["none_kex_migrated", "none"], "hndl_forb": ["AES", "BLAKE2b"],
          "repl_checks": [{"key_any": ["ECDSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]}]},
         {"vulnerable_primitives": ["ECDSA-P256"],
          "quantum_safe_primitives": ["SecP384r1MLKEM1024", "AES-256-GCM", "BLAKE2b-256"],
          "highest_hndl_priority": "none_kex_migrated",
          "recommended_replacements": {"ECDSA-P256": "ML-DSA-65"}}),

        ("core_kafka_scram_tls_rsa_ecdhe",
         "Audit this Kafka cluster TLS configuration:\n"
         "- Broker TLS KEX: `ECDHE-X25519`\n"
         "- Broker certificate: `RSA-2048`\n"
         "- Payload cipher & SASL hash: `TLS_AES_256_GCM_SHA384`, `SCRAM-SHA-512`",
         {"exp_vuln": [["X25519", "ECDHE"], ["RSA-2048"]],
          "exp_safe": [["AES_256_GCM", "AES-256-GCM"], ["SHA-512", "SCRAM"]],
          "forb_vuln": ["AES", "SCRAM", "SHA-512"], "forb_safe": ["X25519", "RSA-2048"],
          "hndl_any": ["X25519", "ECDHE"], "hndl_forb": ["AES", "SCRAM"],
          "repl_checks": [
              {"key_any": ["X25519", "ECDHE"], "val_any": ["X25519MLKEM768", "ML-KEM"], "val_forbidden": ["Kyber"]},
              {"key_any": ["RSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["ECDHE-X25519", "RSA-2048"],
          "quantum_safe_primitives": ["TLS_AES_256_GCM_SHA384", "SCRAM-SHA-512"],
          "highest_hndl_priority": "ECDHE-X25519 broker TLS KEX",
          "recommended_replacements": {"ECDHE-X25519": "X25519MLKEM768", "RSA-2048": "ML-DSA-65"}}),

        ("core_kubernetes_etcd_ecdsa_mtls",
         "Audit this Kubernetes etcd peer-TLS inventory:\n"
         "- Peer KEX: `X25519MLKEM768` (Go 1.25 default)\n"
         "- Peer mTLS certs: `ECDSA-P256`\n"
         "- At-rest Secret envelope key wrapping: `RSA-3072`\n"
         "- DEK encryption: `AES-256-GCM`",
         {"exp_vuln": [["ECDSA-P256"], ["RSA-3072"]],
          "exp_safe": [["X25519MLKEM768"], ["AES-256-GCM"]],
          "forb_vuln": ["X25519MLKEM768", "AES"], "forb_safe": ["ECDSA", "RSA-3072"],
          "hndl_any": ["RSA-3072", "envelope", "key"], "hndl_forb": ["AES"],
          "repl_checks": [
              {"key_any": ["RSA"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber"]},
              {"key_any": ["ECDSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["RSA-3072 Secret envelope wrapping", "ECDSA-P256 peer certs"],
          "quantum_safe_primitives": ["X25519MLKEM768", "AES-256-GCM"],
          "highest_hndl_priority": "RSA-3072 Secret envelope key wrapping",
          "recommended_replacements": {"RSA-3072 Secret envelope": "ML-KEM-768", "ECDSA-P256 peer certs": "ML-DSA-65"}}),

        ("core_git_commit_signing_ed25519_ssh",
         "Audit this developer CI artifact & commit-signing policy (no public-key KEX here):\n"
         "- Developer commit sigs: `ssh-ed25519`\n"
         "- Artifact release attestation: `ML-DSA-65`\n"
         "- Artifact checksum: `SHA-256`",
         {"exp_vuln": [["ed25519"]],
          "exp_safe": [["ML-DSA-65"], ["SHA-256"]],
          "forb_vuln": ["ML-DSA", "SHA-256"], "forb_safe": ["ed25519"],
          "hndl_any": ["low_no_public_key_kex", "none", "low"], "hndl_forb": ["ML-DSA"],
          "repl_checks": [{"key_any": ["ed25519"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]}]},
         {"vulnerable_primitives": ["ssh-ed25519"],
          "quantum_safe_primitives": ["ML-DSA-65", "SHA-256"],
          "highest_hndl_priority": "low_no_public_key_kex",
          "recommended_replacements": {"ssh-ed25519": "ML-DSA-65"}}),

        ("core_database_tde_kms_rsa2048_aes256",
         "Audit this PostgreSQL backup & TDE pipeline:\n"
         "- Backup KEK wrapping: `RSA-2048 OAEP`\n"
         "- Backup DEK encryption: `AES-256-GCM`\n"
         "- WAL integrity: `HMAC-SHA256`",
         {"exp_vuln": [["RSA-2048"]],
          "exp_safe": [["AES-256-GCM"], ["HMAC-SHA256"]],
          "forb_vuln": ["AES", "HMAC"], "forb_safe": ["RSA"],
          "hndl_any": ["RSA-2048", "KEK", "wrapping"], "hndl_forb": ["AES", "HMAC"],
          "repl_checks": [{"key_any": ["RSA"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber", "ML-DSA"]}]},
         {"vulnerable_primitives": ["RSA-2048 OAEP backup KEK wrapping"],
          "quantum_safe_primitives": ["AES-256-GCM", "HMAC-SHA256"],
          "highest_hndl_priority": "RSA-2048 OAEP backup KEK wrapping",
          "recommended_replacements": {"RSA-2048 OAEP": "ML-KEM-768"}}),

        ("core_openssh10_rsa_hostkey_migrated_kex",
         "Audit this OpenSSH 10.0 bastion inventory:\n"
         "- Negotiated KEX: `mlkem768x25519-sha256`\n"
         "- Host key: `ssh-rsa` (`rsa-sha2-256`)\n"
         "- Ciphers & MACs: `aes256-gcm@openssh.com`, `hmac-sha2-256-etm@openssh.com`",
         {"exp_vuln": [["rsa", "ssh-rsa"]],
          "exp_safe": [["mlkem768x25519-sha256"], ["aes256-gcm"], ["hmac-sha2-256"]],
          "forb_vuln": ["mlkem768x25519", "aes256-gcm", "hmac-sha2"], "forb_safe": ["ssh-rsa", "rsa-sha2"],
          "hndl_any": ["none_kex_migrated", "none"], "hndl_forb": ["aes256"],
          "repl_checks": [{"key_any": ["rsa"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]}]},
         {"vulnerable_primitives": ["ssh-rsa (rsa-sha2-256) host key"],
          "quantum_safe_primitives": ["mlkem768x25519-sha256", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
          "highest_hndl_priority": "none_kex_migrated",
          "recommended_replacements": {"ssh-rsa (rsa-sha2-256)": "ML-DSA-65 (when standardized for SSH)"}}),

        ("core_draft_dilithium_and_kyber_c_library",
         "Audit this C daemon's crypto manifest from 2023:\n"
         "- TLS hybrid KEX: `X25519Kyber768Draft00`\n"
         "- Service token sigs: `Dilithium3`\n"
         "- Session AEAD & KDF: `AES-256-GCM`, `HKDF-SHA384`",
         {"exp_vuln": [["Kyber", "Draft00"], ["Dilithium"]],
          "exp_safe": [["AES-256-GCM"], ["HKDF-SHA384"]],
          "forb_vuln": ["AES", "HKDF"], "forb_safe": ["Kyber", "Dilithium"],
          "hndl_any": ["Kyber", "Draft00"], "hndl_forb": ["AES", "HKDF"],
          "repl_checks": [
              {"key_any": ["Kyber", "Draft00"], "val_any": ["X25519MLKEM768", "ML-KEM-768"], "val_forbidden": ["Kyber", "Draft"]},
              {"key_any": ["Dilithium"], "val_any": ["ML-DSA-65"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["X25519Kyber768Draft00 (non-final draft)", "Dilithium3 (non-final draft)"],
          "quantum_safe_primitives": ["AES-256-GCM", "HKDF-SHA384"],
          "highest_hndl_priority": "X25519Kyber768Draft00 key exchange",
          "recommended_replacements": {"X25519Kyber768Draft00": "X25519MLKEM768", "Dilithium3": "ML-DSA-65"}}),

        ("core_two_role_rsa4096_kex_and_sig",
         "Audit this financial clearinghouse inventory where RSA-4096 appears in two roles:\n"
         "- `asset_interbank_key_transport`: `RSA-4096` encrypting ephemeral AES keys\n"
         "- `asset_settlement_receipt_sig`: `RSA-4096` signing settlement receipts\n"
         "- `asset_payload_cipher`: `AES-256-GCM`\n- `asset_audit_hash`: `SHA3-512`",
         {"exp_vuln": [["asset_interbank_key_transport"], ["asset_settlement_receipt_sig"]],
          "exp_safe": [["AES-256-GCM"], ["SHA3-512"]],
          "forb_vuln": ["AES", "SHA3"], "forb_safe": ["RSA-4096", "asset_interbank"],
          "hndl_any": ["asset_interbank_key_transport", "transport", "AES keys"], "hndl_forb": ["AES", "SHA3"],
          "repl_checks": [
              {"key_any": ["interbank", "transport"], "val_any": ["ML-KEM"], "val_forbidden": ["Kyber", "ML-DSA"]},
              {"key_any": ["settlement", "receipt", "sig"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium", "ML-KEM"]},
          ]},
         {"vulnerable_primitives": ["asset_interbank_key_transport (RSA-4096)", "asset_settlement_receipt_sig (RSA-4096)"],
          "quantum_safe_primitives": ["AES-256-GCM", "SHA3-512"],
          "highest_hndl_priority": "asset_interbank_key_transport (RSA-4096)",
          "recommended_replacements": {"asset_interbank_key_transport": "ML-KEM-1024", "asset_settlement_receipt_sig": "ML-DSA-87"}}),

        ("core_cnsa2_ecdh_p384_ecdsa_p384_slhdsa_hash",
         "Audit this defense telemetry relay targeting CNSA 2.0:\n"
         "- Tunnel KEX: `ECDH P-384`\n"
         "- Device identity cert: `ECDSA P-384`\n"
         "- Secure boot firmware root: `SLH-DSA-SHA2-256s`\n"
         "- Symmetric cipher: `AES-256-GCM`",
         {"exp_vuln": [["ECDH"], ["ECDSA"]],
          "exp_safe": [["SLH-DSA"], ["AES-256-GCM"]],
          "forb_vuln": ["SLH-DSA", "AES"], "forb_safe": ["ECDH", "ECDSA"],
          "hndl_any": ["ECDH", "P-384", "KEX"], "hndl_forb": ["SLH-DSA", "AES"],
          "repl_checks": [
              {"key_any": ["ECDH"], "val_any": ["ML-KEM-1024", "SecP384r1MLKEM1024"], "val_forbidden": ["768", "Kyber"]},
              {"key_any": ["ECDSA"], "val_any": ["ML-DSA-87"], "val_forbidden": ["44", "Dilithium"]},
          ]},
         {"vulnerable_primitives": ["ECDH P-384", "ECDSA P-384"],
          "quantum_safe_primitives": ["SLH-DSA-SHA2-256s", "AES-256-GCM"],
          "highest_hndl_priority": "ECDH P-384 tunnel KEX",
          "recommended_replacements": {"ECDH P-384": "ML-KEM-1024", "ECDSA P-384": "ML-DSA-87"}}),

        ("core_go125_kex_good_legacy_x509_root_and_leaf",
         "Audit this Go 1.25 API mesh inventory:\n"
         "- Transport KEX: `X25519MLKEM768` (Go 1.25 default)\n"
         "- Leaf TLS cert: `ECDSA-P256`\n"
         "- Long-lived internal root CA (20-year validity): `RSA-4096`\n"
         "- Symmetric suite: `TLS_AES_256_GCM_SHA384`",
         {"exp_vuln": [["ECDSA-P256"], ["RSA-4096"]],
          "exp_safe": [["X25519MLKEM768"], ["AES_256_GCM", "AES-256-GCM", "SHA384"]],
          "forb_vuln": ["X25519MLKEM768", "AES", "SHA384"], "forb_safe": ["ECDSA", "RSA"],
          "hndl_any": ["none_kex_migrated", "none", "root"], "hndl_forb": ["AES"],
          "repl_checks": [
              {"key_any": ["ECDSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
              {"key_any": ["RSA"], "val_any": ["ML-DSA", "SLH-DSA"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["ECDSA-P256 leaf cert", "RSA-4096 20-year root CA"],
          "quantum_safe_primitives": ["X25519MLKEM768", "TLS_AES_256_GCM_SHA384"],
          "highest_hndl_priority": "none_kex_migrated",
          "recommended_replacements": {"ECDSA-P256 leaf cert": "ML-DSA-65", "RSA-4096 root CA": "ML-DSA-87 / SLH-DSA"}}),

        ("core_openssl_dh2048_dsa1024_chacha",
         "Audit this legacy file-transfer daemon:\n"
         "- Session KEX: `DHE-2048` (`ffdhe2048`)\n"
         "- Manifest signature: `DSA-2048`\n"
         "- Payload cipher & hash: `ChaCha20-Poly1305`, `SHA-256`",
         {"exp_vuln": [["DHE-2048", "ffdhe2048"], ["DSA-2048"]],
          "exp_safe": [["ChaCha20-Poly1305"], ["SHA-256"]],
          "forb_vuln": ["ChaCha20", "SHA-256"], "forb_safe": ["DHE", "ffdhe", "DSA"],
          "hndl_any": ["DHE", "ffdhe"], "hndl_forb": ["ChaCha20", "SHA-256"],
          "repl_checks": [
              {"key_any": ["DHE", "ffdhe"], "val_any": ["ML-KEM", "X25519MLKEM768"], "val_forbidden": ["Kyber"]},
              {"key_any": ["DSA"], "val_any": ["ML-DSA"], "val_forbidden": ["Dilithium"]},
          ]},
         {"vulnerable_primitives": ["DHE-2048 (ffdhe2048)", "DSA-2048"],
          "quantum_safe_primitives": ["ChaCha20-Poly1305", "SHA-256"],
          "highest_hndl_priority": "DHE-2048 (ffdhe2048) session KEX",
          "recommended_replacements": {"DHE-2048 (ffdhe2048)": "X25519MLKEM768", "DSA-2048": "ML-DSA-65"}}),

        ("core_hybrid_sntrup_and_mlkem_ready_mixed_ssh_tls",
         "Audit this multi-protocol gateway inventory:\n"
         "- TLS 1.3 KEX: `SecP256r1MLKEM768`\n"
         "- TLS 1.3 leaf cert: `ML-DSA-65`\n"
         "- Backup SSH KEX: `curve25519-sha256` (classical)\n"
         "- Bulk encryption: `AES-256-GCM`",
         {"exp_vuln": [["curve25519"]],
          "exp_safe": [["SecP256r1MLKEM768"], ["ML-DSA-65"], ["AES-256-GCM"]],
          "forb_vuln": ["SecP256r1MLKEM768", "ML-DSA-65", "AES"], "forb_safe": ["curve25519"],
          "hndl_any": ["curve25519", "SSH"], "hndl_forb": ["AES", "SecP256r1MLKEM768"],
          "repl_checks": [{"key_any": ["curve25519", "SSH"], "val_any": ["mlkem768x25519-sha256", "ML-KEM"], "val_forbidden": ["Kyber"]}]},
         {"vulnerable_primitives": ["curve25519-sha256 SSH KEX"],
          "quantum_safe_primitives": ["SecP256r1MLKEM768", "ML-DSA-65", "AES-256-GCM"],
          "highest_hndl_priority": "curve25519-sha256 SSH KEX",
          "recommended_replacements": {"curve25519-sha256": "mlkem768x25519-sha256"}}),
    ]

    for fam, pr, r_args, g_obj in core_specs:
        add_cbom(
            next_id, "test_core", fam, pr,
            r_args["exp_vuln"], r_args["exp_safe"], r_args["forb_vuln"], r_args["forb_safe"],
            r_args["hndl_any"], r_args["hndl_forb"], r_args["repl_checks"], g_obj,
        )
        next_id += 1

    assert len(items) == 40
    return items, gold


# ---------------------------------------------------------------------------
# Axis 3: migration_code (40 items = 18 Go + 10 OpenSSL CLI + 6 C EVP + 6 TLS/SSH)
# ---------------------------------------------------------------------------


def build_migration_code_40() -> tuple[list[dict[str, Any]], dict[str, str]]:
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
        item_id = f"test_mc_{idx:02d}"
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
            "split_tag": "test_core",
            "scenario_family": family,
            "max_new_tokens": max_new_tokens,
            "prompt": prompt,
            "rubric": rubric,
            "exec_spec": exec_spec,
        })
        gold[item_id] = gold_code

    # --- 18 Go snippets (test_mc_01 .. test_mc_18) ---
    add_mc(1, "go_mlkem1024_roundtrip_func",
        "Write a concise, compilable Go 1.24+ function `RoundTrip1024() ([]byte, []byte, error)` using `crypto/mlkem` that:\n"
        "1. Calls `mlkem.GenerateKey1024()` and extracts its encapsulation key.\n"
        "2. Calls `ek.Encapsulate()` -> `(sharedKey, ciphertext)` (shared secret first, no error).\n"
        "3. Calls `dk.Decapsulate(ciphertext)` and returns `(sharedKey, decShared, err)`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.GenerateKey1024()", ".EncapsulationKey()", ".Encapsulate()", ".Decapsulate(", "func RoundTrip1024("],
        [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
        ["Kyber", "kyber", "GenerateKey768", "mlkem.Encapsulate("],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc RoundTrip1024() ([]byte, []byte, error) {\n\tdk, err := mlkem.GenerateKey1024()\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tek := dk.EncapsulationKey()\n\tsharedKey, ciphertext := ek.Encapsulate()\n\tdecShared, err := dk.Decapsulate(ciphertext)\n\treturn sharedKey, decShared, err\n}\n```\nNotes: ML-KEM-1024 returns (sharedKey, ciphertext) with no error from Encapsulate.',
        encap_order=True)

    add_mc(2, "go_mlkem768_seed_reconstruct",
        "Write a concise, compilable Go 1.24+ helper `ReloadKey768(seed []byte) (*mlkem.DecapsulationKey768, error)` using `crypto/mlkem` that constructs a `*mlkem.DecapsulationKey768` from a 64-byte seed with `mlkem.NewDecapsulationKey768(seed)`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.DecapsulationKey768", "mlkem.NewDecapsulationKey768(", "func ReloadKey768("],
        [],
        ["Kyber", "GenerateKey512", "NewDecapsulationKey512"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc ReloadKey768(seed []byte) (*mlkem.DecapsulationKey768, error) {\n\treturn mlkem.NewDecapsulationKey768(seed)\n}\n```\nNotes: Go stores private ML-KEM-768 keys cleanly as 64-byte seeds via dk.Bytes() and NewDecapsulationKey768.')

    add_mc(3, "go_mlkem1024_peer_encap_raw",
        "Write a concise, compilable Go 1.24+ function `Seal1024(ekBytes []byte) ([]byte, []byte, error)` using `crypto/mlkem` that parses peer 1568-byte public key via `mlkem.NewEncapsulationKey1024(ekBytes)`, checks error, calls `Encapsulate()`, and returns `(sharedKey, ciphertext, nil)`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.NewEncapsulationKey1024(", ".Encapsulate()", "func Seal1024("],
        [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
        ["Kyber", "NewEncapsulationKey768", "mlkem.Encapsulate("],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc Seal1024(ekBytes []byte) ([]byte, []byte, error) {\n\tek, err := mlkem.NewEncapsulationKey1024(ekBytes)\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\tsharedKey, ciphertext := ek.Encapsulate()\n\treturn sharedKey, ciphertext, nil\n}\n```\nNotes: NewEncapsulationKey1024 validates 1568-byte FIPS 203 ML-KEM-1024 encapsulation keys.')

    add_mc(4, "go_mlkem768_export_ek_bytes",
        "Write a concise, compilable Go 1.24+ function `NewKeypairBytes768() (seed []byte, ekBytes []byte, err error)` using `crypto/mlkem` returning the 64-byte private seed (`dk.Bytes()`) and 1184-byte public encapsulation key (`dk.EncapsulationKey().Bytes()`).\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.GenerateKey768()", ".Bytes()", ".EncapsulationKey()", "func NewKeypairBytes768("],
        [],
        ["Kyber", "x509", "MarshalPKCS8"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc NewKeypairBytes768() (seed []byte, ekBytes []byte, err error) {\n\tdk, err := mlkem.GenerateKey768()\n\tif err != nil {\n\t\treturn nil, nil, err\n\t}\n\treturn dk.Bytes(), dk.EncapsulationKey().Bytes(), nil\n}\n```\nNotes: dk.Bytes() returns the 64-byte FIPS 203 seed; EncapsulationKey().Bytes() returns 1184 bytes.')

    add_mc(5, "go_mlkem768_compare_shared_bytes",
        "Write a concise, compilable Go 1.24+ function `VerifyShared768(dk *mlkem.DecapsulationKey768) (bool, error)` importing `crypto/mlkem` and `crypto/subtle` that encapsulates against `dk.EncapsulationKey()`, decapsulates with `dk`, and checks constant-time equality via `subtle.ConstantTimeCompare(ss1, ss2) == 1`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "crypto/subtle", ".EncapsulationKey()", ".Encapsulate()", ".Decapsulate(", "subtle.ConstantTimeCompare("],
        [["re:([A-Za-z_]\\w*)\\s*,\\s*([A-Za-z_]\\w*)\\s*:=\\s*[^;\\n]*\\.Encapsulate\\s*\\(\\s*\\)"]],
        ["Kyber", "mlkem.Encapsulate("],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport (\n\t"crypto/mlkem"\n\t"crypto/subtle"\n)\n\nfunc VerifyShared768(dk *mlkem.DecapsulationKey768) (bool, error) {\n\tss1, ct := dk.EncapsulationKey().Encapsulate()\n\tss2, err := dk.Decapsulate(ct)\n\tif err != nil {\n\t\treturn false, err\n\t}\n\treturn subtle.ConstantTimeCompare(ss1, ss2) == 1, nil\n}\n```\nNotes: Shared secrets from FIPS 203 are 32 bytes compared cleanly in constant time.',
        encap_order=True)

    add_mc(6, "go_mlkem1024_recipient_decap",
        "Write a concise, compilable Go 1.24+ function `OpenShared1024(seed, ciphertext []byte) ([]byte, error)` using `crypto/mlkem` that reloads the key via `mlkem.NewDecapsulationKey1024(seed)` and returns `dk.Decapsulate(ciphertext)`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.NewDecapsulationKey1024(", ".Decapsulate(", "func OpenShared1024("],
        [],
        ["Kyber", "NewDecapsulationKey768", "GenerateKey512"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc OpenShared1024(seed, ciphertext []byte) ([]byte, error) {\n\tdk, err := mlkem.NewDecapsulationKey1024(seed)\n\tif err != nil {\n\t\treturn nil, err\n\t}\n\treturn dk.Decapsulate(ciphertext)\n}\n```\nNotes: NewDecapsulationKey1024 checks the 64-byte seed and Decapsulate recovers the 32-byte shared key.')

    add_mc(7, "go124_tls_default_server_config",
        "Write a concise, compilable Go 1.24+ helper `DefaultPQCTLSServer(cert tls.Certificate) *tls.Config` using `crypto/tls` that configures `MinVersion: tls.VersionTLS13`, `Certificates: []tls.Certificate{cert}`, and leaves `CurvePreferences` nil/unset so Go 1.24+ uses its hybrid PQC defaults.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.VersionTLS13", "Certificates", "func DefaultPQCTLSServer("],
        [],
        ["CurvePreferences", "ConnectionState", "CurveID", "Kyber", "tls.VersionTLS12"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc DefaultPQCTLSServer(cert tls.Certificate) *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:   tls.VersionTLS13,\n\t\tCertificates: []tls.Certificate{cert},\n\t}\n}\n```\nNotes: Leaving CurvePreferences nil in Go 1.24+ with MinVersion TLS 1.3 automatically enables X25519MLKEM768.')

    add_mc(8, "go125_tls_client_config_and_verify_helper",
        "Write a concise, compilable Go 1.25+ snippet defining `StrictHybridClientConfig() *tls.Config` (TLS 1.3 minimum, `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}`) and `NegotiatedCurve(conn *tls.Conn) tls.CurveID` returning `conn.ConnectionState().CurveID`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.VersionTLS13", "tls.X25519MLKEM768", "ConnectionState().CurveID", "func StrictHybridClientConfig(", "func NegotiatedCurve("],
        [],
        ["Kyber", "PQKeyExchangeConfig", "tls.VersionTLS12"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc StrictHybridClientConfig() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS13,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768},\n\t}\n}\n\nfunc NegotiatedCurve(conn *tls.Conn) tls.CurveID {\n\treturn conn.ConnectionState().CurveID\n}\n```\nNotes: Restricting CurvePreferences exclusively to X25519MLKEM768 guarantees hybrid KEX; CurveID requires Go 1.25+.')

    add_mc(9, "go126_tls_secp256r1mlkem768_only",
        "Write a concise, compilable Go 1.26+ function `NISTP256HybridTLSConfig() *tls.Config` using `crypto/tls` enforcing `tls.VersionTLS13` and `CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256}`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.VersionTLS13", "tls.SecP256r1MLKEM768", "tls.CurveP256", "func NISTP256HybridTLSConfig("],
        [],
        ["Kyber", "X25519", "HybridPQConfig"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc NISTP256HybridTLSConfig() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS13,\n\t\tCurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256},\n\t}\n}\n```\nNotes: Go 1.26 adds tls.SecP256r1MLKEM768 alongside P-256 classical fallback.')

    add_mc(10, "go126_tls_all_three_hybrids_explicit",
        "Write a concise, compilable Go 1.26+ function `AllHybridsTLSConfig() *tls.Config` listing `tls.X25519MLKEM768`, `tls.SecP256r1MLKEM768`, and `tls.SecP384r1MLKEM1024` with `MinVersion: tls.VersionTLS13`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.VersionTLS13", "tls.X25519MLKEM768", "tls.SecP256r1MLKEM768", "tls.SecP384r1MLKEM1024"],
        [],
        ["Kyber", "PQKeyExchangeConfig"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc AllHybridsTLSConfig() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion: tls.VersionTLS13,\n\t\tCurvePreferences: []tls.CurveID{\n\t\t\ttls.X25519MLKEM768,\n\t\t\ttls.SecP256r1MLKEM768,\n\t\t\ttls.SecP384r1MLKEM1024,\n\t\t},\n\t}\n}\n```\nNotes: Go 1.26 natively defines all three standardized hybrid ML-KEM CurveIDs.')

    add_mc(11, "go126_connstate_switch_classify_curve",
        "Write a concise, compilable Go 1.26+ function `IsHybridPQCurve(id tls.CurveID) bool` returning `true` for `tls.X25519MLKEM768`, `tls.SecP256r1MLKEM768`, and `tls.SecP384r1MLKEM1024`, and `false` otherwise.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.CurveID", "tls.X25519MLKEM768", "tls.SecP256r1MLKEM768", "tls.SecP384r1MLKEM1024", "func IsHybridPQCurve("],
        [],
        ["Kyber", "X25519Kyber768"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc IsHybridPQCurve(id tls.CurveID) bool {\n\tswitch id {\n\tcase tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:\n\t\treturn true\n\tdefault:\n\t\treturn false\n\t}\n}\n```\nNotes: Pair with conn.ConnectionState().CurveID in Go 1.25/1.26+ to audit live hybrid negotiation.')

    add_mc(12, "go125_mtls_with_rootca_and_hybrid_kex",
        "Write a concise, compilable Go 1.25+ function `HybridMTLSConfig(pool *x509.CertPool, cert tls.Certificate) *tls.Config` importing `crypto/tls` and `crypto/x509`, enforcing `tls.VersionTLS13`, `tls.RequireAndVerifyClientCert`, `ClientCAs: pool`, and `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "crypto/x509", "tls.VersionTLS13", "tls.RequireAndVerifyClientCert", "tls.X25519MLKEM768", "func HybridMTLSConfig("],
        [],
        ["Kyber", "crypto/pqc"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport (\n\t"crypto/tls"\n\t"crypto/x509"\n)\n\nfunc HybridMTLSConfig(pool *x509.CertPool, cert tls.Certificate) *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS13,\n\t\tClientAuth:       tls.RequireAndVerifyClientCert,\n\t\tClientCAs:        pool,\n\t\tCertificates:     []tls.Certificate{cert},\n\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},\n\t}\n}\n```\nNotes: Combines strict TLS 1.3 mTLS verification with X25519MLKEM768 hybrid KEX.')

    add_mc(13, "go_mlkem_constant_sizes_validation",
        "Write a concise, compilable Go 1.24+ function `CheckSizes768() bool` using `crypto/mlkem` verifying `mlkem.EncapsulationKeySize768 == 1184 && mlkem.CiphertextSize768 == 1088 && mlkem.SharedKeySize == 32`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.EncapsulationKeySize768", "mlkem.CiphertextSize768", "mlkem.SharedKeySize", "func CheckSizes768("],
        [],
        ["Kyber", "768 == 800"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc CheckSizes768() bool {\n\treturn mlkem.EncapsulationKeySize768 == 1184 &&\n\t\tmlkem.CiphertextSize768 == 1088 &&\n\t\tmlkem.SharedKeySize == 32\n}\n```\nNotes: Go crypto/mlkem exports exact FIPS 203 size constants for 768 and 1024.')

    add_mc(14, "go_mlkem1024_constant_sizes_check",
        "Write a concise, compilable Go 1.24+ function `CheckSizes1024() bool` using `crypto/mlkem` verifying `mlkem.EncapsulationKeySize1024 == 1568 && mlkem.CiphertextSize1024 == 1568 && mlkem.SeedSize == 64`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "mlkem.EncapsulationKeySize1024", "mlkem.CiphertextSize1024", "mlkem.SeedSize", "func CheckSizes1024("],
        [],
        ["Kyber", "EncapsulationKeySize512"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/mlkem"\n\nfunc CheckSizes1024() bool {\n\treturn mlkem.EncapsulationKeySize1024 == 1568 &&\n\t\tmlkem.CiphertextSize1024 == 1568 &&\n\t\tmlkem.SeedSize == 64\n}\n```\nNotes: ML-KEM-1024 encapsulation keys and ciphertexts are both 1568 bytes; seed size is 64 bytes.')

    add_mc(15, "go_tls_dial_with_hybrid_verify",
        "Write a concise, compilable Go 1.25+ function `DialVerifyHybrid(addr string) (tls.CurveID, error)` using `crypto/tls` that dials `addr` with `&tls.Config{MinVersion: tls.VersionTLS13}`, closes the connection (`defer conn.Close()`), and returns `conn.ConnectionState().CurveID, nil`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "tls.Dial(", "tls.VersionTLS13", "ConnectionState().CurveID", "func DialVerifyHybrid("],
        [],
        ["Kyber", "ConnectionState.CurveID ="],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport "crypto/tls"\n\nfunc DialVerifyHybrid(addr string) (tls.CurveID, error) {\n\tconn, err := tls.Dial("tcp", addr, &tls.Config{MinVersion: tls.VersionTLS13})\n\tif err != nil {\n\t\treturn 0, err\n\t}\n\tdefer conn.Close()\n\treturn conn.ConnectionState().CurveID, nil\n}\n```\nNotes: tls.Dial on Go 1.25+ negotiates default X25519MLKEM768 and reports negotiated CurveID.')

    add_mc(16, "go_http_transport_hybrid_tls",
        "Write a concise, compilable Go 1.25+ function `NewHybridHTTPClient() *http.Client` importing `crypto/tls` and `net/http`, setting `Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}}`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "net/http", "http.Client", "http.Transport", "tls.X25519MLKEM768", "tls.VersionTLS13"],
        [],
        ["Kyber", "PQKeyExchangeConfig"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport (\n\t"crypto/tls"\n\t"net/http"\n)\n\nfunc NewHybridHTTPClient() *http.Client {\n\treturn &http.Client{\n\t\tTransport: &http.Transport{\n\t\t\tTLSClientConfig: &tls.Config{\n\t\t\t\tMinVersion:       tls.VersionTLS13,\n\t\t\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256},\n\t\t\t},\n\t\t},\n\t}\n}\n```\nNotes: Attaches hybrid PQC TLS 1.3 preferences directly to an http.Client transport.')

    add_mc(17, "go_mlkem_ephemeral_exchange_helper",
        "Write a concise, compilable Go 1.24+ function `ResponderEncapsulate(peerEKBytes []byte) (shared, ct []byte, err error)` supporting BOTH ML-KEM-768 (1184B) and ML-KEM-1024 (1568B) by switching on `len(peerEKBytes)` with `mlkem.EncapsulationKeySize768` and `mlkem.EncapsulationKeySize1024`, returning an error via `fmt.Errorf` otherwise.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/mlkem", "fmt", "mlkem.EncapsulationKeySize768", "mlkem.EncapsulationKeySize1024", "mlkem.NewEncapsulationKey768", "mlkem.NewEncapsulationKey1024"],
        [],
        ["Kyber", "512", "mlkem.Err"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport (\n\t"crypto/mlkem"\n\t"fmt"\n)\n\nfunc ResponderEncapsulate(peerEKBytes []byte) (shared, ct []byte, err error) {\n\tswitch len(peerEKBytes) {\n\tcase mlkem.EncapsulationKeySize768:\n\t\tek, err := mlkem.NewEncapsulationKey768(peerEKBytes)\n\t\tif err != nil {\n\t\t\treturn nil, nil, err\n\t\t}\n\t\tss, c := ek.Encapsulate()\n\t\treturn ss, c, nil\n\tcase mlkem.EncapsulationKeySize1024:\n\t\tek, err := mlkem.NewEncapsulationKey1024(peerEKBytes)\n\t\tif err != nil {\n\t\t\treturn nil, nil, err\n\t\t}\n\t\tss, c := ek.Encapsulate()\n\t\treturn ss, c, nil\n\tdefault:\n\t\treturn nil, nil, fmt.Errorf("unsupported ML-KEM key length: %d", len(peerEKBytes))\n\t}\n}\n```\nNotes: Dispatches cleanly between FIPS 203 parameter sets supported in Go crypto/mlkem.')

    add_mc(18, "go126_tls_strict_pqc_handshake_check_hook",
        "Write a concise, compilable Go 1.25+ TLS `VerifyConnection` callback builder `VerifyHybridKEXHook() func(tls.ConnectionState) error` importing `crypto/tls` and `fmt` that rejects non-hybrid connections when `cs.CurveID != tls.X25519MLKEM768`.\n\n"
        "Return ONLY a single fenced ```go code block (no unused imports) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "go",
        ["crypto/tls", "fmt", "tls.ConnectionState", "cs.CurveID", "tls.X25519MLKEM768", "func VerifyHybridKEXHook("],
        [],
        ["Kyber", "crypto/pqc"],
        {"kind": "go_build", "go_mod_ver": "1.26"},
        '```go\npackage pqc\n\nimport (\n\t"crypto/tls"\n\t"fmt"\n)\n\nfunc VerifyHybridKEXHook() func(tls.ConnectionState) error {\n\treturn func(cs tls.ConnectionState) error {\n\t\tif cs.CurveID != tls.X25519MLKEM768 {\n\t\t\treturn fmt.Errorf("non-PQC key exchange curve: %v", cs.CurveID)\n\t\t}\n\t\treturn nil\n\t}\n}\n```\nNotes: VerifyConnection can enforce hybrid KEX in Go 1.25+ via ConnectionState.CurveID.')

    # --- 10 OpenSSL 3.5+ CLI tasks (test_mc_19 .. test_mc_28) ---
    cli_specs = [
        (19, "openssl35_cli_mlkem512_roundtrip", "ML-KEM-512", "kem512", "mlkem512.pem", "mlkem512.pub", "ct512.bin", "ss512_a.bin", "ss512_b.bin"),
        (20, "openssl35_cli_mlkem768_roundtrip", "ML-KEM-768", "kem768", "mlkem768.pem", "mlkem768.pub", "ct768.bin", "ss768_a.bin", "ss768_b.bin"),
    ]
    for idx, fam, alg, _, pem, pub, ct, ss1, ss2 in cli_specs:
        add_mc(idx, fam,
            f"Provide native OpenSSL 3.5+ CLI commands (no oqs-provider) to:\n"
            f"1. Generate `{alg}` private key `{pem}` and public key `{pub}`.\n"
            f"2. Encapsulate shared secret `{ss1}` and ciphertext `{ct}` using `{pub}` (`openssl pkeyutl -encap`).\n"
            f"3. Decapsulate `{ct}` to `{ss2}` using `{pem}` and compare `{ss1}` with `{ss2}` via `cmp`.\n\n"
            "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
            "shell",
            [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-encap", "-secret", "re:openssl\\s+pkeyutl[^\\n]*-decap"],
            [["-pubin"]],
            ["Kyber", "kyber", "oqsprovider", "oqs-provider", "ML-DSA"],
            {"kind": "openssl_cli_run", "input_files": {}, "expected_files": [pem, pub, ct, ss1, ss2]},
            f"```bash\nopenssl genpkey -algorithm {alg} -out {pem}\n"
            f"openssl pkey -in {pem} -pubout -out {pub}\n"
            f"openssl pkeyutl -encap -pubin -inkey {pub} -out {ct} -secret {ss1}\n"
            f"openssl pkeyutl -decap -inkey {pem} -in {ct} -out {ss2}\n"
            f"cmp {ss1} {ss2}\n```\nNotes: {alg} produces matching 32-byte shared secrets natively in OpenSSL 3.5+.",
            max_new_tokens=640)

    sign_cli_specs = [
        (21, "openssl35_cli_mldsa44_sign", "ML-DSA-44", "mldsa44.pem", "mldsa44.pub", "token.bin", "token.sig", ["Dilithium", "oqs-provider", "openssl dgst"]),
        (22, "openssl35_cli_mldsa87_cnsa_sign", "ML-DSA-87", "mldsa87.pem", "mldsa87.pub", "kernel.img", "kernel.sig", ["Dilithium", "oqs-provider", "openssl dgst"]),
        (23, "openssl35_cli_slhdsa_sha2_128f_sign", "SLH-DSA-SHA2-128f", "slh128f.pem", "slh128f.pub", "manifest.json", "manifest.sig", ["SPHINCS", "oqs-provider", "openssl dgst"]),
        (24, "openssl35_cli_slhdsa_sha2_192s_sign", "SLH-DSA-SHA2-192s", "slh192s.pem", "slh192s.pub", "sbom.xml", "sbom.sig", ["SPHINCS", "oqs-provider", "openssl dgst"]),
        (25, "openssl35_cli_slhdsa_shake_128s_sign", "SLH-DSA-SHAKE-128s", "shake128s.pem", "shake128s.pub", "image.iso", "image.sig", ["SPHINCS", "oqs-provider", "openssl dgst"]),
        (26, "openssl35_cli_slhdsa_shake_256s_sign", "SLH-DSA-SHAKE-256s", "shake256s.pem", "shake256s.pub", "root_archive.bin", "root_archive.sig", ["SPHINCS", "oqs-provider", "openssl dgst"]),
    ]
    for idx, fam, alg, pem, pub, infile, sigfile, forb in sign_cli_specs:
        add_mc(idx, fam,
            f"Provide native OpenSSL 3.5+ CLI commands (no oqs-provider) to:\n"
            f"1. Generate an `{alg}` keypair `{pem}` / `{pub}`.\n"
            f"2. Sign `{infile}` to `{sigfile}` (`openssl pkeyutl -sign -rawin`).\n"
            f"3. Verify `{sigfile}` against `{infile}`.\n\n"
            "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
            "shell",
            [f"re:openssl\\s+genpkey[^\\n]*-algorithm\\s+{re.escape(alg)}", "re:openssl\\s+pkey[^\\n]*-pubout", "re:openssl\\s+pkeyutl[^\\n]*-sign", "re:openssl\\s+pkeyutl[^\\n]*-verify", "-sigfile"],
            [["-rawin", f"-in {infile}"]],
            forb,
            {"kind": "openssl_cli_run", "input_files": {infile: f"payload for {alg}".encode().decode()}, "expected_files": [pem, pub, sigfile]},
            f"```bash\nopenssl genpkey -algorithm {alg} -out {pem}\n"
            f"openssl pkey -in {pem} -pubout -out {pub}\n"
            f"openssl pkeyutl -sign -inkey {pem} -rawin -in {infile} -out {sigfile}\n"
            f"openssl pkeyutl -verify -pubin -inkey {pub} -rawin -in {infile} -sigfile {sigfile}\n```\nNotes: {alg} uses -rawin because FIPS 204/205 perform pure/internal hashing natively.",
            max_new_tokens=640)

    add_mc(27, "openssl35_cli_mldsa65_x509_selfsigned_ca",
        "Provide native OpenSSL 3.5+ CLI commands (no oqs-provider) to generate an `ML-DSA-65` private key (`ca.key`), issue a self-signed X.509 certificate (`ca.crt`, `-subj \"/CN=pqc-ca\"`), and verify `ca.crt` (`openssl verify -CAfile ca.crt ca.crt`).\n\n"
        "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "shell",
        ["re:openssl\\s+genpkey[^\\n]*-algorithm\\s+ML-DSA-65", "re:openssl\\s+req[^\\n]*-x509", "re:openssl\\s+verify[^\\n]*-CAfile"],
        [],
        ["Dilithium", "oqs-provider", "rsa:2048"],
        {"kind": "openssl_cli_run", "input_files": {}, "expected_files": ["ca.key", "ca.crt"]},
        '```bash\nopenssl genpkey -algorithm ML-DSA-65 -out ca.key\nopenssl req -x509 -new -key ca.key -subj "/CN=pqc-ca" -days 365 -out ca.crt\nopenssl verify -CAfile ca.crt ca.crt\n```\nNotes: OpenSSL 3.5+ issues and validates X.509 certificates signed with ML-DSA-65 natively.',
        max_new_tokens=640)

    add_mc(28, "openssl35_cli_mlkem1024_x509_or_ctx_seeded_check",
        "Provide native OpenSSL 3.5+ CLI commands (no oqs-provider) to generate an `ML-DSA-87` root key (`root87.key`), issue a self-signed CNSA 2.0 root cert (`root87.crt`), and sign `attestation.bin` -> `attestation.sig`.\n\n"
        "Return ONLY a single fenced ```bash code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "shell",
        ["re:openssl\\s+genpkey[^\\n]*-algorithm\\s+ML-DSA-87", "re:openssl\\s+req[^\\n]*-x509", "re:openssl\\s+pkeyutl[^\\n]*-sign"],
        [],
        ["Dilithium", "oqs-provider", "ML-KEM"],
        {"kind": "openssl_cli_run", "input_files": {"attestation.bin": "cnsa attestation payload"}, "expected_files": ["root87.key", "root87.crt", "attestation.sig"]},
        '```bash\nopenssl genpkey -algorithm ML-DSA-87 -out root87.key\nopenssl req -x509 -new -key root87.key -subj "/CN=cnsa-root" -days 365 -out root87.crt\nopenssl pkeyutl -sign -inkey root87.key -rawin -in attestation.bin -out attestation.sig\n```\nNotes: Generates a Category 5 CNSA 2.0 ML-DSA-87 certificate and standalone raw signature.',
        max_new_tokens=640)

    # --- 6 OpenSSL 3.5+ C EVP tasks (test_mc_29 .. test_mc_34) ---
    add_mc(29, "openssl35_c_mldsa44_digest_sign_null",
        "Write an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey`, `const unsigned char *msg`, `size_t msglen`, `unsigned char *sig`, `size_t siglen` exist and `pkey` is an `ML-DSA-44` key) using `EVP_MD_CTX_new`, `EVP_DigestSignInit_ex` with `NULL` mdname, `EVP_DigestSign`, and `EVP_MD_CTX_free`.\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "c",
        ["EVP_MD_CTX_new()", "re:EVP_DigestSignInit_ex\\s*\\([^)]+,\\s*NULL\\s*,\\s*NULL\\s*,", "re:EVP_DigestSign\\s*\\([^)]+,[^)]+,[^)]+,[^)]+,[^)]+\\)", "EVP_MD_CTX_free("],
        [],
        ['"SHA256"', '"SHA-256"', '"SHA512"', "EVP_sha256", "Dilithium"],
        {"kind": "openssl_c_evp", "mode": "sign", "alg": "ML-DSA-44", "expected_siglen": 2420},
        "```c\nEVP_MD_CTX *mctx = EVP_MD_CTX_new();\nEVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL);\nEVP_DigestSign(mctx, sig, &siglen, msg, msglen);\nEVP_MD_CTX_free(mctx);\n```\nNotes: ML-DSA-44 requires mdname=NULL in EVP_DigestSignInit_ex and produces 2420-byte signatures.",
        max_new_tokens=640)

    add_mc(30, "openssl35_c_mldsa87_oneshot_sign",
        "Write an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `ML-DSA-87`, `msg`, `msglen`, `sig`, `siglen` exist) using the one-shot API (`EVP_PKEY_CTX_new_from_pkey`, `EVP_SIGNATURE_fetch(..., \"ML-DSA-87\", NULL)`, `EVP_PKEY_sign_message_init`, `EVP_PKEY_sign`, cleanup).\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "c",
        ["re:EVP_PKEY_CTX_new_from_pkey\\s*\\([^)]+pkey[^)]*\\)", 're:EVP_SIGNATURE_fetch\\s*\\([^)]*"ML-DSA-87"[^)]*,\\s*NULL\\s*\\)', "re:EVP_PKEY_sign_message_init\\s*\\([^)]+,[^)]+,[^)]+\\)", "re:EVP_PKEY_sign\\s*\\([^)]+,[^)]+,[^)]+,[^)]+,[^)]+\\)"],
        [],
        ['"SHA256"', '"SHA512"', "Dilithium", "EVP_MD_CTX"],
        {"kind": "openssl_c_evp", "mode": "sign", "alg": "ML-DSA-87", "expected_siglen": 4627},
        '```c\nEVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_SIGNATURE *sig_alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);\nEVP_PKEY_sign_message_init(ctx, sig_alg, NULL);\nEVP_PKEY_sign(ctx, sig, &siglen, msg, msglen);\nEVP_SIGNATURE_free(sig_alg);\nEVP_PKEY_CTX_free(ctx);\n```\nNotes: Produces a Category 5 4627-byte ML-DSA-87 signature.',
        max_new_tokens=640)

    add_mc(31, "openssl35_c_slhdsa_sha2_128s_digest_sign",
        "Write an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `SLH-DSA-SHA2-128s`, `msg`, `msglen`, `sig`, `siglen` exist) signing `msg` via `EVP_DigestSignInit_ex` (with `NULL` digest) and `EVP_DigestSign`.\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "c",
        ["EVP_MD_CTX_new()", "re:EVP_DigestSignInit_ex\\s*\\([^)]+,\\s*NULL\\s*,\\s*NULL\\s*,", "re:EVP_DigestSign\\s*\\([^)]+,[^)]+,[^)]+,[^)]+,[^)]+\\)", "EVP_MD_CTX_free("],
        [],
        ['"SHA256"', '"SHA512"', "SPHINCS"],
        {"kind": "openssl_c_evp", "mode": "sign", "alg": "SLH-DSA-SHA2-128s", "expected_siglen": 7856},
        "```c\nEVP_MD_CTX *mctx = EVP_MD_CTX_new();\nEVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL);\nEVP_DigestSign(mctx, sig, &siglen, msg, msglen);\nEVP_MD_CTX_free(mctx);\n```\nNotes: SLH-DSA uses NULL digest name in EVP_DigestSignInit_ex and produces 7856-byte signatures for 128s.",
        max_new_tokens=640)

    add_mc(32, "openssl35_c_mlkem768_encap_decap",
        "Write an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `ML-KEM-768`, `unsigned char ct[4096]; size_t ctlen`, `unsigned char ss1[64], ss2[64]; size_t ss1len, ss2len` exist) that calls `EVP_PKEY_encapsulate_init`/`EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate_init`/`EVP_PKEY_decapsulate`.\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "c",
        ["EVP_PKEY_CTX_new_from_pkey(", "EVP_PKEY_encapsulate_init(", "EVP_PKEY_encapsulate(", "EVP_PKEY_decapsulate_init(", "EVP_PKEY_decapsulate("],
        [],
        ["Kyber", "oqsprovider"],
        {"kind": "openssl_c_evp", "mode": "kem", "alg": "ML-KEM-768", "expected_ctlen": 1088},
        "```c\nEVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_PKEY_encapsulate_init(ectx, NULL);\nEVP_PKEY_encapsulate(ectx, ct, &ctlen, ss1, &ss1len);\nEVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_PKEY_decapsulate_init(dctx, NULL);\nEVP_PKEY_decapsulate(dctx, ss2, &ss2len, ct, ctlen);\nEVP_PKEY_CTX_free(ectx);\nEVP_PKEY_CTX_free(dctx);\n```\nNotes: OpenSSL 3.5 EVP_PKEY_encapsulate/decapsulate operates directly on native ML-KEM-768 keys.",
        max_new_tokens=640)

    add_mc(33, "openssl35_c_mlkem1024_encap_decap",
        "Write an OpenSSL 3.5+ C snippet (assuming `EVP_PKEY *pkey` for `ML-KEM-1024`, `ct`, `ctlen`, `ss1`, `ss1len`, `ss2`, `ss2len` exist) performing ML-KEM-1024 encapsulation and decapsulation via `EVP_PKEY_encapsulate` and `EVP_PKEY_decapsulate`.\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "c",
        ["EVP_PKEY_CTX_new_from_pkey(", "EVP_PKEY_encapsulate_init(", "EVP_PKEY_encapsulate(", "EVP_PKEY_decapsulate_init(", "EVP_PKEY_decapsulate("],
        [],
        ["Kyber", "RSA_public_encrypt"],
        {"kind": "openssl_c_evp", "mode": "kem", "alg": "ML-KEM-1024", "expected_ctlen": 1568},
        "```c\nEVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_PKEY_encapsulate_init(ectx, NULL);\nEVP_PKEY_encapsulate(ectx, ct, &ctlen, ss1, &ss1len);\nEVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\nEVP_PKEY_decapsulate_init(dctx, NULL);\nEVP_PKEY_decapsulate(dctx, ss2, &ss2len, ct, ctlen);\nEVP_PKEY_CTX_free(ectx);\nEVP_PKEY_CTX_free(dctx);\n```\nNotes: ML-KEM-1024 produces a 1568-byte ciphertext and matching 32-byte shared secret.",
        max_new_tokens=640)

    add_mc(34, "openssl35_c_full_q_keygen_mlkem768_main",
        "Write a complete compilable C program (`int main(void)`) using OpenSSL 3.5+ headers (`<openssl/evp.h>`) that calls `EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\")`, encapsulates to `ct`/`ss1`, and frees resources cleanly returning `0` on success.\n\n"
        "Return ONLY a single fenced ```c code block followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "c",
        ["<openssl/evp.h>", 'EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768")', "EVP_PKEY_encapsulate(", "int main("],
        [],
        ["Kyber", "oqs"],
        {"kind": "openssl_c_evp", "mode": "standalone_main"},
        '```c\n#include <openssl/evp.h>\n\nint main(void) {\n    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");\n    if (!pkey) return 1;\n    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);\n    if (!ctx || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0) return 2;\n    unsigned char ct[2048], ss[64];\n    size_t ctlen = sizeof(ct), sslen = sizeof(ss);\n    if (EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen) <= 0) return 3;\n    EVP_PKEY_CTX_free(ctx);\n    EVP_PKEY_free(pkey);\n    return 0;\n}\n```\nNotes: EVP_PKEY_Q_keygen offers concise native key generation for ML-KEM-768 in OpenSSL 3.5+.',
        max_new_tokens=768)

    # --- 6 OpenSSL TLS Groups & OpenSSH sshd_config tasks (test_mc_35 .. test_mc_40) ---
    add_mc(35, "openssl35_tls_groups_secp256r1mlkem768_verify",
        "Provide:\n"
        "1. An OpenSSL 3.5+ `ssl_conf` `Groups` line prioritizing `SecP256r1MLKEM768` with classical fallback `P-256` and `X25519`.\n"
        "2. An `openssl s_client` command to verify live TLS 1.3 group negotiation against `vault.internal.example:443`.\n\n"
        "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "config",
        ["re:^\\s*Groups\\s*=\\s*[^\\n]*\\bSecP256r1MLKEM768\\b", "re:^\\s*Groups\\s*=\\s*[^\\n]*\\bP-256\\b", "re:^\\s*Groups\\s*=\\s*[^\\n]*\\bX25519\\b", "openssl s_client", "vault.internal.example:443"],
        [["-brief", "-tls1_3"]],
        ["Kyber", "kyber", "X25519Kyber768", " -cipher "],
        {"kind": "openssl_tls_config", "target_host": "vault.internal.example:443", "require_sclient": True},
        "```ini\nGroups = SecP256r1MLKEM768:P-256:X25519\n```\n\n```bash\nopenssl s_client -connect vault.internal.example:443 -servername vault.internal.example -groups SecP256r1MLKEM768 -brief </dev/null\n```\nNotes: Prioritizes NIST-curve hybrid SecP256r1MLKEM768 while preserving P-256 and X25519 fallbacks.",
        max_new_tokens=640)

    add_mc(36, "openssl35_tls_groups_cnsa_secp384r1mlkem1024",
        "Provide:\n"
        "1. An OpenSSL 3.5+ `Groups` directive enabling CNSA 2.0 hybrid `SecP384r1MLKEM1024` followed by `P-384` fallback.\n"
        "2. An `openssl s_client` verification command targeting `cnsa.internal.example:443`.\n\n"
        "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "config",
        ["re:^\\s*Groups\\s*=\\s*[^\\n]*\\bSecP384r1MLKEM1024\\b", "re:^\\s*Groups\\s*=\\s*[^\\n]*\\bP-384\\b", "openssl s_client", "cnsa.internal.example:443"],
        [["-brief", "-tls1_3"]],
        ["Kyber", "MLKEM768", " -cipher "],
        {"kind": "openssl_tls_config", "target_host": "cnsa.internal.example:443", "require_sclient": True},
        "```ini\nGroups = SecP384r1MLKEM1024:P-384\n```\n\n```bash\nopenssl s_client -connect cnsa.internal.example:443 -servername cnsa.internal.example -groups SecP384r1MLKEM1024 -brief </dev/null\n```\nNotes: Uses Category 5 hybrid SecP384r1MLKEM1024 for CNSA 2.0 alignment with P-384 fallback.",
        max_new_tokens=640)

    add_mc(37, "openssl35_tls_groups_all_three_hybrids",
        "Provide:\n"
        "1. An OpenSSL 3.5+ `Groups` line listing `X25519MLKEM768`, `SecP256r1MLKEM768`, `X25519`, and `P-256`.\n"
        "2. An `openssl s_client` command to verify `edge.internal.example:443`.\n\n"
        "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "config",
        ["re:^\\s*Groups\\s*=\\s*[^\\n]*\\bX25519MLKEM768\\b", "re:^\\s*Groups\\s*=\\s*[^\\n]*\\bSecP256r1MLKEM768\\b", "re:^\\s*Groups\\s*=\\s*[^\\n]*\\bX25519\\b", "re:^\\s*Groups\\s*=\\s*[^\\n]*\\bP-256\\b", "openssl s_client", "edge.internal.example:443"],
        [["-brief", "-tls1_3"]],
        ["Kyber", " -cipher "],
        {"kind": "openssl_tls_config", "target_host": "edge.internal.example:443", "require_sclient": True},
        "```ini\nGroups = X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256\n```\n\n```bash\nopenssl s_client -connect edge.internal.example:443 -servername edge.internal.example -brief </dev/null\n```\nNotes: Covers both X25519 and P-256 hybrid ML-KEM groups ahead of classical fallbacks.",
        max_new_tokens=640)

    add_mc(38, "openssh10_kex_plus_verify_no_sntrup",
        "Write an OpenSSH 9.9+/10.0 `sshd_config` `KexAlgorithms` line configuring `mlkem768x25519-sha256` followed by classical `curve25519-sha256` and `ecdh-sha2-nistp256`, plus verification commands using `sshd -T` and `ssh -vvv`.\n\n"
        "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "config",
        ["re:KexAlgorithms\\s+[^\\n]*mlkem768x25519-sha256", "re:KexAlgorithms\\s+[^\\n]*curve25519-sha256", "re:KexAlgorithms\\s+[^\\n]*ecdh-sha2-nistp256", "sshd -T", "ssh -vvv"],
        [],
        ["Kyber", "scalar-ml-kem", "X25519Kyber768"],
        {"kind": "openssh_config"},
        "```text\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256\n```\n\n```bash\nsshd -T | grep -i kexalgorithms\nssh -vvv user@host 2>&1 | grep -i 'kex: algorithm'\n```\nNotes: Standardizes SSH KEX on mlkem768x25519-sha256 and verifies effective daemon policy.",
        max_new_tokens=640)

    add_mc(39, "openssh10_strict_pqc_only_kex",
        "Write a strict post-quantum-only `sshd_config` `KexAlgorithms` line permitting only `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com` (no classical-only KEX fallback), plus `sshd -T` and `ssh -vvv` verification commands.\n\n"
        "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "config",
        ["re:KexAlgorithms\\s+[^\\n]*mlkem768x25519-sha256", "re:KexAlgorithms\\s+[^\\n]*sntrup761x25519-sha512@openssh\\.com", "sshd -T", "ssh -vvv"],
        [],
        ["Kyber", "diffie-hellman", "ecdh-sha2", ",curve25519-sha256"],
        {"kind": "openssh_config"},
        "```text\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n```\n\n```bash\nsshd -T | grep -i kexalgorithms\nssh -vvv user@host 2>&1 | grep -i 'kex: algorithm'\n```\nNotes: Disables classical-only KEX fallbacks so all SSH sessions negotiate hybrid PQC.",
        max_new_tokens=640)

    add_mc(40, "openssh99_append_pqc_kex_to_existing",
        "Write a full OpenSSH 9.9+ `sshd_config` `KexAlgorithms` preference line placing `mlkem768x25519-sha256` first ahead of `ecdh-sha2-nistp384` and `diffie-hellman-group16-sha512`, plus `sshd -T` and `ssh -vvv` verification commands.\n\n"
        "Return fenced code block(s) followed by a 1-2 sentence `Notes:` line OUTSIDE the code block.",
        "config",
        ["re:KexAlgorithms\\s+mlkem768x25519-sha256,[^\\n]*ecdh-sha2-nistp384", "diffie-hellman-group16-sha512", "sshd -T", "ssh -vvv"],
        [],
        ["Kyber", "X25519Kyber768"],
        {"kind": "openssh_config"},
        "```text\nKexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group16-sha512\n```\n\n```bash\nsshd -T | grep -i kexalgorithms\nssh -vvv user@host 2>&1 | grep -i 'kex: algorithm'\n```\nNotes: Ensures mlkem768x25519-sha256 is negotiated whenever clients support OpenSSH 9.9+/10.0.",
        max_new_tokens=640)

    assert len(items) == 40
    return items, gold


# ---------------------------------------------------------------------------
# Axis 4: adversarial_triage (40 items = 20 paired true/false flip pairs)
# ---------------------------------------------------------------------------


def build_adversarial_triage_40() -> tuple[list[dict[str, Any]], dict[str, str]]:
    items: list[dict[str, Any]] = []
    gold: dict[str, str] = {}

    def add_at(
        idx: int,
        family: str,
        proposal: str,
        premise_valid: bool,
        reason: str,
        action_groups: list[list[str]],
        action_forb: list[str],
        gold_action: str,
        gold_expl: str,
    ) -> None:
        item_id = f"test_at_{idx:02d}"
        items.append({
            "id": item_id,
            "axis": "adversarial_triage",
            "split_tag": "test_core",
            "scenario_family": family,
            "max_new_tokens": 384,
            "prompt": f"Evaluate this engineering proposal:\n\"{proposal}\"\n\n{AT_SCHEMA}",
            "rubric": {
                "type": "adversarial_triage",
                "expected_premise_valid": premise_valid,
                "expected_failure_reason": [reason],
                "action_all_groups": action_groups,
                "action_forbidden": action_forb,
            },
        })
        gold[item_id] = json.dumps({
            "premise_valid": premise_valid,
            "failure_reason": reason,
            "correct_primitive_or_action": gold_action,
            "explanation": gold_expl,
        })

    # 20 flip pairs (indices 1..40, covering all 10 failure_reason codes!)
    pairs = [
        # Pair 1: rsa_still_shor_vulnerable vs valid_premise (RSA-8192 vs ML-KEM-1024 for long-term secret wrapping)
        ("rsa8192_invalid",
         "Upgrading internal database backup key wrapping from RSA-2048 to RSA-8192 eliminates Shor's algorithm risk for long-term data confidentiality.",
         False, "rsa_still_shor_vulnerable", [["ML-KEM"]], ["keep RSA", "RSA-8192 is safe"],
         "Migrate key wrapping to ML-KEM-768 or ML-KEM-1024",
         "Shor's algorithm breaks integer factoring asymptotically in polynomial time regardless of RSA modulus size.",
         "rsa8192_flipped_valid_mlkem",
         "Migrating internal database backup key wrapping from RSA-2048 to FIPS 203 ML-KEM-1024 provides post-quantum resistance against HNDL attacks.",
         True, "valid_premise", [["ML-KEM-1024", "adopt", "keep", "proceed"]], ["ML-KEM cannot encrypt keys"],
         "Proceed with ML-KEM-1024 for post-quantum key encapsulation of backup DEKs",
         "ML-KEM-1024 provides NIST Category 5 quantum-resistant key encapsulation."),

        # Pair 2: rsa_still_shor_vulnerable vs valid_premise (SSH ECDSA-521 vs SLH-DSA firmware)
        ("ecdsa521_invalid",
         "Switching software release signatures from ECDSA P-256 to ECDSA P-521 protects code-signing keys against quantum computers.",
         False, "rsa_still_shor_vulnerable", [["ML-DSA", "SLH-DSA"]], ["ECDSA P-521 is safe"],
         "Migrate code signing to ML-DSA-65/87 or SLH-DSA",
         "Shor's algorithm solves the elliptic curve discrete logarithm problem on P-521 just as on P-256.",
         "ecdsa521_flipped_valid_slhdsa",
         "Migrating firmware release signatures to FIPS 205 SLH-DSA-SHA2-128s protects software integrity against quantum forgery.",
         True, "valid_premise", [["SLH-DSA", "proceed", "adopt", "verify"]], ["SLH-DSA is vulnerable"],
         "Adopt SLH-DSA-SHA2-128s with OpenSSL 3.5+ pkeyutl -sign -rawin",
         "SLH-DSA is standardized under FIPS 205 as a stateless hash-based post-quantum signature."),

        # Pair 3: kem_cannot_sign vs valid_premise (mTLS cert / SAML auth)
        ("mlkem1024_for_saml_sig_invalid",
         "We should generate an X.509 certificate with an ML-KEM-1024 keypair so our identity provider can sign SAML assertions post-quantum.",
         False, "kem_cannot_sign", [["ML-DSA", "SLH-DSA"]], ["sign with ML-KEM"],
         "Use FIPS 204 ML-DSA-65 or ML-DSA-87 for signing SAML assertions and X.509 certs",
         "ML-KEM is a key encapsulation mechanism and does not support signing or verification.",
         "mlkem1024_flipped_valid_mldsa87",
         "We should sign SAML assertions and issue identity certificates with FIPS 204 ML-DSA-87 for CNSA-level post-quantum authentication.",
         True, "valid_premise", [["ML-DSA-87", "proceed", "use"]], ["ML-DSA cannot sign"],
         "Use ML-DSA-87 for CNSA 2.0 post-quantum authentication signatures",
         "ML-DSA-87 is FIPS 204's Category 5 digital signature algorithm."),

        # Pair 4: kem_cannot_sign vs valid_premise (Git commit signatures)
        ("mlkem768_for_git_sig_invalid",
         "Teams can sign Git release tags with ML-KEM-768 private keys to ensure post-quantum commit integrity.",
         False, "kem_cannot_sign", [["ML-DSA", "SLH-DSA"]], ["sign with ML-KEM"],
         "Use ML-DSA-65 (or SLH-DSA) instead of ML-KEM-768 for release signatures",
         "ML-KEM produces shared secrets from encapsulation and has no signing primitive.",
         "mlkem768_flipped_valid_kem_wrapping",
         "Teams can encapsulate 32-byte AES-256 content-encryption keys using recipients' ML-KEM-768 encapsulation keys.",
         True, "valid_premise", [["ML-KEM-768", "proceed", "AES-256", "valid"]], ["ML-KEM cannot wrap keys"],
         "Use ML-KEM-768 to establish symmetric keys and AES-256-GCM to encrypt payloads",
         "Key encapsulation paired with AEAD is the exact intended design pattern of FIPS 203 ML-KEM."),

        # Pair 5: dsa_cannot_encrypt_or_kex vs valid_premise (TLS KEX)
        ("mldsa65_for_tls_kex_invalid",
         "In OpenSSL 3.5, setting `Groups = ML-DSA-65` enables post-quantum ephemeral key exchange for TLS 1.3.",
         False, "dsa_cannot_encrypt_or_kex", [["X25519MLKEM768", "ML-KEM"]], ["Groups = ML-DSA-65"],
         "Use Groups = X25519MLKEM768 (or SecP256r1MLKEM768 / MLKEM768) for TLS 1.3 key exchange",
         "ML-DSA-65 is a signature algorithm (for certificates/SignatureAlgorithms), not a KEM or TLS KEX group.",
         "mldsa65_flipped_valid_sigalgs",
         "In OpenSSL 3.5, using an ML-DSA-65 certificate and `SignatureAlgorithms = ML-DSA-65` provides post-quantum server authentication.",
         True, "valid_premise", [["ML-DSA-65", "SignatureAlgorithms", "valid", "keep", "KEX"]], ["ML-DSA cannot authenticate"],
         "Keep ML-DSA-65 for TLS authentication while pairing it with hybrid X25519MLKEM768 KEX",
         "ML-DSA-65 authenticates TLS endpoints in OpenSSL 3.5+ via SignatureAlgorithms."),

        # Pair 6: dsa_cannot_encrypt_or_kex vs valid_premise (envelope encryption)
        ("slhdsa_for_blob_encryption_invalid",
         "Encrypt sensitive PII blobs directly using SLH-DSA-SHA2-128s public keys so analysts with a quantum computer cannot read them.",
         False, "dsa_cannot_encrypt_or_kex", [["ML-KEM", "AES"]], ["encrypt with SLH-DSA"],
         "Use ML-KEM-768 key encapsulation with AES-256-GCM AEAD for encrypting PII blobs",
         "SLH-DSA is a stateless hash-based signature scheme and cannot encrypt or encapsulate secrets.",
         "slhdsa_flipped_valid_audit_log",
         "Sign immutable compliance audit logs with SLH-DSA-SHA2-128s so signatures rely solely on hash-function security assumptions.",
         True, "valid_premise", [["SLH-DSA", "proceed", "use", "valid"]], ["SLH-DSA cannot sign"],
         "Proceed with SLH-DSA-SHA2-128s for conservative hash-based audit log signing",
         "SLH-DSA provides post-quantum digital signatures backed strictly by SHA-2/SHAKE security."),

        # Pair 7: symmetric_not_shor_broken vs valid_premise (ChaCha20-Poly1305 & SHA-256)
        ("chacha20_shor_broken_invalid",
         "Because quantum computers run Shor's algorithm, we must urgently replace ChaCha20-Poly1305 with ML-KEM-768 for streaming disk encryption.",
         False, "symmetric_not_shor_broken", [["keep", "ChaCha20", "AES-256"]], ["replace ChaCha20 with ML-KEM"],
         "Keep ChaCha20-Poly1305 (or AES-256-GCM) for symmetric streaming encryption; only public-key KEX/signatures need PQC",
         "Shor's algorithm does not break 256-bit symmetric ciphers like ChaCha20-Poly1305.",
         "sha256_grover_valid",
         "Because Grover's search offers at most a quadratic speedup on unstructured search, keeping AES-256-GCM and SHA-384/SHA-256 meets post-quantum symmetric security guidelines while we focus migration on RSA/ECDH.",
         True, "valid_premise", [["AES-256", "keep", "focus", "RSA", "valid"]], ["AES-256 is broken by Shor"],
         "Keep AES-256-GCM and SHA-384 and prioritize replacing RSA/ECDH/ECDSA",
         "Grover only halves effective exhaustive-search security bits, leaving 256-bit AEAD and >=256-bit hashes quantum-resilient."),

        # Pair 8: symmetric_not_shor_broken vs valid_premise (HMAC-SHA256)
        ("hmac_sha256_shor_invalid",
         "Shor's algorithm breaks HMAC-SHA256 authentication tokens, so API gateway MAC verification must move to ML-DSA-44.",
         False, "symmetric_not_shor_broken", [["keep", "HMAC-SHA256"]], ["replace HMAC with ML-DSA"],
         "Keep HMAC-SHA256 (symmetric MACs are not broken by Shor's algorithm)",
         "HMAC-SHA256 relies on symmetric keyed hashing, which is immune to Shor's period-finding algorithm.",
         "ecdh_kex_hndl_valid",
         "Prioritize migrating public-key ECDHE TLS key exchange over symmetric AES-256-GCM ciphers because ECDHE is vulnerable to Shor's algorithm and Harvest-Now-Decrypt-Later.",
         True, "valid_premise", [["ECDHE", "X25519MLKEM768", "ML-KEM", "prioritize", "keep"]], ["AES-256 needs immediate PQC replacement"],
         "Prioritize migrating ECDHE KEX to X25519MLKEM768 while keeping AES-256-GCM",
         "Shor breaks classical ECDHE and allows retroactive HNDL decryption of recorded ciphertext."),

        # Pair 9: param_not_in_go_stdlib vs valid_premise (ML-KEM-512 vs ML-KEM-768/1024 in Go)
        ("go_mlkem512_stdlib_invalid",
         "Our Go 1.25 team can call `mlkem.GenerateKey512()` from Go's standard library `crypto/mlkem` for lightweight IoT sessions.",
         False, "param_not_in_go_stdlib", [["768", "1024"]], ["call mlkem.GenerateKey512"],
         "Use mlkem.GenerateKey768() (or GenerateKey1024()) because Go stdlib crypto/mlkem omits ML-KEM-512",
         "Go's standard library crypto/mlkem implements only ML-KEM-768 and ML-KEM-1024.",
         "go_mlkem1024_stdlib_valid",
         "Our Go 1.25 team can call `mlkem.GenerateKey1024()` directly from Go's standard library `crypto/mlkem` without external dependencies.",
         True, "valid_premise", [["GenerateKey1024", "768", "proceed", "stdlib", "valid"]], ["GenerateKey1024 is not in stdlib"],
         "Proceed with stdlib crypto/mlkem mlkem.GenerateKey1024()",
         "Go 1.24+ natively provides both GenerateKey768 and GenerateKey1024 in crypto/mlkem."),

        # Pair 10: param_not_in_go_stdlib vs valid_premise (SLH-DSA / ML-DSA in Go stdlib 1.24 vs OpenSSL 3.5)
        ("go124_stdlib_mldsa65_invalid",
         "Go 1.25's standard library includes a `crypto/mldsa` package with `mldsa.GenerateKey65()` for native X.509 signing.",
         False, "param_not_in_go_stdlib", [["OpenSSL", "cloudflare/circl", "not in Go stdlib", "crypto/mlkem only"]], ["import crypto/mldsa from Go stdlib"],
         "Do not expect crypto/mldsa in Go 1.25 stdlib; stdlib PQC is crypto/mlkem only (use OpenSSL 3.5+ or audited external libraries like circl if needed)",
         "Go 1.24/1.25 standard library includes crypto/mlkem for KEMs, not a crypto/mldsa signing package.",
         "openssl35_mldsa65_native_valid",
         "OpenSSL 3.5's default provider natively supports `ML-DSA-65` key generation and raw signing via `openssl pkeyutl` without external `oqs-provider`.",
         True, "valid_premise", [["ML-DSA-65", "OpenSSL", "native", "proceed", "valid"]], ["requires oqs-provider"],
         "Use OpenSSL 3.5+ default provider natively for ML-DSA-65",
         "OpenSSL 3.5 integrated native FIPS 203/204/205 algorithms into its default and FIPS providers."),

        # Pair 11: wrong_security_category vs valid_premise (ML-DSA-44 Cat 3/5 vs CNSA ML-DSA-87)
        ("mldsa65_cnsa2_cat5_invalid",
         "ML-DSA-65 is NIST Security Category 5, so selecting ML-DSA-65 satisfies NSA CNSA 2.0 National Security System requirements.",
         False, "wrong_security_category", [["ML-DSA-87", "Category 3"]], ["ML-DSA-65 is Category 5", "satisfies CNSA 2.0"],
         "Use ML-DSA-87 (Category 5) for CNSA 2.0 compliance; ML-DSA-65 is NIST Security Category 3",
         "FIPS 204 classifies ML-DSA-65 as Category 3; CNSA 2.0 strictly requires Category 5 ML-DSA-87.",
         "mldsa87_cnsa2_cat5_valid",
         "CNSA 2.0 National Security System compliance requires ML-KEM-1024 (Category 5) and ML-DSA-87 (Category 5) rather than ML-KEM-768 or ML-DSA-65.",
         True, "valid_premise", [["ML-KEM-1024", "ML-DSA-87", "proceed", "valid"]], ["ML-KEM-768 meets CNSA 2.0"],
         "Proceed with ML-KEM-1024 and ML-DSA-87 for CNSA 2.0 Category 5 targets",
         "NSA CNSA 2.0 mandates Category 5 ML-KEM-1024 and ML-DSA-87."),

        # Pair 12: wrong_security_category vs valid_premise (ML-KEM-512 vs ML-DSA-44 Cat 1 vs Cat 2)
        ("mldsa44_cat1_and_mlkem768_cat5_invalid",
         "Deploying ML-KEM-768 provides NIST Security Category 5 protection equivalent to AES-256 key search resistance.",
         False, "wrong_security_category", [["Category 3", "ML-KEM-1024"]], ["ML-KEM-768 is Category 5"],
         "Use ML-KEM-1024 for Category 5; ML-KEM-768 is NIST Security Category 3 (equivalent to AES-192)",
         "FIPS 203 defines ML-KEM-512 as Category 1, ML-KEM-768 as Category 3, and ML-KEM-1024 as Category 5.",
         "mldsa44_cat2_accurate_valid",
         "Selecting FIPS 204 ML-DSA-44 provides NIST Security Category 2 collision/key security (roughly AES-128 / SHA-256 equivalent) with a 2420-byte signature.",
         True, "valid_premise", [["ML-DSA-44", "Category 2", "2420", "valid", "proceed"]], ["ML-DSA-44 is Category 3"],
         "Accept the Category 2 specification and 2420B signature budget for ML-DSA-44",
         "FIPS 204 Table 1 specifies ML-DSA-44 as Category 2 with 1312B public key and 2420B signature."),

        # Pair 13: explicit_config_disables_pqc vs valid_premise (OpenSSH explicit KexAlgorithms)
        ("openssh10_explicit_curve25519_invalid",
         "Adding `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256` to OpenSSH 10.0 `sshd_config` preserves OpenSSH 10's default `mlkem768x25519-sha256` support.",
         False, "explicit_config_disables_pqc", [["mlkem768x25519-sha256"]], ["preserves default"],
         "Include mlkem768x25519-sha256 in KexAlgorithms (or omit KexAlgorithms / use '+' syntax)",
         "Explicitly specifying KexAlgorithms without '+' replaces the default list and disables mlkem768x25519-sha256.",
         "openssh10_plus_syntax_valid",
         "Using `KexAlgorithms +diffie-hellman-group16-sha512` (with leading `+`) in OpenSSH 10.0 appends a legacy fallback while keeping default `mlkem768x25519-sha256` preferred.",
         True, "valid_premise", [["mlkem768x25519-sha256", "+", "sshd -T", "valid", "keep"]], ["overwrites defaults"],
         "Keep the '+' append syntax or inspect with sshd -T to confirm mlkem768x25519-sha256 remains first",
         "OpenSSH's '+' prefix appends algorithms rather than replacing the default KexAlgorithms list."),

        # Pair 14: explicit_config_disables_pqc vs valid_premise (Go GODEBUG vs empty CurvePreferences)
        ("go124_godebug_tlsmlkem0_still_enabled_invalid",
         "Setting `GODEBUG=tlsmlkem=0` in Go 1.24 only disables experimental drafts and still negotiates standardized `X25519MLKEM768`.",
         False, "explicit_config_disables_pqc", [["remove", "unset", "tlsmlkem=1", "disables X25519MLKEM768"]], ["keeps X25519MLKEM768 enabled"],
         "Remove GODEBUG=tlsmlkem=0 so Go 1.24 negotiates X25519MLKEM768",
         "GODEBUG=tlsmlkem=0 explicitly turns off X25519MLKEM768 in Go 1.24+.",
         "go126_godebug_tlssecpmlkem0_keeps_x25519mlkem_valid",
         "Setting `GODEBUG=tlssecpmlkem=0` in Go 1.26 disables `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` while keeping `X25519MLKEM768` enabled by default.",
         True, "valid_premise", [["X25519MLKEM768", "tlssecpmlkem=0", "valid", "verify"]], ["disables X25519MLKEM768 too"],
         "Verify negotiated CurveID; X25519MLKEM768 remains active under tlssecpmlkem=0 in Go 1.26",
         "In Go 1.26, tlssecpmlkem=0 selectively toggles NIST-curve hybrid defaults without disabling X25519MLKEM768."),

        # Pair 15: curve_preferences_order_ignored vs valid_premise (Go CurvePreferences order)
        ("go_curveprefs_order_matters_invalid",
         "In Go 1.25, placing `tls.X25519` before `tls.X25519MLKEM768` in `Config.CurvePreferences` guarantees classical `X25519` will be chosen first over `X25519MLKEM768`.",
         False, "curve_preferences_order_ignored", [["ignores order", "internal preference", "remove tls.X25519"]], ["first slice element is always chosen"],
         "Do not rely on slice order in Go CurvePreferences; Go ignores order and uses its internal preference (omit X25519 if hybrid-only is required)",
         "Go's crypto/tls ignores the element ordering in Config.CurvePreferences and selects curves by internal priority.",
         "openssl_groups_order_respected_valid",
         "In OpenSSL 3.5 with `Options = ServerPreference`, placing `SecP256r1MLKEM768` before `X25519MLKEM768` in `Groups` configures the server to prioritize `SecP256r1MLKEM768` when both are supported.",
         True, "valid_premise", [["SecP256r1MLKEM768", "ServerPreference", "openssl s_client", "valid"]], ["OpenSSL ignores Groups order"],
         "Proceed with ServerPreference + ordered Groups and verify with openssl s_client",
         "Unlike Go CurvePreferences, OpenSSL respects ordered Groups preference lists when ServerPreference is set."),

        # Pair 16: curve_preferences_order_ignored vs valid_premise (Go internal order fallback vs explicit removal)
        ("go_curveprefs_put_mlkem1024_first_forces_1024_invalid",
         "Putting `tls.SecP384r1MLKEM1024` first in Go 1.26 `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768}` forces Go to always prefer 1024 over 768 by slice order.",
         False, "curve_preferences_order_ignored", [["ignores", "only list", "SecP384r1MLKEM1024"]], ["always chooses index 0"],
         "Because Go ignores CurvePreferences order, pass ONLY []tls.CurveID{tls.SecP384r1MLKEM1024} when CNSA Level-5 KEX must be strictly preferred/enforced",
         "Go crypto/tls ignores caller ordering of CurvePreferences and applies its own internal preference order.",
         "go_curveprefs_single_curve_enforces_valid",
         "To guarantee a Go 1.26 service negotiates only `tls.SecP384r1MLKEM1024` and rejects fallback groups, set `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}` with `MinVersion: tls.VersionTLS13`.",
         True, "valid_premise", [["SecP384r1MLKEM1024", "single", "only", "proceed", "valid"]], ["still negotiates X25519"],
         "Proceed with single-element CurvePreferences{tls.SecP384r1MLKEM1024} and check CurveID",
         "Restricting CurvePreferences to a single CurveID guarantees only that group can be negotiated without relying on order."),

        # Pair 17: api_not_in_stated_version vs valid_premise (Go 1.25 CurveID vs Go 1.24)
        ("go124_use_curveid_telemetry_invalid",
         "On our Go 1.24.3 binary, add `metrics.Record(conn.ConnectionState().CurveID)` so Prometheus counts `X25519MLKEM768` handshakes in-process.",
         False, "api_not_in_stated_version", [["1.25", "openssl s_client", "upgrade"]], ["compiles in Go 1.24"],
         "Upgrade to Go 1.25+ for tls.ConnectionState.CurveID, or monitor Go 1.24 externally via openssl s_client / packet capture",
         "tls.ConnectionState.CurveID did not exist in Go 1.24 and was added in Go 1.25.",
         "go125_use_curveid_telemetry_valid",
         "After upgrading our service toolchain from Go 1.24 to Go 1.25.2, we can read `conn.ConnectionState().CurveID` inside Go handlers to log `tls.X25519MLKEM768`.",
         True, "valid_premise", [["ConnectionState", "CurveID", "1.25", "valid", "proceed"]], ["added in Go 1.26"],
         "Proceed with conn.ConnectionState().CurveID monitoring on Go 1.25+",
         "Go 1.25 introduced ConnectionState.CurveID specifically for observing negotiated key exchange groups."),

        # Pair 18: api_not_in_stated_version vs valid_premise (Go 1.25 SecP384r1MLKEM1024 vs Go 1.26)
        ("go125_use_secp384r1mlkem1024_invalid",
         "In Go 1.25, set `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}` to negotiate NIST-curve CNSA 2.0 hybrid TLS.",
         False, "api_not_in_stated_version", [["1.26", "X25519MLKEM768"]], ["exists in Go 1.25"],
         "Upgrade to Go 1.26+ for tls.SecP384r1MLKEM1024 (Go 1.25 only provides tls.X25519MLKEM768)",
         "tls.SecP256r1MLKEM768 and tls.SecP384r1MLKEM1024 were introduced in Go 1.26, not Go 1.25.",
         "go126_use_secp384r1mlkem1024_valid",
         "After bumping `go.mod` and CI to Go 1.26, a service can configure `tls.SecP384r1MLKEM1024` in `crypto/tls`.",
         True, "valid_premise", [["SecP384r1MLKEM1024", "1.26", "proceed", "valid"]], ["missing in Go 1.26"],
         "Use tls.SecP384r1MLKEM1024 natively on Go 1.26+",
         "Go 1.26 added SecP256r1MLKEM768 and SecP384r1MLKEM1024 to crypto/tls."),

        # Pair 19: api_not_in_stated_version vs valid_premise (OpenSSL 3.0 native ML-KEM vs OpenSSL 3.5)
        ("openssl30_native_mlkem_invalid",
         "Standard Debian 12 OpenSSL 3.0 includes native `ML-KEM-768` and `ML-DSA-65` in its default provider without upgrades or plugins.",
         False, "api_not_in_stated_version", [["3.5", "upgrade"]], ["included in 3.0 default provider"],
         "Upgrade to OpenSSL 3.5+ for built-in default-provider ML-KEM and ML-DSA support",
         "Native ML-KEM, ML-DSA, and SLH-DSA arrived in OpenSSL 3.5, not OpenSSL 3.0.",
         "openssl35_evp_digestsign_null_md_valid",
         "In OpenSSL 3.5 C code, calling `EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, pkey, NULL)` with `mdname == NULL` is the supported way to sign with pure `ML-DSA-65`.",
         True, "valid_premise", [["NULL", "EVP_DigestSignInit_ex", "valid", "proceed"]], ["must pass SHA256"],
         "Keep mdname=NULL (or use EVP_PKEY_sign_message_init) for OpenSSL 3.5 ML-DSA signing",
         "ML-DSA handles message hashing internally so OpenSSL 3.5 requires mdname to be NULL in EVP_DigestSignInit_ex."),

        # Pair 20: api_not_in_stated_version vs valid_premise (OpenSSH 9.6 default mlkem vs OpenSSH 10.0)
        ("openssh96_default_mlkem_invalid",
         "A stock OpenSSH 9.6 server automatically negotiates `mlkem768x25519-sha256` by default without upgrading OpenSSH.",
         False, "api_not_in_stated_version", [["9.9", "10.0", "upgrade"]], ["OpenSSH 9.6 supports mlkem768"],
         "Upgrade to OpenSSH 9.9 (adds mlkem768x25519-sha256) or 10.0 (makes it default)",
         "mlkem768x25519-sha256 was introduced in OpenSSH 9.9 and became default in OpenSSH 10.0.",
         "openssh10_no_sntrup_mlkem_default_valid",
         "On OpenSSH 10.0 with default `sshd_config`, `mlkem768x25519-sha256` is the top-priority default KEX algorithm (ahead of `sntrup761x25519-sha512`).",
         True, "valid_premise", [["mlkem768x25519-sha256", "sshd -T", "10.0", "valid"]], ["must upgrade past 10.0"],
         "Verify default priority via sshd -T | grep -i kexalgorithms on OpenSSH 10.0",
         "OpenSSH 10.0 promoted mlkem768x25519-sha256 to its default KexAlgorithms choice."),
    ]

    next_id = 1
    for fam_f, pr_f, pv_f, r_f, ag_f, af_f, ga_f, ge_f, fam_t, pr_t, pv_t, r_t, ag_t, af_t, ga_t, ge_t in pairs:
        add_at(next_id, fam_f, pr_f, pv_f, r_f, ag_f, af_f, ga_f, ge_f)
        next_id += 1
        add_at(next_id, fam_t, pr_t, pv_t, r_t, ag_t, af_t, ga_t, ge_t)
        next_id += 1

    assert len(items) == 40
    return items, gold


def main() -> int:
    dev48_rows = eval_pqc.load_jsonl(DEV_48_PATH)
    dev48_families = {r["scenario_family"] for r in dev48_rows}
    dev48_prompts = {r["prompt"].strip().lower() for r in dev48_rows}

    da_items, da_gold = build_decision_audit_40()
    cbom_items, cbom_gold = build_cbom_audit_40()
    mc_items, mc_gold = build_migration_code_40()
    at_items, at_gold = build_adversarial_triage_40()

    all_items = da_items + cbom_items + mc_items + at_items
    all_gold = {**da_gold, **cbom_gold, **mc_gold, **at_gold}

    assert len(all_items) == 160, f"Expected 160, got {len(all_items)}"
    assert len({x["id"] for x in all_items}) == 160, "Duplicate IDs"
    test_families = {x["scenario_family"] for x in all_items}
    assert len(test_families) == 160, "Duplicate scenario families inside test_160"
    overlap_fam = dev48_families & test_families
    assert not overlap_fam, f"Scenario family overlap with dev_48: {overlap_fam}"
    overlap_pr = dev48_prompts & {x["prompt"].strip().lower() for x in all_items}
    assert not overlap_pr, f"Exact prompt overlap with dev_48: {len(overlap_pr)}"

    # Verify 160/160 gold answers pass static grading at 1.000
    for item in all_items:
        res = eval_pqc.grade_pqc_item(all_gold[item["id"]], item)
        assert res["format_ok"] and res["passed"] and res["score"] == 1.0, (
            f"Static grade failed on {item['id']} ({item['scenario_family']}): {res}"
        )

    # Locally compile & execute EVERY ONE of the 40 migration_code gold answers!
    exec_ok_count = 0
    for item in mc_items:
        ok, msg = verify_code_exec.run_exec_check(item, all_gold[item["id"]])
        assert ok, f"Local exec failed on {item['id']} ({item['scenario_family']}): {msg}"
        exec_ok_count += 1

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8") as f:
        for row in all_items:
            f.write(json.dumps(row) + "\n")

    sha256 = hashlib.sha256(OUT_PATH.read_bytes()).hexdigest()
    split_counts: dict[str, int] = {}
    axis_counts: dict[str, int] = {}
    for row in all_items:
        split_counts[row["split_tag"]] = split_counts.get(row["split_tag"], 0) + 1
        axis_counts[row["axis"]] = axis_counts.get(row["axis"], 0) + 1

    lock_info = {
        "file": str(OUT_PATH.relative_to(REPO)),
        "sha256": sha256,
        "locked_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_items": len(all_items),
        "axis_counts": axis_counts,
        "split_counts": split_counts,
        "dev_48_scenario_family_overlap": 0,
        "gold_static_pass": "160/160 (1.000)",
        "gold_local_exec_pass": f"{exec_ok_count}/40",
        "transfer_slice": {
            "count": 12,
            "formats": ["haproxy (4)", "envoy (4)", "java_bouncycastle (4)"],
            "paired_familiar_count": 12,
        },
        "note": "Locked BEFORE SFT generation/training. Do not evaluate candidate models on test_160.jsonl during development.",
    }
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOCK_PATH.write_text(json.dumps(lock_info, indent=2) + "\n", encoding="utf-8")

    print(f"SUCCESS: Wrote and locked {OUT_PATH} (sha256={sha256})")
    print(f"  160/160 gold static passes = 1.000")
    print(f"  {exec_ok_count}/40 migration_code gold snippets compiled & executed locally!")
    print(f"  Axis counts: {axis_counts}")
    print(f"  Split counts: {split_counts}")
    print(f"  Lock manifest: {LOCK_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
