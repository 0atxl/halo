#!/usr/bin/env python3
"""Scrape authoritative Post-Quantum Cryptography (PQC) primary documentation
via the Firecrawl v1 REST API into a local gitignored cache (pqc/.cache/docs/).

Usage:
    python3 pqc/scrape_docs.py
    python3 pqc/scrape_docs.py --only openssl_mlkem go_mlkem
    python3 pqc/scrape_docs.py --force
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = REPO_ROOT / "pqc" / ".cache" / "docs"
MANIFEST_PATH = REPO_ROOT / "pqc" / ".cache" / "manifest.json"
FIRECRAWL_SCRAPE_URL = "https://api.firecrawl.dev/v1/scrape"

SOURCES: list[dict[str, str]] = [
    # --- NIST PQC Standards ---
    {
        "id": "nist_fips_203",
        "category": "nist",
        "title": "NIST FIPS 203 (ML-KEM) Publication Page",
        "url": "https://csrc.nist.gov/pubs/fips/203/final",
    },
    {
        "id": "nist_fips_204",
        "category": "nist",
        "title": "NIST FIPS 204 (ML-DSA) Publication Page",
        "url": "https://csrc.nist.gov/pubs/fips/204/final",
    },
    {
        "id": "nist_fips_205",
        "category": "nist",
        "title": "NIST FIPS 205 (SLH-DSA) Publication Page",
        "url": "https://csrc.nist.gov/pubs/fips/205/final",
    },
    {
        "id": "nist_ir_8547",
        "category": "nist",
        "title": "NIST IR 8547 Transition to Post-Quantum Cryptography Standards",
        "url": "https://csrc.nist.gov/pubs/ir/8547/ipd",
    },
    # --- OpenSSL 3.5+ Native PQC Docs ---
    {
        "id": "openssl_3_5_migration",
        "category": "openssl",
        "title": "OpenSSL 3.5 Migration Guide",
        "url": "https://docs.openssl.org/3.5/man7/migration_guide/",
    },
    {
        "id": "openssl_mlkem",
        "category": "openssl",
        "title": "OpenSSL 3.5 EVP_KEM-ML-KEM",
        "url": "https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/",
    },
    {
        "id": "openssl_mldsa",
        "category": "openssl",
        "title": "OpenSSL 3.5 EVP_SIGNATURE-ML-DSA",
        "url": "https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/",
    },
    {
        "id": "openssl_slhdsa",
        "category": "openssl",
        "title": "OpenSSL 3.5 EVP_SIGNATURE-SLH-DSA",
        "url": "https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/",
    },
    {
        "id": "openssl_tls_groups",
        "category": "openssl",
        "title": "OpenSSL 3.5 SSL_CTX_set1_curves / TLS Groups",
        "url": "https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/",
    },
    {
        "id": "openssl_s_client",
        "category": "openssl",
        "title": "OpenSSL 3.5 openssl-s_client",
        "url": "https://docs.openssl.org/3.5/man1/openssl-s_client/",
    },
    # --- Go 1.24-1.26 Native PQC Docs ---
    {
        "id": "go_1_24_release",
        "category": "go",
        "title": "Go 1.24 Release Notes",
        "url": "https://go.dev/doc/go1.24",
    },
    {
        "id": "go_1_25_release",
        "category": "go",
        "title": "Go 1.25 Release Notes (ConnectionState.CurveID)",
        "url": "https://go.dev/doc/go1.25",
    },
    {
        "id": "go_1_26_release",
        "category": "go",
        "title": "Go 1.26 Release Notes (SecP256r1MLKEM768/SecP384r1MLKEM1024)",
        "url": "https://go.dev/doc/go1.26",
    },
    {
        "id": "go_mlkem",
        "category": "go",
        "title": "Go crypto/mlkem Standard Library Docs (latest)",
        "url": "https://pkg.go.dev/crypto/mlkem",
    },
    {
        "id": "go_tls",
        "category": "go",
        "title": "Go crypto/tls Standard Library Docs (latest; pair with go1.24/1.25/1.26 release notes for version gating)",
        "url": "https://pkg.go.dev/crypto/tls",
    },
    # --- OpenSSH 9.9 / 10.0 PQC KEX ---
    {
        "id": "openssh_9_9",
        "category": "openssh",
        "title": "OpenSSH 9.9 Release Notes",
        "url": "https://www.openssh.com/txt/release-9.9",
    },
    {
        "id": "openssh_10_0",
        "category": "openssh",
        "title": "OpenSSH 10.0 Release Notes",
        "url": "https://www.openssh.com/txt/release-10.0",
    },
    # --- IETF / Cloudflare / Government Advisories ---
    {
        "id": "ietf_tls_ecdhe_mlkem",
        "category": "tls",
        "title": "IETF draft-ietf-tls-ecdhe-mlkem",
        "url": "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/",
    },
    {
        "id": "cloudflare_pqc",
        "category": "tls",
        "title": "Cloudflare Post-Quantum Cryptography Docs",
        "url": "https://developers.cloudflare.com/ssl/post-quantum-cryptography/",
    },
    {
        "id": "whitehouse_2026_12_statement",
        "category": "advisory",
        "title": "Joint ONCD/NSA/CISA Dec 2026 Encryption Statement",
        "url": "https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf",
    },
    {
        "id": "nsa_cnsa_2_0_faq",
        "category": "advisory",
        "title": "NSA CNSA 2.0 FAQ v2.2",
        "url": "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF",
    },
]


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k and k not in os.environ:
            os.environ[k] = v


def firecrawl_scrape(url: str, api_key: str, timeout: int = 90) -> dict:
    payload = json.dumps(
        {
            "url": url,
            "formats": ["markdown"],
            "onlyMainContent": True,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        FIRECRAWL_SCRAPE_URL,
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Scrape PQC primary docs with Firecrawl")
    parser.add_argument("--only", nargs="*", help="Only scrape specific source IDs")
    parser.add_argument("--force", action="store_true", help="Re-scrape even if cached")
    parser.add_argument("--delay", type=float, default=6.5, help="Delay between requests (seconds)")
    args = parser.parse_args()

    load_dotenv(REPO_ROOT / ".env")
    api_key = os.environ.get("FIRECRAWL_API_KEY", "").strip()
    if not api_key:
        print("ERROR: FIRECRAWL_API_KEY not found in environment or .env", file=sys.stderr)
        return 1

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict] = {}
    if MANIFEST_PATH.exists():
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    targets = SOURCES
    if args.only:
        wanted = set(args.only)
        targets = [s for s in SOURCES if s["id"] in wanted]
        missing = wanted - {s["id"] for s in targets}
        if missing:
            print(f"ERROR: unknown source IDs: {sorted(missing)}", file=sys.stderr)
            return 1

    ok = 0
    failed = 0
    for idx, src in enumerate(targets, 1):
        out_path = CACHE_DIR / f"{src['id']}.md"
        if out_path.exists() and out_path.stat().st_size > 200 and not args.force:
            print(f"[{idx}/{len(targets)}] CACHED  {src['id']} ({out_path.stat().st_size} bytes)")
            ok += 1
            continue

        print(f"[{idx}/{len(targets)}] SCRAPE  {src['id']} <- {src['url']}", flush=True)
        for attempt in range(1, 4):
            try:
                res = firecrawl_scrape(src["url"], api_key)
                if not res.get("success"):
                    raise RuntimeError(f"Firecrawl success=False: {res.get('error')}")
                data = res.get("data") or {}
                md = data.get("markdown") or ""
                if not md.strip():
                    raise RuntimeError("Empty markdown returned")
                out_path.write_text(md, encoding="utf-8")
                manifest[src["id"]] = {
                    "id": src["id"],
                    "category": src["category"],
                    "title": src["title"],
                    "url": src["url"],
                    "scraped_at": datetime.now(timezone.utc).isoformat(),
                    "chars": len(md),
                    "status_code": (data.get("metadata") or {}).get("statusCode"),
                    "file": str(out_path.relative_to(REPO_ROOT)),
                }
                MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
                print(f"           OK ({len(md):,} chars)", flush=True)
                ok += 1
                break
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", errors="replace")[:300]
                if e.code == 429 and attempt < 3:
                    wait_s = 35
                    print(f"           HTTP 429 rate-limited (attempt {attempt}/3), waiting {wait_s}s...", flush=True)
                    time.sleep(wait_s)
                    continue
                print(f"           FAIL HTTP {e.code}: {body}", file=sys.stderr, flush=True)
                failed += 1
                break
            except Exception as e:
                print(f"           FAIL {e}", file=sys.stderr, flush=True)
                failed += 1
                break

        if idx < len(targets):
            time.sleep(args.delay)

    print(f"\nDone: {ok} succeeded, {failed} failed. Manifest: {MANIFEST_PATH}")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
