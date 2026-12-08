#!/usr/bin/env python3
"""Local toolchain execution verifier for migration_code answers.

Compiles/runs Go (crypto/mlkem, crypto/tls), OpenSSL CLI (ML-DSA / TLS config),
and OpenSSL C EVP snippets (gcc -lssl -lcrypto) locally and compares executable
outcomes against eval_pqc.py's static grader to count:
  - static_pass & exec_pass
  - static_pass & exec_fail  (grader false positives!)
  - static_fail & exec_pass  (grader false negatives!)
  - static_fail & exec_fail
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import test_eval_pqc  # noqa: E402


def exec_go_snippet(code: str, item_id: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "go.mod").write_text("module pqcexec\ngo 1.25\n", encoding="utf-8")
        src = code.strip()
        if not re.search(r"^package\s+\w+", src, flags=re.MULTILINE):
            imports = []
            if "mlkem." in src:
                imports.append('"crypto/mlkem"')
            if "tls." in src:
                imports.append('"crypto/tls"')
            imp_block = "import (\n" + "\n".join(f"\t{i}" for i in imports) + "\n)\n" if imports else ""
            src = f"package pqcexec\n{imp_block}\n{src}\n"
        else:
            src = re.sub(r"^package\s+main\b", "package pqcexec", src, flags=re.MULTILINE)
        (d / "snippet.go").write_text(src, encoding="utf-8")
        proc = subprocess.run(["go", "build", "./..."], cwd=d, capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()[:240]
        return True, "go_build_ok"


def exec_openssl_cli_mldsa(code: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "release.tar.gz").write_bytes(b"pqc test payload 2026")
        script = "set -euo pipefail\n" + code.strip() + "\n"
        proc = subprocess.run(["bash", "-lc", script], cwd=d, capture_output=True, text=True, timeout=20)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()[:240]
        if not (d / "mldsa65.pem").exists() or not (d / "release.sig").exists():
            return False, "missing_expected_output_files"
        return True, "openssl_cli_ok"


def exec_openssl_c_evp(code: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        wrapper = f"""#include <openssl/evp.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

int main(void) {{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
    if (!pkey) return 2;
    const unsigned char msg[] = "hello pqc";
    size_t msglen = sizeof(msg) - 1;
    unsigned char sig[8192];
    size_t siglen = sizeof(sig);
    {code}
    if (siglen != 3309) {{ fprintf(stderr, "bad siglen=%zu\\n", siglen); return 3; }}
    EVP_PKEY_free(pkey);
    return 0;
}}
"""
        c_file = d / "test_sign.c"
        bin_file = d / "test_sign"
        c_file.write_text(wrapper, encoding="utf-8")
        comp = subprocess.run(
            ["gcc", "-Wall", str(c_file), "-o", str(bin_file), "-lssl", "-lcrypto"],
            cwd=d,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if comp.returncode != 0:
            return False, "gcc_fail: " + (comp.stderr or comp.stdout).strip()[:220]
        run = subprocess.run([str(bin_file)], cwd=d, capture_output=True, text=True, timeout=20)
        if run.returncode != 0:
            return False, f"run_rc={run.returncode}: " + (run.stderr or run.stdout).strip()[:220]
        return True, "gcc_and_mldsa65_sign_3309B_ok"


def exec_openssl_tls_config(code: str) -> tuple[bool, str]:
    """Validate Groups = ... directive against real local OpenSSL s_server / s_client or SSL_CTX_set1_groups_list."""
    m = re.search(r"^\s*Groups\s*=\s*([^\n#]+)", code, flags=re.IGNORECASE | re.MULTILINE)
    if not m:
        return False, "missing_Groups_directive"
    groups = m.group(1).strip().strip('"').strip("'")
    # Compile tiny C check calling SSL_CTX_set1_groups_list(ctx, groups) on real OpenSSL!
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        c_src = f"""#include <openssl/ssl.h>
#include <stdio.h>
int main(void) {{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return 2;
    int ok = SSL_CTX_set1_groups_list(ctx, "{groups}");
    SSL_CTX_free(ctx);
    return ok == 1 ? 0 : 3;
}}
"""
        (d / "chk.c").write_text(c_src, encoding="utf-8")
        comp = subprocess.run(["gcc", str(d / "chk.c"), "-o", str(d / "chk"), "-lssl", "-lcrypto"], capture_output=True, text=True)
        if comp.returncode != 0:
            return False, "gcc_fail"
        run = subprocess.run([str(d / "chk")], capture_output=True, text=True)
        if run.returncode != 0:
            return False, f"SSL_CTX_set1_groups_list rejected '{groups}'"
        # Also confirm s_client command references api.internal.example:443
        if "openssl s_client" not in code.lower() or "api.internal.example:443" not in code.lower():
            return False, "missing_s_client_target"
        return True, f"openssl_groups_ok({groups})"


def run_exec_check(item_id: str, raw_output: str) -> tuple[bool, str]:
    code, mode = eval_pqc.extract_code_block(raw_output)
    if not code:
        return False, f"no_code_block({mode})"
    if item_id in ("dev_mc_01", "dev_mc_02"):
        return exec_go_snippet(code, item_id)
    if item_id == "dev_mc_03":
        return exec_openssl_cli_mldsa(code)
    if item_id == "dev_mc_04":
        return exec_openssl_c_evp(code)
    if item_id == "dev_mc_05":
        return exec_openssl_tls_config(code)
    return False, f"unsupported_item({item_id})"


def main() -> int:
    repo = Path(__file__).resolve().parent.parent
    items = {x["id"]: x for x in eval_pqc.load_jsonl(repo / "pqc/data/dev_pilot_20.jsonl")}
    mc_ids = ["dev_mc_01", "dev_mc_02", "dev_mc_03", "dev_mc_04", "dev_mc_05"]

    sources: list[tuple[str, dict[str, str]]] = [
        ("GOLD", {i: test_eval_pqc.GOLD_MOCKS[i] for i in mc_ids}),
    ]
    for mode in ("base", "prompted"):
        p = repo / f"pqc/.cache/pilot_day1_v2/{mode}/preds.jsonl"
        if p.exists():
            rows = [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
            sources.append((f"V2_{mode.upper()}", {r["id"]: r["output"] for r in rows if r["id"] in mc_ids}))

    counts = {"sp_ep": 0, "sp_ef": 0, "sf_ep": 0, "sf_ef": 0}
    for label, preds in sources:
        print(f"\n=== {label} ===")
        for item_id in mc_ids:
            raw = preds[item_id]
            st = eval_pqc.grade_pqc_item(raw, items[item_id])
            ex_ok, ex_msg = run_exec_check(item_id, raw)
            sp = bool(st["passed"])
            if label != "GOLD":
                key = ("sp_" if sp else "sf_") + ("ep" if ex_ok else "ef")
                counts[key] += 1
            flag = ""
            if sp and not ex_ok:
                flag = "  <-- STATIC_PASS / EXEC_FAIL!"
            elif (not sp) and ex_ok:
                flag = "  <-- STATIC_FAIL / EXEC_PASS!"
            print(f"  {item_id}: static={str(sp):5s} ({st['score']:.2f}) | exec={str(ex_ok):5s} ({ex_msg}){flag}")

    print("\n=== MODEL SAMPLES CONFUSION MATRIX (Base + Prompted v2, n=10) ===")
    print(f"  static_pass & exec_pass : {counts['sp_ep']}")
    print(f"  static_pass & exec_fail : {counts['sp_ef']}  (grader false positives)")
    print(f"  static_fail & exec_pass : {counts['sf_ep']}  (grader false negatives)")
    print(f"  static_fail & exec_fail : {counts['sf_ef']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
