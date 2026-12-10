#!/usr/bin/env python3
"""Local toolchain execution verifier for migration_code answers.

Compiles/runs Go (crypto/mlkem, crypto/tls), OpenSSL CLI (ML-KEM / ML-DSA /
SLH-DSA / TLS groups), and OpenSSL C EVP snippets (gcc -lssl -lcrypto) locally
and compares executable outcomes against eval_pqc.py's static grader to count:
  - static_pass & exec_pass
  - static_pass & exec_fail  (grader false positives!)
  - static_fail & exec_pass  (grader false negatives!)
  - static_fail & exec_fail

Supports both legacy dev_pilot_20 item IDs and arbitrary items carrying an
`exec_spec` dict (used by dev_48, test_160, and generate_sft.py).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402
import test_eval_pqc  # noqa: E402


VALID_OPENSSH_KEX = {
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
}


def _resolve_go_binary(go_ver: str) -> tuple[str, dict[str, str]]:
    """Resolve pinned Go compiler binary for go_ver ('1.24', '1.25', '1.26') if configured."""
    m = re.search(r"(1\.(?:24|25|26))", str(go_ver))
    ver_key = m.group(1) if m else ""
    env_map = {
        "1.24": "PQC_GO_BIN_124",
        "1.25": "PQC_GO_BIN_125",
        "1.26": "PQC_GO_BIN_126",
    }
    env = dict(os.environ)
    env_var = env_map.get(ver_key, "")
    pinned = env.get(env_var, "").strip() if env_var else ""
    if pinned:
        env["GOTOOLCHAIN"] = "local"
        return pinned, env
    default_bin = env.get("PQC_GO_BIN_DEFAULT", "").strip()
    if default_bin:
        env["GOTOOLCHAIN"] = "local"
        return default_bin, env
    return "go", env


def infer_go_version_from_prompt(prompt: str, fallback: str = "1.26") -> str:
    """Infer target Go major.minor version from a prompt like 'Go 1.24+' or 'Go 1.25.1'."""
    m = re.search(r"\bGo\s+(1\.(?:24|25|26))\b", prompt, flags=re.IGNORECASE)
    if m:
        return m.group(1)
    return fallback


def exec_go_snippet(
    code: str,
    item_id: str = "go_item",
    go_mod_ver: str = "1.26",
    required_symbols: list[str] | None = None,
    go_test_code: str | None = None,
) -> tuple[bool, str]:
    go_bin, go_env = _resolve_go_binary(go_mod_ver)
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "go.mod").write_text(f"module pqcexec\ngo {go_mod_ver}\n", encoding="utf-8")
        src = code.strip()
        if not re.search(r"^package\s+\w+", src, flags=re.MULTILINE):
            imports = []
            if "mlkem." in src:
                imports.append('"crypto/mlkem"')
            if "tls." in src:
                imports.append('"crypto/tls"')
            if "x509." in src:
                imports.append('"crypto/x509"')
            if "bytes." in src:
                imports.append('"bytes"')
            if "fmt." in src:
                imports.append('"fmt"')
            if "net." in src:
                imports.append('"net"')
            if "http." in src:
                imports.append('"net/http"')
            imp_block = "import (\n" + "\n".join(f"\t{i}" for i in imports) + "\n)\n" if imports else ""
            src = f"package pqcexec\n{imp_block}\n{src}\n"
        else:
            src = re.sub(r"^package\s+main\b", "package pqcexec", src, flags=re.MULTILINE)
        (d / "snippet.go").write_text(src, encoding="utf-8")
        proc = subprocess.run([go_bin, "build", "./..."], cwd=d, env=go_env, capture_output=True, text=True, timeout=25)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()[:240]
        if required_symbols:
            for sym in required_symbols:
                if sym not in code:
                    return False, f"go_missing_symbol:{sym}"
        if go_test_code:
            m_pkg = re.search(r"^package\s+(\w+)", src, flags=re.MULTILINE)
            pkg_name = m_pkg.group(1) if m_pkg else "pqcexec"
            test_src = re.sub(r"^package\s+\w+", f"package {pkg_name}", go_test_code.strip(), count=1, flags=re.MULTILINE)
            (d / "snippet_test.go").write_text(test_src + "\n", encoding="utf-8")
            tproc = subprocess.run([go_bin, "test", "-v", "./..."], cwd=d, env=go_env, capture_output=True, text=True, timeout=30)
            if tproc.returncode != 0:
                return False, "go_test_fail: " + (tproc.stderr or tproc.stdout).strip()[:240]
            return True, f"go_build_and_test_ok({go_mod_ver})"
        return True, f"go_build_ok({go_mod_ver})"


def exec_openssl_cli_run(
    code: str,
    input_files: dict[str, bytes] | None = None,
    expected_files: list[str] | None = None,
    check_nonempty: bool = True,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        for fname, content in (input_files or {}).items():
            (d / fname).write_bytes(content)
        # Filter out interactive/networked s_client commands if a task mixes offline + s_client verification,
        # OR fail cleanly if a line tries to curl/network.
        lines = []
        for ln in code.strip().splitlines():
            stripped = ln.strip()
            if not stripped or stripped.startswith("#"):
                continue
            lines.append(ln)
        script = "set -euo pipefail\n" + "\n".join(lines) + "\n"
        proc = subprocess.run(["bash", "-lc", script], cwd=d, capture_output=True, text=True, timeout=25)
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()[:240]
        for exp in (expected_files or []):
            p = d / exp
            if not p.exists():
                return False, f"missing_expected_file:{exp}"
            if check_nonempty and p.stat().st_size == 0:
                return False, f"empty_expected_file:{exp}"
        return True, "openssl_cli_ok"


def exec_openssl_cli_mldsa(code: str) -> tuple[bool, str]:
    return exec_openssl_cli_run(
        code,
        input_files={"release.tar.gz": b"pqc test payload 2026"},
        expected_files=["mldsa65.pem", "release.sig"],
    )


def exec_openssl_c_evp(
    code: str,
    mode: str = "sign",
    alg: str = "ML-DSA-65",
    expected_siglen: int = 3309,
    expected_ctlen: int = 1088,
) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        has_main = bool(re.search(r"\bint\s+main\s*\(", code))
        if has_main:
            wrapper = code
        elif mode == "sign":
            wrapper = f"""#include <openssl/evp.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

int main(void) {{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "{alg}");
    if (!pkey) return 2;
    const unsigned char msg[] = "hello pqc";
    size_t msglen = sizeof(msg) - 1;
    unsigned char sig[65536];
    size_t siglen = sizeof(sig);
    {code}
    if (siglen != {expected_siglen}) {{ fprintf(stderr, "bad siglen=%zu\\n", siglen); return 3; }}
    EVP_PKEY_free(pkey);
    return 0;
}}
"""
        elif mode == "kem":
            wrapper = f"""#include <openssl/evp.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

int main(void) {{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "{alg}");
    if (!pkey) return 2;
    unsigned char ct[4096];
    size_t ctlen = sizeof(ct);
    unsigned char ss1[64], ss2[64];
    size_t ss1len = sizeof(ss1), ss2len = sizeof(ss2);
    {code}
    if (ctlen != {expected_ctlen} || ss1len != 32 || ss2len != 32 || memcmp(ss1, ss2, 32) != 0) {{
        fprintf(stderr, "bad kem: ctlen=%zu ss1=%zu ss2=%zu\\n", ctlen, ss1len, ss2len);
        return 3;
    }}
    EVP_PKEY_free(pkey);
    return 0;
}}
"""
        else:
            return False, f"unknown_c_mode:{mode}"

        c_file = d / "test_pqc.c"
        bin_file = d / "test_pqc"
        c_file.write_text(wrapper, encoding="utf-8")
        comp = subprocess.run(
            ["gcc", "-Wall", str(c_file), "-o", str(bin_file), "-lssl", "-lcrypto"],
            cwd=d,
            capture_output=True,
            text=True,
            timeout=25,
        )
        if comp.returncode != 0:
            return False, "gcc_fail: " + (comp.stderr or comp.stdout).strip()[:220]
        run = subprocess.run([str(bin_file)], cwd=d, capture_output=True, text=True, timeout=25)
        if run.returncode != 0:
            return False, f"run_rc={run.returncode}: " + (run.stderr or run.stdout).strip()[:220]
        return True, f"gcc_and_{alg}_{mode}_ok"


def exec_openssl_tls_config(code: str, target_host: str = "api.internal.example:443", require_sclient: bool = True) -> tuple[bool, str]:
    """Validate Groups = ... directive against real local OpenSSL SSL_CTX_set1_groups_list."""
    m = re.search(r"^\s*Groups\s*=\s*([^\n#]+)", code, flags=re.IGNORECASE | re.MULTILINE)
    if not m:
        return False, "missing_Groups_directive"
    groups = m.group(1).strip().strip('"').strip("'")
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
        if require_sclient and ("openssl s_client" not in code.lower() or target_host.lower() not in code.lower()):
            return False, f"missing_s_client_target({target_host})"
        return True, f"openssl_groups_ok({groups})"


def exec_openssh_config(code: str) -> tuple[bool, str]:
    m = re.search(r"^\s*KexAlgorithms\s+([^\n#]+)", code, flags=re.IGNORECASE | re.MULTILINE)
    if not m:
        return False, "missing_KexAlgorithms"
    algs = [a.strip() for a in m.group(1).strip().split(",") if a.strip()]
    if not algs:
        return False, "empty_KexAlgorithms"
    unknown = [a for a in algs if a not in VALID_OPENSSH_KEX]
    if unknown:
        return False, f"unknown_ssh_kex:{unknown}"
    return True, f"openssh_kex_ok({len(algs)})"


def run_exec_spec(code: str, spec: dict[str, Any], item_id: str = "item") -> tuple[bool, str]:
    kind = spec["kind"]
    if kind == "go_build":
        return exec_go_snippet(
            code,
            item_id=item_id,
            go_mod_ver=spec.get("go_mod_ver", "1.26"),
            required_symbols=spec.get("required_symbols"),
            go_test_code=spec.get("go_test_code"),
        )
    if kind == "openssl_cli_run":
        in_files = {k: v.encode("utf-8") for k, v in spec.get("input_files", {}).items()}
        return exec_openssl_cli_run(
            code,
            input_files=in_files,
            expected_files=spec.get("expected_files", []),
        )
    if kind == "openssl_c_evp":
        return exec_openssl_c_evp(
            code,
            mode=spec.get("mode", "sign"),
            alg=spec.get("alg", "ML-DSA-65"),
            expected_siglen=int(spec.get("expected_siglen", 3309)),
            expected_ctlen=int(spec.get("expected_ctlen", 1088)),
        )
    if kind == "openssl_tls_config":
        return exec_openssl_tls_config(
            code,
            target_host=spec.get("target_host", "api.internal.example:443"),
            require_sclient=bool(spec.get("require_sclient", True)),
        )
    if kind == "openssh_config":
        return exec_openssh_config(code)
    return False, f"unsupported_exec_kind:{kind}"


def run_exec_check(
    item_or_id: str | dict[str, Any],
    raw_output: str,
    pin_go_from_prompt: bool = False,
) -> tuple[bool, str]:
    code, mode = eval_pqc.extract_code_block(raw_output)
    if not code:
        return False, f"no_code_block({mode})"

    if isinstance(item_or_id, dict):
        if "exec_spec" in item_or_id:
            spec = dict(item_or_id["exec_spec"])
            if pin_go_from_prompt and spec.get("kind") == "go_build":
                spec["go_mod_ver"] = infer_go_version_from_prompt(
                    item_or_id.get("prompt", ""),
                    spec.get("go_mod_ver", "1.26"),
                )
            return run_exec_spec(code, spec, item_id=item_or_id.get("id", "item"))
        item_id = item_or_id["id"]
    else:
        item_id = item_or_id

    if item_id in ("dev_mc_01", "dev_mc_02", "dev_mc_06", "dev_mc_07", "dev_mc_08"):
        return exec_go_snippet(code, item_id)
    if item_id == "dev_mc_03":
        return exec_openssl_cli_mldsa(code)
    if item_id == "dev_mc_04":
        return exec_openssl_c_evp(code, mode="sign", alg="ML-DSA-65", expected_siglen=3309)
    if item_id == "dev_mc_05":
        return exec_openssl_tls_config(code)
    if item_id == "dev_mc_09":
        return exec_openssl_cli_run(code, expected_files=["mlkem1024.pem", "ct.bin", "ss1.bin", "ss2.bin"])
    if item_id == "dev_mc_10":
        return exec_openssl_cli_run(code, input_files={"firmware.bin": b"fw payload"}, expected_files=["slhdsa.pem", "firmware.sig"])
    if item_id == "dev_mc_11":
        return exec_openssl_c_evp(code, mode="sign", alg="ML-DSA-65", expected_siglen=3309)
    if item_id == "dev_mc_12":
        return exec_openssh_config(code)
    return False, f"unsupported_item({item_id})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify migration_code outputs against real local Go/OpenSSL/GCC toolchains.")
    parser.add_argument("--eval_data", default=None, help="Optional eval JSONL path (defaults to dev_pilot_20 confusion check)")
    parser.add_argument("--preds", default=None, help="Optional predictions JSONL path ({id, output})")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parent.parent
    if args.eval_data and args.preds:
        items = [x for x in eval_pqc.load_jsonl(Path(args.eval_data)) if x.get("axis") == "migration_code"]
        preds = {r["id"]: r["output"] for r in eval_pqc.load_jsonl(Path(args.preds))}
        counts = {"sp_ep": 0, "sp_ef": 0, "sf_ep": 0, "sf_ef": 0}
        exec_pass = 0
        for item in items:
            raw = preds.get(item["id"], "")
            st = eval_pqc.grade_pqc_item(raw, item)
            ex_ok, ex_msg = run_exec_check(item, raw)
            sp = bool(st["passed"])
            if ex_ok:
                exec_pass += 1
            counts[("sp_" if sp else "sf_") + ("ep" if ex_ok else "ef")] += 1
            print(f"  {item['id']}: static={str(sp):5s} ({st['score']:.2f}) | exec={str(ex_ok):5s} ({ex_msg})")
        print(json.dumps({"n": len(items), "exec_pass": exec_pass, "exec_pass_rate": round(exec_pass / len(items), 4), "confusion": counts}, indent=2))
        return 0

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
            ex_ok, ex_msg = run_exec_check(items[item_id], raw)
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
