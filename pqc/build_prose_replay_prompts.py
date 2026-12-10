#!/usr/bin/env python3
"""Build 120 concise general instruction-following, prose, debugging, SQL/Git/Linux,
and lightweight JSON/bullet prompts for self-distilling Base Ministral-3-8B replay.

Strictly disjoint from general_100.jsonl, dev_48.jsonl, test_160.jsonl, and PQC topics.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
OUT_PATH = REPO / "pqc" / ".cache" / "prose_replay_prompts.jsonl"

FORBIDDEN_PQC_RE = re.compile(
    r"\b(?:ml-kem|ml-dsa|slh-dsa|kyber|dilithium|sphincs|post-quantum|pqc|fips\s*20[345]|cnsa|tlsmlkem|x25519mlkem|haproxy|envoy|bouncycastle)\b",
    flags=re.IGNORECASE,
)


def ngrams_8(text: str) -> set[str]:
    toks = re.sub(r"[^a-z0-9\s]", " ", text.lower()).split()
    if len(toks) < 8:
        return {" ".join(toks)} if toks else set()
    return {" ".join(toks[i : i + 8]) for i in range(len(toks) - 7)}


def jaccard(a: set[str], b: set[str]) -> float:
    return (len(a & b) / len(a | b)) if (a and b) else 0.0


def build_prompts() -> list[dict[str, Any]]:
    raw_specs: list[tuple[str, dict[str, Any]]] = [
        # 1-20: Concise technical explanations & software engineering comparisons
        ("Explain in 3 concise bullet points why database connection pooling reduces tail latency in web services.", {"min_bullets": 3}),
        ("Summarize the practical trade-offs between optimistic locking and pessimistic row locking in PostgreSQL in under 150 words.", {}),
        ("Why does setting `Cache-Control: no-store` differ from `Cache-Control: no-cache` in HTTP? Answer concisely.", {}),
        ("In Linux systems administration, briefly explain the difference between a hard link and a symbolic link.", {}),
        ("List four common causes of out-of-memory (OOM) kills in containerized JVM or Python services and one mitigation per item.", {"min_bullets": 4}),
        ("Explain what idempotency keys solve in distributed payment retry APIs in 4-5 sentences.", {}),
        ("Compare `git merge --squash` vs `git rebase` when cleaning up a feature branch before integrating into main.", {}),
        ("Why should production Python services avoid mutable default arguments like `def append_item(x, items=[]):`? Show the fixed function signature.", {}),
        ("Explain in plain language how consistent hashing minimizes key movement when a cache node leaves a cluster.", {}),
        ("What problem does backpressure solve in streaming data pipelines, and what happens without it?", {}),
        ("Briefly distinguish between liveness probes and readiness probes in Kubernetes pod specs.", {}),
        ("Give three clear reasons why structured JSON application logs are easier to query than free-form syslog strings.", {"min_bullets": 3}),
        ("Why can floating-point addition `(0.1 + 0.2) == 0.3` evaluate to false in IEEE 754 arithmetic, and how should currency totals be stored instead?", {}),
        ("Compare write-through caching vs write-back caching, noting one durability risk of write-back.", {}),
        ("Explain what a database N+1 query bug looks like in an ORM endpoint and two ways to eliminate it.", {}),
        ("How does exponential backoff with jitter protect downstream servers during a regional outage?", {}),
        ("Summarize why adding an index speeds up SELECT queries but can slow down heavy INSERT/UPDATE workloads.", {}),
        ("What is the difference between process threads and an async single-threaded event loop for I/O-bound workloads?", {}),
        ("Explain why graceful shutdown handlers wait for in-flight HTTP requests before closing listening sockets.", {}),
        ("Why do time-series databases partition data into time-bounded chunks or segments instead of one giant B-tree?", {}),

        # 21-40: Debugging & incident triage reasoning
        ("A Python microservice shows steadily rising RSS memory over 12 hours while request rate stays flat. Outline a 4-step diagnostic checklist.", {"min_bullets": 4}),
        ("An NGINX reverse proxy returns `504 Gateway Timeout` only on report-export endpoints taking ~65 seconds. What settings and logs would you inspect first?", {}),
        ("A scheduled cron backup script works when run interactively in bash, but fails inside cron with `command not found`. Explain the two likeliest reasons.", {}),
        ("Explain why a SQL query with `WHERE LOWER(email) = 'alice@example.com'` might ignore a standard B-tree index on `email`, and how to fix it.", {}),
        ("Users report stale dashboard metrics immediately after a deployment even though the API returns fresh JSON. Name three client or CDN caching layers to check.", {}),
        ("A Linux host has plenty of free disk space (`df -h` shows 45% used) yet writes fail with `No space left on device`. Explain what resource is likely exhausted and how to verify it.", {}),
        ("In Git, a colleague accidentally committed large binary archives in the last commit before pushing. Give the safest steps to fix the unpushed commit.", {}),
        ("A Kubernetes worker container keeps restarting with exit code `137`. Explain what exit code 137 indicates and two root causes.", {}),
        ("Two microservices communicate over REST without timeouts configured. Explain how a slowdown in Service B causes cascading failures in Service A.", {}),
        ("A CSV importer corrupts UTF-8 accented customer names into garbled characters on Windows. Explain the encoding mismatch briefly.", {}),
        ("Why might `SELECT COUNT(*) FROM events;` run slowly in PostgreSQL MVCC compared to reading an approximate catalog estimate?", {}),
        ("A Bash deployment script kept running partial commands after `cd nonexistent_dir` failed. Which two shell options prevent silent continuation?", {}),
        ("An S3-compatible upload pipeline fails intermittently with `SlowDown` errors under peak load. Suggest two client-side fixes.", {}),
        ("Why does mounting a host directory into a Docker container as root sometimes leave build artifacts un-deletable by the CI user on Linux?", {}),
        ("A mobile client keeps timing out when switching between Wi-Fi and cellular during a long TCP stream. Briefly explain why TCP connections break across IP changes.", {}),
        ("Explain why comparing naive timestamps without timezone offsets causes off-by-one-hour bugs during Daylight Saving Time transitions.", {}),
        ("A Redis cache instance hit 100% CPU for 500ms whenever an admin dashboard ran `KEYS user:*`. What command should replace `KEYS` in production?", {}),
        ("An async web server freezes for 2 seconds whenever a specific endpoint parses a 20 MB JSON file synchronously. Why does that block unrelated requests?", {}),
        ("Explain why storing uploaded user filenames directly inside file paths without sanitization creates a path-traversal vulnerability.", {}),
        ("A Go or Python health check hits an internal endpoint that runs `SELECT 1` on Postgres, causing alert storms during brief DB pool saturation. Suggest a better split between shallow and deep health checks.", {}),

        # 41-60: SQL, Linux, Git, Regex, Data Wrangling concise how-tos
        ("Write a concise SQL query for table `orders(id, customer_id, status, amount_cents, created_at)` returning total spent per customer in 2026 for `'paid'` orders, sorted highest first (top 10).", {}),
        ("Write a one-line `find` + `xargs` or `find -exec` command on Linux to delete `.tmp` files older than 7 days inside `/var/cache/app` safely.", {}),
        ("Write a short regular expression matching semantic versions like `v1.4.2` or `12.0.3` and explain each group briefly.", {}),
        ("Explain what `git bisect start`, `git bisect bad`, and `git bisect good` accomplish during a regression investigation.", {}),
        ("Show how to inspect listening TCP ports and owning processes on Linux using `ss`, and explain three key flags.", {}),
        ("Write a concise SQL query using a window function (`ROW_NUMBER()`) to fetch the latest login row per `user_id` from `logins(user_id, logged_in_at, ip)`.", {}),
        ("Explain what `jq -r '.items[] | [.id, .status] | @tsv'` does to a JSON API response.", {}),
        ("Compare `rsync -av --delete src/ dst/` vs `cp -a src/. dst/` for synchronizing backup directories.", {}),
        ("Briefly explain what HTTP/2 multiplexing fixes compared to HTTP/1.1 persistent connections, and mention head-of-line blocking at the TCP layer.", {}),
        ("Give a clear 4-step procedure to safely add a NOT NULL column with a backfill to a busy 100M-row PostgreSQL table without locking writes.", {"min_bullets": 4}),
        ("Explain what `tar -czf archive.tar.gz -C /opt/app .` does flag by flag in under 100 words.", {}),
        ("How does `chmod 750 deploy.sh` translate into owner, group, and other permissions?", {}),
        ("What is the difference between `INNER JOIN` and filtering inside `WHERE` after a `LEFT JOIN` in SQL?", {}),
        ("Explain how `awk -F',' '$3 > 100 {sum += $3} END {print sum}' data.csv` processes a CSV file.", {}),
        ("Describe the role of a systemd unit's `Restart=on-failure` and `RestartSec=5` directives.", {}),
        ("Briefly compare YAML anchors/aliases vs JSON Schema validation for catching typos in service configs.", {}),
        ("What does `ulimit -n` inspect on Linux, and what symptom appears in web servers when this limit is too low?", {}),
        ("Explain why `.gitignore` does not stop Git from tracking a file that was already committed earlier, and show the command to untrack it without deleting the local file.", {}),
        ("Summarize the purpose of `EXPLAIN ANALYZE` vs plain `EXPLAIN` in PostgreSQL query tuning.", {}),
        ("Write a short SQL `GROUP BY ... HAVING` example finding email domains with more than 50 registered accounts in `users(id, email)`.", {}),

        # 61-80: Structured formatting (non-PQC JSON, tables, concise checklists)
        ("Return ONLY a valid compact JSON object (no markdown fences) summarizing 3 steps to prepare a weekly sprint retrospective with keys `prep`, `meeting_agenda`, and `follow_up`.", {"expect_json": True, "max_chars": 900}),
        ("Return ONLY a valid JSON object (no fences) describing an HTTP retry policy with numeric fields `max_attempts`, `initial_backoff_ms`, `backoff_multiplier`, and `retry_status_codes` (array).", {"expect_json": True, "max_chars": 600}),
        ("Return ONLY a valid JSON object (no markdown fences) converting these metrics into clean schema fields `p50_ms`, `p95_ms`, `error_rate_pct`, `status`: median latency is 42 ms, 95th percentile is 185 ms, 3 failures out of 1000 requests, system healthy.", {"expect_json": True, "max_chars": 500}),
        ("Return ONLY a valid JSON object (no fences) representing a release checklist with keys `owner` (string), `checks` (array of 4 short strings), and `rollback_ready` (boolean true).", {"expect_json": True, "max_chars": 700}),
        ("Create a crisp 4-row Markdown comparison table comparing REST, gRPC, and GraphQL across Payload Format, Transport, and Best Fit.", {}),
        ("Format a clean 5-item onboarding checklist in Markdown bullets for a new backend engineer joining a microservice repository.", {"min_bullets": 5}),
        ("Write a brief, neutral 4-sentence status update notifying stakeholders that database maintenance completed 10 minutes ahead of schedule with zero data loss.", {}),
        ("Summarize this incident note into 3 bullet points (Impact, Root Cause, Action Item): 'At 14:10 UTC, a misconfigured connection pool cap (max=5 instead of max=50) exhausted worker threads on api-west for 18 minutes, causing 12% of checkout requests to time out until config PR #412 was reverted.'", {"min_bullets": 3}),
        ("Draft a concise 3-bullet PR review comment suggesting smaller functions, input validation for negative quantities, and unit test coverage for empty arrays.", {"min_bullets": 3}),
        ("Write a short Markdown table comparing FIFO Queue, Priority Queue, and Ring Buffer across Ordering, Peek Cost, and Typical Use Case.", {}),
        ("Condense the concept of eventual consistency into two short paragraphs: one for engineers and one plain analogy for product managers.", {}),
        ("Turn these three messy log hints into a clean bulleted troubleshooting guide: 'disk 99% /var/log; rotated logs missing compress; cron logrotate paused after upgrade'.", {"min_bullets": 3}),
        ("Return ONLY a JSON object (no markdown fences) listing 3 common CSV parsing pitfalls under keys `delimiter_ambiguity`, `encoding`, and `multiline_quotes`.", {"expect_json": True, "max_chars": 800}),
        ("Return ONLY a JSON object (no fences) classifying three task priorities (`high`, `medium`, `low`) for: database corruption alert, typo in footer, slow weekly export job.", {"expect_json": True, "max_chars": 600}),
        ("Write a 4-point post-mortem template outline covering Timeline, Contributing Factors, Detection Gaps, and Preventive Actions.", {"min_bullets": 4}),
        ("Summarize the pros and cons of monorepos vs polyrepos in 4 concise bullet points (2 pros of monorepos, 2 challenges).", {"min_bullets": 4}),
        ("Draft a polite 3-sentence email declining a duplicate vendor meeting while asking them to send technical documentation by Friday.", {}),
        ("Rewrite this wordy sentence concisely without losing meaning: 'In order to facilitate the expeditious remediation of latency regressions, the engineering team implemented an automated canary rollback mechanism.'", {}),
        ("List 4 questions an engineer should ask before introducing a new external runtime dependency into a core service.", {"min_bullets": 4}),
        ("Summarize what makes an effective bug report in 4 short bullet points.", {"min_bullets": 4}),

        # 81-100: Everyday reasoning, logic, science, product & architecture trade-offs
        ("Explain why doubling a square's side length quadruples its area while octupling a cube's volume.", {}),
        ("A delivery van drives 60 km at 40 km/h and returns along the same 60 km route at 60 km/h. Why is its average speed 48 km/h instead of 50 km/h? Show the quick calculation.", {}),
        ("Briefly explain the difference between correlation and causation using an everyday example, and name one way observational bias arises.", {}),
        ("Explain why atmospheric pressure drops as altitude increases in 3-4 clear sentences.", {}),
        ("Compare lithium-ion batteries and pumped hydro storage across energy density, response time, and grid-scale suitability.", {}),
        ("Why do astronomers measure distant stellar distances in parsecs or light-years instead of kilometers?", {}),
        ("Explain in plain language how vaccines train adaptive immunity without causing full-blown disease.", {}),
        ("Contrast fiscal policy with monetary policy in terms of who sets them, main tools used, and typical implementation speed.", {}),
        ("Why does ice float on liquid water whereas most solids sink in their own melts?", {}),
        ("Explain the difference between accuracy and precision using an archery target analogy.", {}),
        ("Briefly describe how selective indexing in a search engine (inverted index) speeds up keyword lookup across millions of documents.", {}),
        ("Why does breaking a long software refactor into tiny, reversible pull requests reduce merge conflicts and review fatigue?", {}),
        ("Explain what Amdahl's Law tells us about the speedup limit when parallelizing a program that still has a 20% serial bottleneck.", {}),
        ("Contrast vertical scaling vs horizontal scaling for a stateful database service, mentioning one hard limit of each.", {}),
        ("Why is testing a backup restoration procedure regularly just as critical as running nightly backup jobs?", {}),
        ("Explain in 4 sentences how photosynthesis converts sunlight, water, and carbon dioxide into chemical energy.", {}),
        ("Why do suspension bridges incorporate expansion joints along the road deck?", {}),
        ("Briefly distinguish between mean, median, and 99th percentile (p99) when reporting website latency.", {}),
        ("What is Conway's Law in software architecture, and give one concrete example of how team boundaries show up in system APIs?", {}),
        ("Why is falsifiability considered a central criterion in experimental scientific hypotheses?", {}),

        # 101-120: General coding design, API etiquette, testing & workflow habits
        ("Compare unit tests, integration tests, and end-to-end tests along speed, determinism, and failure-localization.", {}),
        ("When designing a paginated REST endpoint, compare offset-based pagination (`?offset=100&limit=20`) vs cursor-based pagination.", {}),
        ("Explain why feature flags help decouple code deployment from feature release.", {}),
        ("What does the 'single responsibility principle' look like in practice when splitting a 600-line invoice handler?", {}),
        ("Give three practical guidelines for naming API error codes so client applications can handle failures deterministically.", {"min_bullets": 3}),
        ("Why should rate-limiting middleware return a `Retry-After` header alongside HTTP `429 Too Many Requests`?", {}),
        ("Compare environment variables vs mounted config files for supplying non-secret service tuning flags in containers.", {}),
        ("Briefly explain why database schema migrations should be backward-compatible across rolling deployments.", {}),
        ("What are three warning signs that a team's CI test suite is suffering from test flakiness rather than real regressions?", {"min_bullets": 3}),
        ("Explain the difference between mocking an external HTTP gateway vs running a local test double container during CI.", {}),
        ("Why is UTC preferred for storing server timestamps even when users view local times in the UI?", {}),
        ("Summarize the trade-off between eager loading vs lazy loading configuration assets during application startup.", {}),
        ("What does 'fail fast' mean when validating CLI arguments or YAML config files at boot time?", {}),
        ("Give three concrete tips for writing helpful docstrings or function comments that age well over time.", {"min_bullets": 3}),
        ("Why should background worker queues pass entity IDs (e.g., `order_id`) rather than huge serialized payloads when records already live in a transactional database?", {}),
        ("Compare polling vs webhooks vs Server-Sent Events (SSE) for updating a browser dashboard after an async job finishes.", {}),
        ("Explain why semantic versioning (`MAJOR.MINOR.PATCH`) helps library consumers plan dependency upgrades safely.", {}),
        ("What happens when an application catches a broad exception (`except Exception:`) and logs nothing while returning default data?", {}),
        ("List four quick sanity checks to run before rolling out a database index creation in production.", {"min_bullets": 4}),
        ("Briefly explain why reproducibility requires pinning dependency lockfiles (`uv.lock` / `package-lock.json`) rather than loose version ranges in production builds.", {}),
    ]

    assert len(raw_specs) == 120, f"Expected 120 prompts, got {len(raw_specs)}"
    seen = set()
    ref_prompts = (
        eval_pqc.load_jsonl(REPO / "pqc/data/general_100.jsonl")
        + eval_pqc.load_jsonl(REPO / "pqc/data/dev_48.jsonl")
        + eval_pqc.load_jsonl(REPO / "pqc/data/test_160.jsonl")
    )
    ref_exact = {re.sub(r"\s+", " ", x["prompt"].lower()).strip() for x in ref_prompts}
    ref_ngs = [(x["id"], ngrams_8(x["prompt"])) for x in ref_prompts]

    rows: list[dict[str, Any]] = []
    max_jac = 0.0
    for idx, (prompt, constraints) in enumerate(raw_specs, 1):
        norm = re.sub(r"\s+", " ", prompt.lower()).strip()
        assert norm not in seen, f"Duplicate prose prompt {idx}"
        seen.add(norm)
        assert not FORBIDDEN_PQC_RE.search(prompt), f"PQC/transfer keyword found in prompt {idx}: {prompt}"
        assert norm not in ref_exact, f"Exact match with eval in prompt {idx}"
        ng = ngrams_8(prompt)
        for rid, rng_set in ref_ngs:
            j = jaccard(ng, rng_set)
            if j > max_jac:
                max_jac = j
            assert j < 0.20, f"8-gram Jaccard {j:.3f} >= 0.20 against {rid} on prompt {idx}"

        rows.append({
            "id": f"rep_prose_{idx:03d}",
            "category": "general_prose_replay",
            "prompt": prompt,
            "constraints": {"min_chars": 80, "max_chars": 1800, **constraints},
        })

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"Wrote {len(rows)} disjoint prose replay prompts to {OUT_PATH} (max 8-gram Jaccard vs all eval sets = {max_jac:.4f})")
    return rows


if __name__ == "__main__":
    build_prompts()
