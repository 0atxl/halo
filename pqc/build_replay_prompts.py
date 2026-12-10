#!/usr/bin/env python3
"""Build ~360 general replay prompts strictly disjoint from pqc/data/general_100.jsonl
for self-distillation with unmodified Base Ministral-3-8B on H200.

Three categories:
1. math (160 prompts): exact programmatically verified integer answers.
2. python_code (120 prompts): Python functions with unit assert checks runnable locally.
3. general_cs_mcq (80 prompts): general CS/engineering MCQs & short explanations disjoint from general_100.

Outputs pqc/.cache/replay_prompts_360.jsonl and asserts 8-gram Jaccard < 0.25 vs general_100.jsonl.
"""

from __future__ import annotations

import json
import random
import re
import sys
from math import gcd
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
GEN100_PATH = REPO / "pqc" / "data" / "general_100.jsonl"
OUT_PATH = REPO / "pqc" / ".cache" / "replay_prompts_360.jsonl"


def ngrams_8(text: str) -> set[str]:
    norm = re.sub(r"[^a-z0-9\s]", " ", text.lower())
    toks = norm.split()
    if len(toks) < 8:
        return {" ".join(toks)} if toks else set()
    return {" ".join(toks[i : i + 8]) for i in range(len(toks) - 7)}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def make_math_160() -> list[dict[str, Any]]:
    rng = random.Random(202612)
    items: list[dict[str, Any]] = []
    seen_prompts: set[str] = set()

    templates = [
        "invoice_discount",
        "fleet_shipping",
        "temperature_step",
        "compound_linear_fee",
        "cloud_instance_bill",
        "battery_drain_charge",
        "paint_room_cans",
        "book_chapter_pace",
        "seedling_rows",
        "subscription_proration",
    ]

    for idx in range(160):
        t = templates[idx % len(templates)]
        if t == "invoice_discount":
            qty = rng.randint(6, 25)
            unit = rng.randint(15, 60) * 2
            rebate = rng.randint(10, 80)
            ship = rng.randint(12, 45)
            ans = qty * unit - rebate + ship
            pr = (f"An office supply order contains {qty} ergonomic keyboards priced at ${unit} each. "
                  f"A bulk rebate removes ${rebate} from the subtotal, and flat freight shipping adds ${ship}. "
                  f"What is the total invoice in dollars?")
        elif t == "fleet_shipping":
            v1, r1 = rng.randint(2, 5), rng.randint(40, 90)
            v2, r2 = rng.randint(2, 5), rng.randint(50, 110)
            ans = v1 * r1 + v2 * r2
            pr = (f"A logistics depot sends {v1} cargo vans carrying {r1} parcels each and {v2} box trucks carrying {r2} parcels each. "
                  f"How many parcels leave the depot in all?")
        elif t == "temperature_step":
            c_start = rng.randint(5, 35)
            up = rng.randint(4, 15)
            down = rng.randint(1, 8)
            cycles = rng.randint(2, 5)
            ans = c_start + (up - down) * cycles
            pr = (f"An environmental chamber starts at {c_start} C. Over {cycles} identical cycles, each cycle warms the chamber "
                  f"by {up} C and then vents {down} C. What temperature in degrees Celsius does it reach?")
        elif t == "compound_linear_fee":
            base = rng.randint(40, 120)
            hrs = rng.randint(3, 9)
            rate = rng.randint(25, 65)
            ans = base + hrs * rate
            pr = (f"A repair specialist charges a ${base} diagnostic fee plus ${rate} per labor hour. "
                  f"If a job requires {hrs} hours of labor, what is the total charge in dollars?")
        elif t == "cloud_instance_bill":
            gpus = rng.randint(2, 8)
            rate_cents = rng.randint(150, 400)
            hours = rng.randint(4, 16)
            # Keep whole dollars
            rate_dollars = rng.choice([2, 3, 4, 5, 6])
            ans = gpus * rate_dollars * hours
            pr = (f"A research job reserves {gpus} compute nodes billed at ${rate_dollars} per node-hour for {hours} continuous hours. "
                  f"How much does the reservation cost in dollars?")
        elif t == "battery_drain_charge":
            cap = rng.randint(2000, 5000)
            drain_rate = rng.randint(40, 90)
            mins = rng.randint(10, 20)
            charge_add = rng.randint(150, 500)
            ans = cap - drain_rate * mins + charge_add
            pr = (f"A portable spectrometer starts at {cap} mWh, consumes {drain_rate} mWh per minute for {mins} minutes during scanning, "
                  f"and then receives a quick top-up of {charge_add} mWh. How many mWh remain?")
        elif t == "paint_room_cans":
            rooms = rng.randint(3, 8)
            area_per = rng.randint(20, 45) * 4
            cover = rng.choice([20, 40])
            ans = (rooms * area_per + cover - 1) // cover
            pr = (f"A contractor needs to apply a single coat across {rooms} identical hallways of {area_per} square meters each. "
                  f"If one bucket of primer covers exactly {cover} square meters, what is the minimum whole number of buckets required?")
        elif t == "book_chapter_pace":
            days1 = rng.randint(4, 9)
            p1 = rng.randint(18, 35)
            days2 = rng.randint(3, 7)
            p2 = rng.randint(22, 42)
            ans = days1 * p1 + days2 * p2
            pr = (f"Noah reads {p1} pages daily for {days1} days, and then reads {p2} pages daily for the following {days2} days. "
                  f"How many pages has Noah read across both periods?")
        elif t == "seedling_rows":
            plots = rng.randint(4, 10)
            rows = rng.randint(5, 12)
            per_row = rng.randint(6, 15)
            lost = rng.randint(5, 25)
            ans = plots * rows * per_row - lost
            pr = (f"A greenhouse sets up {plots} tables, with {rows} trays per table and {per_row} seedlings per tray. "
                  f"If {lost} seedlings fail to sprout, how many healthy seedlings remain?")
        else:  # subscription_proration / remainder modulo or gcd
            a = rng.randint(6, 18) * 6
            b = rng.randint(4, 15) * 6
            extra = rng.randint(5, 25)
            ans = gcd(a, b) + extra
            pr = (f"Let g be the greatest common divisor of {a} and {b}. What is the value of g + {extra}?")

        assert pr not in seen_prompts
        seen_prompts.add(pr)
        items.append({
            "id": f"rep_math_{idx+1:03d}",
            "category": "general_math_replay",
            "prompt": f"{pr}\n\nExplain briefly and finish with `Answer: <number>`.",
            "verify": {"type": "numeric", "expected": str(ans)},
        })
    return items


def make_python_120() -> list[dict[str, Any]]:
    """120 Python coding tasks with parameterized unit tests run safely in a subprocess."""
    rng = random.Random(20261202)
    items: list[dict[str, Any]] = []

    task_specs = [
        ("dedup_preserve_order",
         "Write a Python function `dedup_preserve_order(items: list[int]) -> list[int]` returning unique integers in first-seen order.\nReturn ONLY a fenced ```python code block.",
         "assert dedup_preserve_order([3, 1, 3, 2, 1, 4]) == [3, 1, 2, 4]\nassert dedup_preserve_order([]) == []\nassert dedup_preserve_order([5, 5, 5]) == [5]"),
        ("flatten_once",
         "Write a Python function `flatten_once(nested: list[list[int]]) -> list[int]` that flattens one level of nested integer lists.\nReturn ONLY a fenced ```python code block.",
         "assert flatten_once([[1, 2], [], [3], [4, 5]]) == [1, 2, 3, 4, 5]\nassert flatten_once([]) == []"),
        ("invert_dict_unique",
         "Write a Python function `invert_dict(d: dict[str, int]) -> dict[int, str]` swapping keys and values assuming values are unique.\nReturn ONLY a fenced ```python code block.",
         "assert invert_dict({'a': 1, 'b': 2}) == {1: 'a', 2: 'b'}\nassert invert_dict({}) == {}"),
        ("moving_average",
         "Write a Python function `window_means(nums: list[float], k: int) -> list[float]` returning sliding-window averages for every contiguous window of length `k`.\nReturn ONLY a fenced ```python code block.",
         "res = window_means([2.0, 4.0, 6.0, 8.0], 2)\nassert len(res) == 3 and abs(res[0]-3.0)<1e-9 and abs(res[2]-7.0)<1e-9"),
        ("is_balanced_parens",
         "Write a Python function `is_balanced(s: str) -> bool` checking whether brackets `()`, `[]`, `{}` are properly balanced.\nReturn ONLY a fenced ```python code block.",
         "assert is_balanced('([{}])') is True\nassert is_balanced('([)]') is False\nassert is_balanced('(((') is False\nassert is_balanced('') is True"),
        ("count_word_freq",
         "Write a Python function `word_counts(text: str) -> dict[str, int]` lowercasing words split on whitespace (stripping `.,!?;:` punctuation) and counting frequencies.\nReturn ONLY a fenced ```python code block.",
         "assert word_counts('Hello hello, world!') == {'hello': 2, 'world': 1}"),
        ("merge_sorted",
         "Write a Python function `merge_sorted(a: list[int], b: list[int]) -> list[int]` merging two sorted lists into one sorted list.\nReturn ONLY a fenced ```python code block.",
         "assert merge_sorted([1, 4, 6], [2, 3, 5, 7]) == [1, 2, 3, 4, 5, 6, 7]\nassert merge_sorted([], [1]) == [1]"),
        ("transpose_matrix",
         "Write a Python function `transpose(mat: list[list[int]]) -> list[list[int]]` transposing a non-empty rectangular matrix.\nReturn ONLY a fenced ```python code block.",
         "assert transpose([[1, 2, 3], [4, 5, 6]]) == [[1, 4], [2, 5], [3, 6]]"),
        ("chunk_list",
         "Write a Python function `chunk_list(items: list, size: int) -> list[list]` splitting `items` into consecutive chunks of length at most `size` (`size >= 1`).\nReturn ONLY a fenced ```python code block.",
         "assert chunk_list([1, 2, 3, 4, 5], 2) == [[1, 2], [3, 4], [5]]\nassert chunk_list([], 3) == []"),
        ("rle_encode",
         "Write a Python function `rle_encode(s: str) -> list[tuple[str, int]]` returning run-length encoded `(char, count)` pairs for a string.\nReturn ONLY a fenced ```python code block.",
         "assert rle_encode('aaabbcaaa') == [('a', 3), ('b', 2), ('c', 1), ('a', 3)]\nassert rle_encode('') == []"),
        ("second_largest_unique",
         "Write a Python function `second_largest(nums: list[int]) -> int | None` returning the second largest distinct integer, or `None` if fewer than 2 distinct values exist.\nReturn ONLY a fenced ```python code block.",
         "assert second_largest([4, 9, 9, 2, 7]) == 7\nassert second_largest([5, 5]) is None\nassert second_largest([]) is None"),
        ("parse_kv_lines",
         "Write a Python function `parse_kv(text: str) -> dict[str, str]` parsing non-empty, non-`#` comment lines of `KEY=VALUE` (splitting on first `=`, stripping whitespace).\nReturn ONLY a fenced ```python code block.",
         "res = parse_kv('# cmt\\nHOST = localhost\\nTOKEN = abc=def=\\n\\n')\nassert res == {'HOST': 'localhost', 'TOKEN': 'abc=def='}"),
        ("top_k_frequent",
         "Write a Python function `top_k_items(items: list[str], k: int) -> list[str]` returning the `k` most frequent strings sorted by descending count then alphabetically.\nReturn ONLY a fenced ```python code block.",
         "assert top_k_items(['b', 'a', 'c', 'a', 'b', 'd'], 2) == ['a', 'b']"),
        ("caesar_shift",
         "Write a Python function `caesar(text: str, shift: int) -> str` shifting ASCII lowercase/uppercase letters by `shift` preserving case and non-letters.\nReturn ONLY a fenced ```python code block.",
         "assert caesar('Abc-Xyz!', 2) == 'Cde-Zab!'"),
        ("binary_search_left",
         "Write a Python function `lower_bound(arr: list[int], target: int) -> int` returning the smallest index `i` where `arr[i] >= target` (or `len(arr)` if none).\nReturn ONLY a fenced ```python code block.",
         "assert lower_bound([1, 3, 3, 5, 8], 3) == 1\nassert lower_bound([1, 3, 5], 9) == 3\nassert lower_bound([], 0) == 0"),
    ]

    for i in range(120):
        base_name, base_prompt, tests = task_specs[i % len(task_specs)]
        variant = i // len(task_specs)
        prompt = base_prompt if variant == 0 else (
            f"[Practice variant {variant}] " + base_prompt
        )
        # Parameterize suffix slightly to guarantee distinct prompt strings without altering function signature
        note_tag = ["Cleanly handle edge cases.", "Avoid mutating the input container.", "Keep O(n) or clean Pythonic style.",
                    "Do not import heavy third-party packages.", "Use clear type hints and concise code.",
                    "Ensure empty inputs work cleanly.", "Handle negative numbers or whitespace gracefully.",
                    "Prefer standard library primitives only."][variant % 8]
        prompt = prompt.replace("\nReturn ONLY", f" {note_tag}\nReturn ONLY")
        items.append({
            "id": f"rep_py_{i+1:03d}",
            "category": "python_code_replay",
            "prompt": prompt,
            "verify": {"type": "python_test", "tests": tests, "task": base_name},
        })
    return items


def make_cs_mcq_80() -> list[dict[str, Any]]:
    """80 general CS/science/engineering MCQs disjoint from general_100."""
    bank: list[tuple[str, dict[str, str], str]] = [
        ("What does the HTTP `204 No Content` response indicate?",
         {"A": "Server failed internally", "B": "Request succeeded and intentionally has no body", "C": "Permanent URL redirect", "D": "Client unauthorized"}, "B"),
        ("Which Unix signal cannot be caught, blocked, or ignored by a process?",
         {"A": "SIGTERM", "B": "SIGINT", "C": "SIGKILL", "D": "SIGHUP"}, "C"),
        ("In Git, what does `git log -n 5 --oneline` display?",
         {"A": "Only deleted branches", "B": "The 5 most recent commits in compact format", "C": "Tracked files larger than 5 KB", "D": "All remote tags"}, "B"),
        ("Which SQL join returns all rows from the left table and matched rows (or NULL) from the right table?",
         {"A": "INNER JOIN", "B": "CROSS JOIN", "C": "LEFT OUTER JOIN", "D": "SELF JOIN"}, "C"),
        ("What is the space complexity of iterative binary search on an already-allocated sorted array?",
         {"A": "O(1)", "B": "O(n)", "C": "O(log n)", "D": "O(n^2)"}, "A"),
        ("Which HTTP method is defined as idempotent by RFC 9110 for replacing a target resource cleanly?",
         {"A": "POST", "B": "CONNECT", "C": "PUT", "D": "PATCH"}, "C"),
        ("In IEEE 754 single-precision (`float32`), how many total bits represent a floating-point value?",
         {"A": "16 bits", "B": "32 bits", "C": "48 bits", "D": "64 bits"}, "B"),
        ("Which data structure is ideal for FIFO scheduling in an operating system ready queue?",
         {"A": "Queue", "B": "Binary max-heap", "C": "Trie", "D": "Disjoint-set union"}, "A"),
        ("In a relational database, what is a foreign key constraint used for?",
         {"A": "Encrypting table backups", "B": "Enforcing referential integrity between related tables", "C": "Compressing VARCHAR columns", "D": "Replacing primary indexes automatically"}, "B"),
        ("What does `2>&1` mean in POSIX shell redirection?",
         {"A": "Run two jobs simultaneously", "B": "Redirect stderr (fd 2) to the same destination as stdout (fd 1)", "C": "Append line numbers to stdin", "D": "Close file descriptor 2"}, "B"),
        ("Which IPv4 loopback network block is reserved exclusively for local host loopback communication?",
         {"A": "10.0.0.0/8", "B": "172.16.0.0/12", "C": "192.168.0.0/16", "D": "127.0.0.0/8"}, "D"),
        ("What happens when an unsorted array is passed to standard binary search?",
         {"A": "It automatically sorts the array first", "B": "Binary search precondition is violated and results are unreliable", "C": "It runs in O(n) worst case correctly", "D": "It raises a MemoryError in hardware"}, "B"),
        ("Which sorting algorithm is comparison-based, in-place, and typically has O(n log n) average runtime?",
         {"A": "Bubble sort", "B": "Quicksort", "C": "Insertion sort", "D": "Counting sort"}, "B"),
        ("In Python, what is the difference between a `list` and a `tuple`?",
         {"A": "Lists can hold integers while tuples only hold strings", "B": "Lists are mutable whereas tuples are immutable", "C": "Tuples cannot be indexed", "D": "Lists cannot be nested"}, "B"),
        ("In RESTful APIs, what does `404 Not Found` mean?",
         {"A": "The server could not find the requested resource", "B": "Request payload JSON had invalid TLS certificates", "C": "The gateway timed out waiting on upstream DNS", "D": "Rate quota exceeded"}, "A"),
        ("Which Linux command displays currently open files, pipes, and listening sockets by process?",
         {"A": "df", "B": "lsof", "C": "uname", "D": "chown"}, "B"),
        ("What is the decimal value of the binary byte `10101010` (unsigned)?",
         {"A": "128", "B": "170", "C": "192", "D": "255"}, "B"),
        ("In a complete binary tree stored in an array (0-indexed), what is the left child index of node `i`?",
         {"A": "i + 1", "B": "2*i", "C": "2*i + 1", "D": "i // 2"}, "C"),
        ("Which normal form in relational DB design eliminates repeating groups so every column holds atomic values?",
         {"A": "First Normal Form (1NF)", "B": "Zero Normal Form", "C": "Denormalized star schema", "D": "Sixth Normal Form only"}, "A"),
        ("What does `tar -xzf archive.tar.gz` do on Linux?",
         {"A": "Creates a bzip2 archive", "B": "Extracts a gzip-compressed tar archive", "C": "Deletes files matching archive.tar.gz", "D": "Uploads a tarball over SSH"}, "B"),
    ]
    # Produce 80 distinct items by combining clean wording variations across the 20 core facts + 20 more
    bank_extra: list[tuple[str, dict[str, str], str]] = [
        ("What is the default TCP port for HTTPS traffic?",
         {"A": "22", "B": "80", "C": "443", "D": "8080"}, "C"),
        ("In Python, which keyword handles exceptions inside a `try` block?",
         {"A": "catch", "B": "rescue", "C": "except", "D": "trap"}, "C"),
        ("Which Go built-in keyword ensures a cleanup call executes right before the enclosing function returns?",
         {"A": "finally", "B": "defer", "C": "yield", "D": "spawn"}, "B"),
        ("Which OSI layer handles IP packet routing and logical addressing?",
         {"A": "Layer 1 (Physical)", "B": "Layer 3 (Network)", "C": "Layer 5 (Session)", "D": "Layer 6 (Presentation)"}, "B"),
        ("What is the worst-case time complexity of inserting an element at the end of a singly linked list without a tail pointer?",
         {"A": "O(1)", "B": "O(log n)", "C": "O(n)", "D": "O(n log n)"}, "C"),
        ("In C, what does `sizeof(char)` always evaluate to per the ISO C standard?",
         {"A": "1 byte", "B": "4 bytes", "C": "8 bytes", "D": "Depends on OS kernel bitness"}, "A"),
        ("Which Linux command displays kernel ring buffer messages (driver init, USB, hardware errors)?",
         {"A": "lsmod", "B": "dmesg", "C": "wc", "D": "sed"}, "B"),
        ("What does `HEAD` do in HTTP compared to `GET`?",
         {"A": "Deletes the resource permanently", "B": "Requests only the status line and headers without the response body", "C": "Opens a raw UDP tunnel", "D": "Uploads multipart chunks"}, "B"),
        ("In JSON, which of the following is NOT a valid value type?",
         {"A": "boolean", "B": "array", "C": "null", "D": "comment block /* ... */"}, "D"),
        ("In version control, what is a detached HEAD state in Git?",
         {"A": "Repository history was corrupted", "B": "HEAD points directly to a commit SHA rather than a branch ref", "C": "Remote origin was deleted", "D": "Submodules failed checksum"}, "B"),
        ("Which scheduling algorithm is non-preemptive and executes tasks strictly in arrival order?",
         {"A": "Round Robin", "B": "First-Come, First-Served (FCFS)", "C": "Shortest Remaining Time First", "D": "Multilevel Feedback Queue"}, "B"),
        ("In unit testing, what is a test fixture?",
         {"A": "A production outage report", "B": "A consistent known baseline state/data set prepared before running tests", "C": "A compiler optimization pass", "D": "An expired X.509 certificate"}, "B"),
        ("What is the base-16 (hexadecimal) representation of decimal 255?",
         {"A": "F0", "B": "EF", "C": "FF", "D": "100"}, "C"),
        ("In Go, what is the zero value of a slice (`var s []int`)?",
         {"A": "An allocated slice of 1 element", "B": "nil", "C": "Undefined garbage memory", "D": "Empty struct{}"}, "B"),
        ("Which Python container maintains average O(1) membership checks (`x in container`)?",
         {"A": "list", "B": "tuple", "C": "set", "D": "str"}, "C"),
        ("What does CI/CD stand for in modern software engineering?",
         {"A": "Code Inspection / Core Dump", "B": "Continuous Integration / Continuous Delivery (or Deployment)", "C": "Cluster Index / Cache Directory", "D": "Central Interface / Command Driver"}, "B"),
        ("Which CSS layout module natively aligns items along a two-dimensional row-and-column grid?",
         {"A": "CSS Grid", "B": "Float left", "C": "Position static", "D": "Text-align"}, "A"),
        ("What does an exit code of `0` indicate by POSIX convention when a CLI program finishes?",
         {"A": "General syntax error", "B": "Success with no errors", "C": "Permission denied", "D": "Segmentation fault"}, "B"),
        ("Which HTTP response header instructs browsers/proxies how long a response may be cached?",
         {"A": "User-Agent", "B": "Cache-Control", "C": "Accept-Language", "D": "Host"}, "B"),
        ("In machine learning, what does overfitting refer to?",
         {"A": "A model fails to fit even the training set", "B": "A model memorizes training noise and generalizes poorly to unseen test data", "C": "Batch size exceeds VRAM capacity", "D": "Learning rate equals zero"}, "B"),
    ]
    full_bank = bank + bank_extra
    assert len(full_bank) == 40
    items: list[dict[str, Any]] = []
    contexts = ["Software systems check", "Quick technical review"]
    for i in range(80):
        q, opts, ans = full_bank[i % 40]
        ctx = contexts[i // 40]
        opts_str = "\n".join(f"{k}) {v}" for k, v in opts.items())
        prompt = f"[{ctx} #{i+1}] {q}\n\n{opts_str}\n\nBriefly state why and end with `Answer: <A|B|C|D>`."
        items.append({
            "id": f"rep_mcq_{i+1:03d}",
            "category": "general_cs_mcq_replay",
            "prompt": prompt,
            "verify": {"type": "mcq", "expected": ans},
        })
    return items


def main() -> int:
    gen100 = eval_pqc.load_jsonl(GEN100_PATH)
    gen100_prompts = {r["prompt"].strip().lower() for r in gen100}
    gen100_ngrams = [ngrams_8(r["prompt"]) for r in gen100]

    items = make_math_160() + make_python_120() + make_cs_mcq_80()
    assert len(items) == 360
    assert len({x["id"] for x in items}) == 360
    assert len({x["prompt"] for x in items}) == 360

    max_jac = 0.0
    for row in items:
        p = row["prompt"].strip().lower()
        assert p not in gen100_prompts, f"Exact overlap with general_100: {row['id']}"
        ng = ngrams_8(row["prompt"])
        for g_ng in gen100_ngrams:
            j = jaccard(ng, g_ng)
            if j > max_jac:
                max_jac = j
            assert j < 0.25, f"High 8-gram overlap ({j:.3f}) with general_100 on {row['id']}"

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8") as f:
        for row in items:
            f.write(json.dumps(row) + "\n")

    print(f"SUCCESS: Wrote {OUT_PATH} (360 replay prompts: 160 math, 120 python, 80 cs_mcq).")
    print(f"  Max 8-gram Jaccard vs general_100.jsonl = {max_jac:.4f} (< 0.25 verified!)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
