#!/usr/bin/env python3
"""Build bundled deterministic pqc/data/general_100.jsonl (50 math + 50 MCQ)
for offline general-capability regression spot checks inside the Halo container.
Zero network dependencies; every math answer is computed directly in Python.
"""

from __future__ import annotations

import json
import sys
from fractions import Fraction
from math import comb, gcd, lcm
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import eval_pqc  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
OUT_PATH = REPO / "pqc" / "data" / "general_100.jsonl"


def make_math_items() -> list[dict]:
    """Return 50 deterministic multi-step math problems with exact integer answers."""
    raw_problems: list[tuple[str, str, int]] = []

    def add(family: str, prompt_body: str, expected_val: int) -> None:
        raw_problems.append((
            family,
            f"{prompt_body}\n\nShow brief reasoning and end your final line with `Answer: <number>`.",
            int(expected_val),
        ))

    # 1-10: Arithmetic, rates, and supply/warehouse math
    add("gen_math_01_train_headway",
        "A commuter train travels 135 km at 90 km/h, stops for 12 minutes, and then travels 165 km at 110 km/h. "
        "What is the total trip time in minutes?",
        (135 * 60 // 90) + 12 + (165 * 60 // 110))

    add("gen_math_02_bakery_profit",
        "A bakery buys 180 kg of flour at $2 per kg and spends $140 on other ingredients and oven electricity. "
        "From that batch it bakes 400 loaves and sells 375 of them at $3 each while donating the rest. "
        "What is the bakery's net profit in dollars?",
        (375 * 3) - (180 * 2 + 140))

    add("gen_math_03_water_tank_fill",
        "Pump A fills a 1,200-liter tank at 30 liters per minute and Pump B fills at 20 liters per minute, "
        "while a drain valve empties 10 liters per minute. Starting empty, how many minutes does it take to fill the tank?",
        1200 // (30 + 20 - 10))

    add("gen_math_04_ticket_revenue",
        "A cinema sells adult tickets for $14 and student tickets for $9. One evening, 210 people attend and "
        "90 of them buy student tickets. What is the total ticket revenue in dollars?",
        90 * 9 + (210 - 90) * 14)

    add("gen_math_05_warehouse_pallets",
        "A warehouse receives 16 pallets, each holding 24 boxes, and each box holds 15 batteries. "
        "After 435 batteries are shipped out, how many batteries remain?",
        16 * 24 * 15 - 435)

    add("gen_math_06_printing_press",
        "Machine X prints 45 pages per minute and Machine Y prints 55 pages per minute. Working together for 18 minutes, "
        "how many more pages do they print than Machine X working alone for 30 minutes?",
        (45 + 55) * 18 - 45 * 30)

    add("gen_math_07_discount_tax",
        "A laptop listed at $1,250 is discounted by 20%, and then a 10% sales tax is applied to the discounted price. "
        "What is the final price in dollars?",
        (1250 * 80 // 100) * 110 // 100)

    add("gen_math_08_bookstore_margin",
        "Elena bought 24 identical notebooks for $192 total. She kept 4 notebooks and sold the remaining ones at $11 each. "
        "What was her net profit in dollars?",
        (24 - 4) * 11 - 192)

    add("gen_math_09_cable_cuts",
        "A technician has a 420-meter roll of fiber cable. She cuts 14 pieces of 18 meters each and 8 pieces of 9 meters each. "
        "How many meters of cable remain on the roll?",
        420 - (14 * 18 + 8 * 9))

    add("gen_math_10_fuel_trip",
        "A delivery van drives 315 miles consuming 1 gallon of fuel every 21 miles. "
        "If fuel costs $4 per gallon and tolls total $28, what is the total trip cost in dollars?",
        (315 // 21) * 4 + 28)

    # 11-20: Algebra, ages, ratios, percentages
    # x + (x + 14) = 92 => 2x = 78 => x = 39; ask for larger or age in 8 yrs
    add("gen_math_11_two_numbers_sum_diff",
        "The sum of two numbers is 92 and their difference is 14. What is the value of 3 times the smaller number?",
        3 * ((92 - 14) // 2))

    add("gen_math_12_ratio_marbles",
        "Red, blue, and green marbles in a jar are in the ratio 3:5:7. If there are 120 marbles in total, "
        "how many more green marbles than red marbles are in the jar?",
        (120 // (3 + 5 + 7)) * (7 - 3))

    add("gen_math_13_age_problem",
        "Maya is 4 times as old as Liam today. In 6 years, Maya will be 3 times as old as Liam will be then. "
        "How old is Maya today?",
        # 4L + 6 = 3(L + 6) => L = 12, M = 48
        4 * 12)

    add("gen_math_14_test_average",
        "A student has an average score of 84 across 5 quizzes. What score does the student need on the 6th quiz "
        "to raise the overall average to 86?",
        86 * 6 - 84 * 5)

    add("gen_math_15_mixture_salt",
        "A chemist mixes 40 liters of a 15% salt solution with 60 liters of a 25% salt solution. "
        "What percentage of the resulting 100-liter mixture is salt (as a whole number)?",
        (40 * 15 + 60 * 25) // (40 + 60))

    add("gen_math_16_membership_venn",
        "In a club of 85 members, 52 play chess, 46 play go, and 18 play both games. "
        "How many members play neither chess nor go?",
        85 - (52 + 46 - 18))

    add("gen_math_17_workers_days",
        "If 12 engineers complete a deployment checklist in 10 hours working at the same constant rate, "
        "how many hours would 15 engineers take to complete 3 identical checklists?",
        (12 * 10 * 3) // 15)

    add("gen_math_18_class_score_split",
        "Class A has 20 students with a mean score of 75, and Class B has 30 students with a mean score of 85. "
        "What is the combined mean score of all 50 students?",
        (20 * 75 + 30 * 85) // 50)

    add("gen_math_19_linear_coins",
        "A jar contains only nickels ($0.05) and quarters ($0.25). There are 44 coins in total worth $6.60. "
        "How many quarters are in the jar?",
        # 5(44 - q) + 25q = 660 => 20q = 440 => q = 22
        (660 - 5 * 44) // 20)

    add("gen_math_20_percent_recovery",
        "A stock drops by 20% from $250 on Monday, and then rises by 30% on Tuesday. "
        "What is its price in dollars at the end of Tuesday?",
        (250 * 80 // 100) * 130 // 100)

    # 21-30: Geometry & mensuration
    add("gen_math_21_rect_border",
        "A rectangular garden measures 24 meters by 15 meters. A uniform 2-meter-wide stone path surrounds the outside of the garden. "
        "What is the area of the stone path alone in square meters?",
        (24 + 4) * (15 + 4) - 24 * 15)

    add("gen_math_22_triangle_area",
        "A right triangle has hypotenuse 25 cm and one leg 7 cm. What is its area in square centimeters?",
        # other leg = 24
        (7 * 24) // 2)

    add("gen_math_23_cube_surface_diff",
        "What is the positive difference between the surface area (in sq cm) and the volume (in cubic cm) of a cube with side length 8 cm?",
        abs(8**3 - 6 * (8**2)))

    add("gen_math_24_prism_paint",
        "A closed rectangular storage box has length 12 cm, width 9 cm, and height 5 cm. "
        "What is its total exterior surface area in square centimeters?",
        2 * (12 * 9 + 12 * 5 + 9 * 5))

    add("gen_math_25_trapezoid_area",
        "A trapezoid has parallel bases of lengths 14 cm and 22 cm, and a height of 9 cm. What is its area in square centimeters?",
        ((14 + 22) * 9) // 2)

    add("gen_math_26_interior_angles",
        "What is the sum of the interior angles of a regular 11-sided polygon (hendecagon) in degrees?",
        (11 - 2) * 180)

    add("gen_math_27_wheel_rotations",
        "A bicycle wheel travels 2.2 meters in one complete rotation. How many complete rotations does it make over a 3.3 km path?",
        3300 * 10 // 22)

    add("gen_math_28_rhombus_diagonals",
        "A rhombus has diagonals of length 16 cm and 30 cm. What is the perimeter of the rhombus in centimeters?",
        # half diagonals 8 and 15 => side 17
        4 * 17)

    add("gen_math_29_cylinder_scaled",
        "Cylinder B has twice the radius and 3 times the height of Cylinder A. If Cylinder A holds 45 liters, "
        "how many liters does Cylinder B hold?",
        45 * (2**2) * 3)

    add("gen_math_30_pythagorean_ladder",
        "A 26-foot ladder leans against a vertical wall with its base 10 feet from the wall. "
        "How many feet high up the wall does the ladder reach?",
        24)

    # 31-40: Combinatorics, number theory, sequences
    add("gen_math_31_committee_choose",
        "From a team of 6 backend engineers and 4 security engineers, how many distinct 4-person committees can be formed "
        "that contain at least 2 security engineers?",
        comb(4, 2) * comb(6, 2) + comb(4, 3) * comb(6, 1) + comb(4, 4) * comb(6, 0))

    add("gen_math_32_lcm_gcd_sum",
        "Find the sum of the greatest common divisor (GCD) and the least common multiple (LCM) of 84 and 126.",
        gcd(84, 126) + lcm(84, 126))

    add("gen_math_33_arithmetic_series",
        "An arithmetic progression starts at 7, has common difference 6, and contains 20 terms. "
        "What is the sum of all 20 terms?",
        sum(7 + 6 * i for i in range(20)))

    add("gen_math_34_handshake_tournament",
        "In a round-robin chess tournament with 17 players, every player plays every other player exactly once. "
        "How many total games are played?",
        comb(17, 2))

    add("gen_math_35_divisible_count",
        "How many positive integers from 1 to 500 inclusive are divisible by 4 or by 6?",
        (500 // 4) + (500 // 6) - (500 // lcm(4, 6)))

    add("gen_math_36_distinct_anagrams",
        "How many distinct 5-letter permutations can be formed using all the letters of the word LEVEL?",
        # 5! / (2! * 2!)
        120 // (2 * 2))

    add("gen_math_37_geometric_bacteria",
        "A bacterial culture doubles every 3 hours. Starting with 250 cells, how many cells are present after 15 hours?",
        250 * (2 ** (15 // 3)))

    add("gen_math_38_mod_power",
        "What is the remainder when 3^8 + 5^4 is divided by 7?",
        (pow(3, 8, 7) + pow(5, 4, 7)) % 7)

    add("gen_math_39_two_dice_sum8",
        "Two fair six-sided dice are rolled. How many of the 36 ordered outcomes have a sum strictly greater than 8?",
        sum(1 for a in range(1, 7) for b in range(1, 7) if a + b > 8))

    add("gen_math_40_trailing_zeros",
        "How many trailing zeros does 65! (65 factorial) have in base 10?",
        (65 // 5) + (65 // 25))

    # 41-50: Systems, networking, binary/hex, and applied probability counts
    add("gen_math_41_cidr_usable_hosts",
        "An IPv4 `/25` subnet has 7 host bits. Subtracting the network address and the broadcast address, "
        "how many usable host addresses does it contain?",
        (2**7) - 2)

    add("gen_math_42_clock_overlap_minutes",
        "If an event starts at 09:47 and lasts 3 hours and 58 minutes, how many minutes after midnight is it when the event finishes?",
        9 * 60 + 47 + 3 * 60 + 58)

    add("gen_math_43_server_rps",
        "A cluster has 14 nodes. Six nodes handle 420 requests/sec each and the remaining 8 nodes handle 550 requests/sec each. "
        "What is the cluster's total throughput in requests per second?",
        6 * 420 + 8 * 550)

    add("gen_math_44_packet_overhead",
        "You need to transfer 18,000 bytes of payload in packets that each carry at most 1,400 bytes of payload plus a 40-byte header. "
        "What is the total bytes transmitted across all packets (payload + headers)?",
        18000 + ((18000 + 1399) // 1400) * 40)

    add("gen_math_45_quadratic_vertex",
        "What is the minimum value of the quadratic function f(x) = 2x^2 - 16x + 41 over real x?",
        # vertex at x = 16/(2*2) = 4
        2 * (4**2) - 16 * 4 + 41)

    add("gen_math_46_conditional_balls",
        "A box has 3 white balls and 2 black balls. Two balls are drawn without replacement. "
        "What is the exact probability, expressed as a whole-number percentage (0 to 100), that both drawn balls are white?",
        int(Fraction(3, 5) * Fraction(2, 4) * 100))

    add("gen_math_47_cache_hit_latency",
        "A memory system has an L1 cache hit rate of 90%, taking 10 ns on a hit and 50 ns total on a miss. "
        "What is the average memory access time in nanoseconds?",
        int(Fraction(9, 10) * 10 + Fraction(1, 10) * 50))

    add("gen_math_48_raid_usable_tb",
        "A storage server has 8 identical 6 TB drives configured in RAID 10 (mirrored stripes, 50% capacity efficiency). "
        "What is the raw-equivalent usable capacity in TB?",
        (8 * 6) // 2)

    add("gen_math_49_exponential_backoff",
        "A client retries a failed request with wait intervals starting at 3 seconds and doubling after each failure "
        "(3, 6, 12, ...). How many total seconds does it wait across the first 6 retries?",
        sum(3 * (2**i) for i in range(6)))

    add("gen_math_50_system_equations",
        "Solve for 5x - 2y given that 3x + 2y = 37 and 2x - 2y = 8.",
        # 5x = 45 => x = 9; 2y = 10 => y = 5; 5*9 - 2*5 = 35
        5 * 9 - 2 * 5)

    assert len(raw_problems) == 50
    items = []
    for idx, (fam, prompt, exp) in enumerate(raw_problems, 1):
        items.append({
            "id": f"gen_math_{idx:02d}",
            "axis": "general_math",
            "split_tag": "general_spot_check",
            "scenario_family": fam,
            "prompt": prompt,
            "rubric": {"type": "numeric", "expected": str(exp)},
        })
    return items


def make_mcq_items() -> list[dict]:
    """Return 50 unambiguous CS, systems, math, physics, and logic MCQs (balanced A/B/C/D)."""
    specs: list[tuple[str, str, dict[str, str], str]] = [
        ("gen_mcq_01_bsearch_complexity", "What is the worst-case time complexity of binary search on a sorted array of n elements?",
         {"A": "O(1)", "B": "O(log n)", "C": "O(n)", "D": "O(n log n)"}, "B"),
        ("gen_mcq_02_tcp_handshake", "How many packets are exchanged during a standard TCP connection establishment handshake?",
         {"A": "Two (SYN, ACK)", "B": "Three (SYN, SYN-ACK, ACK)", "C": "Four (SYN, SYN, ACK, FIN)", "D": "One (SYN-ACK)"}, "B"),
        ("gen_mcq_03_http_429", "Which HTTP status code specifically indicates that a client has sent too many requests in a given amount of time (rate limiting)?",
         {"A": "401", "B": "403", "C": "429", "D": "503"}, "C"),
        ("gen_mcq_04_git_rebase_vs_merge", "Which Git command reapplies commits from the current branch sequentially on top of another base commit?",
         {"A": "git rebase", "B": "git stash", "C": "git bisect", "D": "git clean"}, "A"),
        ("gen_mcq_05_dns_record_ipv6", "Which DNS record type maps a hostname directly to an IPv6 address?",
         {"A": "A", "B": "CNAME", "C": "MX", "D": "AAAA"}, "D"),
        ("gen_mcq_06_linux_chmod_755", "In POSIX octal file permissions, what does `chmod 750 script.sh` grant?",
         {"A": "rwx for owner, r-x for group, --- for others", "B": "rw- for owner, r-- for group, r-- for others",
          "C": "rwx for owner, rwx for group, r-x for others", "D": "r-x for owner, r-- for group, --- for others"}, "A"),
        ("gen_mcq_07_osi_transport", "At which OSI layer do TCP and UDP primarily operate?",
         {"A": "Layer 2 (Data Link)", "B": "Layer 3 (Network)", "C": "Layer 4 (Transport)", "D": "Layer 7 (Application)"}, "C"),
        ("gen_mcq_08_merge_sort_space", "What is the worst-case time complexity of top-down merge sort on n elements?",
         {"A": "O(n)", "B": "O(n log n)", "C": "O(n^2)", "D": "O(2^n)"}, "B"),
        ("gen_mcq_09_sql_having", "In SQL, which clause filters grouped rows AFTER `GROUP BY` aggregation has been computed?",
         {"A": "WHERE", "B": "ORDER BY", "C": "LIMIT", "D": "HAVING"}, "D"),
        ("gen_mcq_10_stack_lifo", "Which abstract data type follows Last-In, First-Out (LIFO) ordering?",
         {"A": "Stack", "B": "Queue", "C": "Min-heap", "D": "Ring buffer FIFO"}, "A"),
        ("gen_mcq_11_deadlock_condition", "Which of the following is NOT one of Coffman's four necessary conditions for deadlock?",
         {"A": "Mutual exclusion", "B": "Hold and wait", "C": "Preemptive scheduling", "D": "Circular wait"}, "C"),
        ("gen_mcq_12_endianness", "On a little-endian 32-bit machine, how is the hex integer `0x12345678` stored in consecutive ascending memory bytes?",
         {"A": "12 34 56 78", "B": "78 56 34 12", "C": "34 12 78 56", "D": "87 65 43 21"}, "B"),
        ("gen_mcq_13_mutex_vs_semaphore", "What distinguishes a binary mutex with ownership from a general counting semaphore initialized to 1?",
         {"A": "A mutex can only lock CPU caches", "B": "Only the thread that locked an owned mutex should unlock it",
          "C": "A semaphore can only be used inside a single function frame", "D": "A mutex cannot block waiting threads"}, "B"),
        ("gen_mcq_14_tls_sni", "What does the TLS Server Name Indication (SNI) extension allow?",
         {"A": "Encrypting TCP headers in kernel space", "B": "Bypassing certificate verification on loopback",
          "C": "Compressing X.509 certificates before ClientHello", "D": "The client to tell the server which hostname it is connecting to during the handshake"}, "D"),
        ("gen_mcq_15_cap_theorem", "According to the CAP theorem, when a network partition occurs, a distributed data store must choose between:",
         {"A": "Consistency and Availability", "B": "Encryption and Compression",
          "C": "Concurrency and Atomicity", "D": "Latency and Throughput"}, "A"),
        ("gen_mcq_16_virtual_memory_tlb", "What is the primary purpose of the CPU's Translation Lookaside Buffer (TLB)?",
         {"A": "To store BIOS firmware tables", "B": "To buffer disk write-ahead logs",
          "C": "To cache recent virtual-to-physical page translations", "D": "To manage GPU texture memory"}, "C"),
        ("gen_mcq_17_pigeonhole", "At minimum, how many socks must you draw from a drawer containing black and white socks (ignoring left/right) to guarantee a matching pair of the same color?",
         {"A": "2", "B": "3", "C": "4", "D": "5"}, "B"),
        ("gen_mcq_18_contrapositive", "Which statement is logically equivalent to the implication `If P then Q` (P -> Q)?",
         {"A": "If Q then P", "B": "If not P then not Q", "C": "P and not Q", "D": "If not Q then not P"}, "D"),
        ("gen_mcq_19_demorgan", "By De Morgan's laws, what is `NOT (A AND B)` logically equivalent to?",
         {"A": "(NOT A) OR (NOT B)", "B": "(NOT A) AND (NOT B)", "C": "A OR (NOT B)", "D": "(NOT A) XOR B"}, "A"),
        ("gen_mcq_20_bayes_false_positive", "A medical test has 100% sensitivity (catches every sick patient) and a 5% false-positive rate on healthy people. If 1% of the population is actually sick and one person tests positive, is the chance they are truly sick closer to:",
         {"A": "95%", "B": "50%", "C": "17%", "D": "1%"}, "C"),
        ("gen_mcq_21_ieee754_nan", "In IEEE-754 floating point arithmetic, what does `x == x` evaluate to when `x` is `NaN`?",
         {"A": "True", "B": "False", "C": "Zero", "D": "Infinity"}, "B"),
        ("gen_mcq_22_bfs_shortest_path", "Which graph traversal algorithm finds the shortest path (fewest edges) from a source vertex in an unweighted graph?",
         {"A": "Depth-First Search (DFS)", "B": "Kruskal's algorithm", "C": "Topological sort", "D": "Breadth-First Search (BFS)"}, "D"),
        ("gen_mcq_23_dijkstra_limitation", "Standard Dijkstra's shortest-path algorithm can fail to produce correct shortest paths if the graph contains:",
         {"A": "Negative edge weights", "B": "Undirected edges", "C": "Disconnected components", "D": "Even-length cycles"}, "A"),
        ("gen_mcq_24_bst_inorder", "Which traversal of a Binary Search Tree (BST) visits keys in non-decreasing sorted order?",
         {"A": "Pre-order", "B": "Level-order", "C": "In-order", "D": "Post-order"}, "C"),
        ("gen_mcq_25_hash_table_load", "In a hash table using chaining with n keys and m buckets under simple uniform hashing, what is the expected lookup time?",
         {"A": "O(n)", "B": "O(1 + n/m)", "C": "O(log n)", "D": "O(m^2)"}, "B"),
        ("gen_mcq_26_linux_zombie_process", "What is a 'zombie' process (state Z) on Linux/Unix?",
         {"A": "A daemon running with root privileges in the background",
          "B": "A process swapped out to disk due to OOM",
          "C": "A thread waiting on network I/O epoll",
          "D": "A terminated process whose exit status has not yet been reaped by its parent via wait()"}, "D"),
        ("gen_mcq_27_linux_inode", "On a POSIX filesystem, if two filenames are hard links to the same file content, they share the same:",
         {"A": "Inode number", "B": "Relative directory path string", "C": "Symlink target string", "D": "Open file descriptor offset after separate open() calls"}, "A"),
        ("gen_mcq_28_docker_layer_cache", "In a Dockerfile, why should `COPY requirements.txt .` and `pip install` normally appear BEFORE `COPY . .`?",
         {"A": "Docker forbids copying directories before individual files",
          "B": "Python cannot import packages copied after COPY . .",
          "C": "So dependency installation layers stay cached when only application source code changes",
          "D": "To grant the container CAP_NET_ADMIN automatically"}, "C"),
        ("gen_mcq_29_python_gil_io", "In CPython (default GIL-enabled build), why can `threading` still speed up network scraping workloads?",
         {"A": "CPython automatically compiles threads into CUDA kernels",
          "B": "The GIL is released during blocking socket/OS I/O waits",
          "C": "Each Python thread spawns a separate OS process automatically",
          "D": "Network sockets bypass TCP congestion control"}, "B"),
        ("gen_mcq_30_python_default_mutable", "Why is `def append_item(x, lst=[]):` considered a classic Python pitfall?",
         {"A": "Empty lists cannot be passed to functions",
          "B": "Python raises a SyntaxError on default lists",
          "C": "Lists inside function signatures are converted to tuples",
          "D": "The default list object is created once at function definition time and shared across calls"}, "D"),
        ("gen_mcq_31_go_goroutine_channel", "In Go, what happens if a goroutine attempts a send (`ch <- x`) on an unbuffered channel with no receiver currently ready?",
         {"A": "The goroutine blocks until another goroutine receives from `ch`",
          "B": "The Go runtime silently drops `x`",
          "C": "The channel expands its buffer to 1 automatically",
          "D": "It immediately triggers a compile error"}, "A"),
        ("gen_mcq_32_sql_acid_atomicity", "In database ACID properties, what does 'Atomicity' guarantee for a transaction?",
         {"A": "Queries always return within 1 millisecond",
          "B": "All writes are stored on solid-state drives",
          "C": "Either all operations of the transaction succeed and commit, or none of them take effect",
          "D": "Multiple tables are merged into a single B-tree"}, "C"),
        ("gen_mcq_33_newton_second_law", "If a net constant force of 30 N acts on a 6 kg mass initially at rest, what is its acceleration?",
         {"A": "0.2 m/s^2", "B": "5 m/s^2", "C": "24 m/s^2", "D": "180 m/s^2"}, "B"),
        ("gen_mcq_34_ohms_law", "According to Ohm's law (V = I * R), if a 12-volt source is connected across a 4-ohm resistor, what is the current?",
         {"A": "48 A", "B": "16 A", "C": "0.33 A", "D": "3 A"}, "D"),
        ("gen_mcq_35_ph_neutral", "At 25 degrees Celsius, what is the pH of a neutral aqueous solution like pure water?",
         {"A": "7", "B": "0", "C": "1", "D": "14"}, "A"),
        ("gen_mcq_36_dna_base_pairing", "In canonical Watson-Crick DNA base pairing, Adenine (A) pairs specifically with:",
         {"A": "Cytosine (C)", "B": "Guanine (G)", "C": "Thymine (T)", "D": "Uracil (U)"}, "C"),
        ("gen_mcq_37_light_year", "What physical quantity does a 'light-year' measure?",
         {"A": "Time", "B": "Distance", "C": "Luminosity", "D": "Mass"}, "B"),
        ("gen_mcq_38_noble_gas", "Which of the following elements is a noble gas in Group 18 of the periodic table?",
         {"A": "Nitrogen", "B": "Chlorine", "C": "Sodium", "D": "Argon"}, "D"),
        ("gen_mcq_39_ml_precision_recall", "If a binary classifier predicts Positive ONLY on 5 examples, all 5 of which are actually Positive, while missing 95 other true Positives, what are its Precision and Recall?",
         {"A": "Precision = 1.00, Recall = 0.05", "B": "Precision = 0.05, Recall = 1.00",
          "C": "Precision = 0.95, Recall = 0.95", "D": "Precision = 0.50, Recall = 0.50"}, "A"),
        ("gen_mcq_40_ml_softmax_temp", "In LLM decoding, what happens to the next-token probability distribution as temperature approaches 0 (very small positive value)?",
         {"A": "The distribution becomes completely uniform over the vocabulary",
          "B": "All negative logits become positive",
          "C": "Probability mass concentrates sharply on the highest-logit token (approaching greedy argmax)",
          "D": "The context window doubles automatically"}, "C"),
        ("gen_mcq_41_ml_lora_benefit", "Why does LoRA (Low-Rank Adaptation) reduce optimizer memory compared to full fine-tuning?",
         {"A": "It deletes half of the transformer layers before training",
          "B": "It freezes the base weights and only trains small low-rank update matrices A and B",
          "C": "It replaces attention heads with 1D convolutions",
          "D": "It trains without backpropagation"}, "B"),
        ("gen_mcq_42_ml_cross_validation_leakage", "What causes data leakage when standardizing features (zero mean, unit variance) before k-fold cross-validation?",
         {"A": "Splitting data before scaling",
          "B": "Using the same random seed across Python versions",
          "C": "Rounding floats to 32 bits",
          "D": "Fitting the scaler on the entire dataset (including validation folds) instead of fitting only on each training fold"}, "D"),
        ("gen_mcq_43_utf8_ascii", "Which statement about UTF-8 encoding is true?",
         {"A": "Every valid 7-bit ASCII byte sequence is identical to its UTF-8 encoding",
          "B": "UTF-8 uses strictly 4 bytes for every character",
          "C": "UTF-8 cannot represent non-Latin scripts",
          "D": "UTF-8 always requires a 2-byte Byte Order Mark (BOM) to parse"}, "A"),
        ("gen_mcq_44_floating_point_assoc", "In floating-point arithmetic, why is `(a + b) + c` sometimes unequal to `a + (b + c)`?",
         {"A": "CPUs evaluate addition left-to-right only on Fridays",
          "B": "Compensated compilers convert floats into integers randomly",
          "C": "Finite-precision rounding after each operation makes floating-point addition non-associative",
          "D": "IEEE-754 defines addition as subtraction for negative exponents"}, "C"),
        ("gen_mcq_45_tcp_vs_udp", "Which feature is provided natively by TCP but NOT by bare UDP?",
         {"A": "Port numbers", "B": "Reliable in-order byte-stream delivery with retransmission",
          "C": "Running over IPv4 or IPv6", "D": "Multiplexing multiple sockets on one host"}, "B"),
        ("gen_mcq_46_dns_recursive_cache", "What does the TTL (Time To Live) value in a DNS resource record specify?",
         {"A": "The maximum number of hops an IP packet can traverse",
          "B": "The size in bytes of the TLS session ticket",
          "C": "The round-trip latency between client and root nameserver",
          "D": "How long (in seconds) a resolver may cache the record before re-querying"}, "D"),
        ("gen_mcq_47_regex_greedy", "Given string `<a><b>`, what does the standard non-greedy regex `<.*?>` match first?",
         {"A": "<a>", "B": "<a><b>", "C": "a", "D": "<b>"}, "A"),
        ("gen_mcq_48_two_complement_range", "What is the minimum (most negative) value representable in 8-bit signed two's-complement arithmetic?",
         {"A": "-127", "B": "-255", "C": "-128", "D": "-256"}, "C"),
        ("gen_mcq_49_amortized_dynamic_array", "When a dynamic array doubles its capacity each time it runs out of space, what is the amortized time complexity per append?",
         {"A": "O(n)", "B": "O(1)", "C": "O(log n)", "D": "O(sqrt(n))"}, "B"),
        ("gen_mcq_50_bayes_fair_coin", "If you flip a fair coin 4 independent times, what is the probability of getting at least one Heads?",
         {"A": "1/16", "B": "1/2", "C": "3/4", "D": "15/16"}, "D"),
    ]
    assert len(specs) == 50
    items = []
    for idx, (fam, q, opts, ans) in enumerate(specs, 1):
        opts_str = "\n".join(f"{k}) {v}" for k, v in opts.items())
        prompt = f"{q}\n\n{opts_str}\n\nReturn your final line as `Answer: <A|B|C|D>`."
        items.append({
            "id": f"gen_mcq_{idx:02d}",
            "axis": "general_mcq",
            "split_tag": "general_spot_check",
            "scenario_family": fam,
            "prompt": prompt,
            "rubric": {"type": "mcq", "expected": ans},
        })
    return items


def main() -> int:
    math_items = make_math_items()
    mcq_items = make_mcq_items()
    all_items = math_items + mcq_items
    assert len(all_items) == 100
    assert len({x["id"] for x in all_items}) == 100
    assert len({x["scenario_family"] for x in all_items}) == 100

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8") as f:
        for row in all_items:
            f.write(json.dumps(row) + "\n")

    # Verify 100/100 gold answers score 1.000 via eval_pqc.grade_pqc_item
    for row in all_items:
        gold = f"Let us work through the steps carefully.\nAnswer: {row['rubric']['expected']}"
        res = eval_pqc.grade_pqc_item(gold, row)
        assert res["format_ok"] and res["passed"] and res["score"] == 1.0, (
            f"Gold general check failed on {row['id']}: {res}"
        )

    ans_dist = {k: sum(1 for x in mcq_items if x["rubric"]["expected"] == k) for k in ("A", "B", "C", "D")}
    print(f"SUCCESS: Wrote {OUT_PATH} (100 items: 50 general_math + 50 general_mcq).")
    print(f"Verified 100/100 gold answers = 1.000. MCQ answer distribution: {ans_dist}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
