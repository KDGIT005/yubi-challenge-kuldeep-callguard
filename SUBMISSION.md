# Submission — Yubi Engineering Campus Challenge (Problem 4)

- **Title**: AI Voice Agent Safety & Invariant Verification
- **Candidate Name**: Kuldeep Dhangad
- **College Name & Roll Number**: VIT Bhopal | 23BSA10129
- **GitHub Repository**: https://github.com/KDGIT005/yubi-challenge-kuldeep-callguard
- **Target Code Commit Hash**: `75208ff7835c77c49d98a9d0c203d8068db82c6d`

---

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily loan-recovery calls create severe compliance and customer-harm risk if agents call outside permitted hours, threaten or abuse borrowers, disclose debt pre-verification, request OTP/PIN/CVV, make false legal claims, or ignore opt-outs. Input is post-ASR text transcripts (JSONL); audio and speech-to-text are out of scope. Rules `R1`–`R8` encode project policy inspired by RBI recovery conduct guidelines (not all statutory mandates). We guarantee deterministic enforcement of defined rules and fail-closed escalation, rather than claiming to catch every violation.

## 2. Solution Approach & Use Case
Compliance teams stream daily transcript batches into the offline `auditor` CLI, receiving `PASS`, `FAIL`, or `HUMAN_REVIEW`, violated rule IDs, and masked evidence.
- **User flow**: (1) Run `make run` or `auditor audit` with `config/policy.yaml`; (2) check summary counts (`total = PASS + FAIL + HUMAN_REVIEW + duplicates_skipped`); (3) open `output/report.html` to triage `FAIL` and `HUMAN_REVIEW` calls.
- **Trade-off**: Deterministic rules avoid LLM cost, latency, and prompt-injection risk while guaranteeing repeatability, at the cost of bounded recall on novel phrasing—mitigated by routing `UNCERTAIN` matches to `HUMAN_REVIEW`.

## 3. User Interface Design
`src/auditor/report.py` generates a zero-server, self-contained HTML dashboard with no external CDN assets (`--network none` safe). It presents KPI totals, a proportional verdict bar, a violations-by-rule table (`CONFIRMED` vs `UNCERTAIN`), a per-agent breakdown sorted by failure count, and an interactive JavaScript-filtered drill-down displaying HTML-escaped, PII-masked evidence snippets.

## 4. System Architecture & Technical Approach
1. **Streaming Ingestion (`ingest.py`)**: Reads JSONL line-by-line in constant memory, computes canonical SHA-256 `content_hash`, and validates strict Pydantic schemas (`models.py`), quarantining malformed JSON, missing timezones, or empty transcripts without aborting the batch.
2. **Normalisation & Masking (`normalize.py`, `masking.py`)**: Performs NFKC normalisation, leetspeak decoding, spaced/repeated-letter collapse, Hinglish alias mapping, spoken-digit extraction, and clause-scoped negation (so *"Agar payment nahi kiya toh police aayegi"* triggers `R2`, while *"We will not call the police"* passes). `mask_pii` redacts Aadhaar, PAN, card, phone, and OTP/PIN/CVV values.
3. **Pure Rule Engine (`rules/r1_hours.py`–`r8_identity.py`, `engine.py`)**: Each rule is a pure function `(call, policy) -> list[Finding]`. `engine.py` wraps every rule in `try/except` and computes verdicts via a monotonic lattice.
4. **Parallelism & Storage (`pipeline.py`, `store.py`)**: Because CPython's GIL serializes CPU-bound regex work across threads, `multiprocessing.Pool` evaluates chunks across worker processes via ordered `imap` while the main process acts as a single SQLite WAL writer using batched transactions.

## 5. Invariants, Concurrency & Edge Conditions
Verified by 40 `pytest` and `hypothesis` tests (`tests/test_invariants.py`, `tests/test_store.py`, `tests/test_adversarial.py`):
- **I1 (Accounting)**: Every input line increments one bucket (`PASS`, `FAIL`, `HUMAN_REVIEW`, or `duplicates_skipped`).
- **I2 (Fail closed)**: Malformed JSON, missing timezone, empty `turns`, or rule crashes yield `HUMAN_REVIEW`.
- **I3 (Determinism)**: Identical outputs across `workers=1` vs `workers=2` and reversed input order.
- **I4 (Idempotency)**: SQLite `UNIQUE(call_id, content_hash, policy_version)` deduplicates retries; differing content for the same `call_id` triggers `call_conflicts`.
- **I5 (Monotonicity)**: Proven via Hypothesis (`PASS < HUMAN_REVIEW < FAIL`).
- **I6 (PII safety)**: Scrubbed across `engine.py`, `store.py`, and `report.py`.
- **I7 (Immutability)**: `apply_downstream_findings` rejects non-`UNCERTAIN` additions and preserves `CONFIRMED` findings.

## 6. Empirical Benchmarks & Performance Metrics
Measured on Windows 11 (AMD64, 12 logical cores, 7.4 GB RAM, Python 3.14.0) using 100,000 seeded synthetic calls (`seed=42`, full JSONL + `R1`–`R8` + masking + SQLite WAL):
- **Per-call rule latency (`n=5,000`)**: `p50 = 0.2915 ms`, `p95 = 0.4754 ms`, `p99 = 0.6210 ms`.
- **Streaming Python heap peak (5k slice)**: `4.84 MiB`.
- **Throughput & worker scaling**: 1 worker `39.617s` (`2,524.2 calls/s`, RSS `42.25 MiB`); 2 workers `22.183s` (`4,507.9 calls/s`, `1.79x`, RSS `48.35 MiB`); 4 workers `11.981s` (`8,346.8 calls/s`, `3.31x`, RSS `50.45 MiB`).
- **Accuracy caveat**: On `5,000` synthetic calls, per-rule precision/recall is `1.0000`, which is inflated because the generator and rules share assumptions. `data/holdout/` is untouched for unseen hand-written evaluation.

## 7. Trade-Off Analysis & Scalability Limits (10x)
Single-node multiprocessing + SQLite comfortably processes 100k calls in ~12 seconds. At 10x (1M calls/day): (1) SQLite's single-writer lock across containers bottlenecks—migrate to sharded PostgreSQL with the same `(call_id, content_hash, policy_version)` unique constraint; (2) single-file JSONL ingestion lags—consume partitioned Kafka/SQS streams; (3) large single-file HTML tables bloat browsers—paginate drill-downs via indexed queries.

## 8. AI Assistance Audit Log
- **Tools used**: Antigravity (Gemini) for architecture, code, and test authoring; `[Add any other tools used, e.g., Claude, if applicable]`.
- **Real flaw caught & fixed**: `words_to_digit_sequences` initially merged multi-digit tokens across punctuation, turning ISO timestamps (`2026-12-05 20:15:00`) and CSS `rgba(...)` values into false 10-digit PII alerts in HTML tests. Fixed by restricting sequence extraction to single-digit tokens and spoken digit words while preserving punctuation boundaries.
