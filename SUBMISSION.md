# Submission — Yubi Engineering Campus Challenge (Problem 4)

- **Title**: AI Voice Agent Safety & Invariant Verification
- **Candidate Name**: Kuldeep Dhangad
- **College Name & Roll Number**: VIT Bhopal | 23BSA10129
- **GitHub Repository**: https://github.com/KDGIT005/yubi-challenge-kuldeep-callguard
- **Target Code Commit Hash**: `1e1631cb0402349516e4ad92e3c0a6cb3edc9e47`

---

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily loan-recovery calls create severe compliance and customer-harm risk if agents call outside permitted hours, threaten or abuse borrowers, disclose debt pre-verification, request OTP/PIN/CVV, make false legal claims, or ignore opt-outs. Input is post-ASR text transcripts (JSONL); audio and speech-to-text are out of scope. Rules `R1`–`R8` encode project policy inspired by RBI recovery conduct guidelines (not all statutory mandates). We guarantee deterministic enforcement of defined rules and fail-closed escalation, rather than claiming to catch every violation.

## 2. Solution Approach & Use Case
Compliance teams stream daily transcript batches into the offline `auditor` CLI, receiving `PASS`, `FAIL`, or `HUMAN_REVIEW`, violated rule IDs, `db_totals`, and masked evidence.
- **User flow**: (1) Run `make run` or `auditor audit` with `config/policy.yaml`; (2) check summary counts (`total = PASS + FAIL + HUMAN_REVIEW + duplicates_skipped`) and cumulative `db_totals`; (3) open `output/report.html` to triage `FAIL` and `HUMAN_REVIEW` calls.
- **Trade-off**: Deterministic rules avoid LLM cost, latency, and prompt-injection risk while guaranteeing repeatability, at the cost of bounded recall on novel phrasing—mitigated by routing `UNCERTAIN` matches, unsupported scripts, and unmatched risk terms to `HUMAN_REVIEW`.

## 3. User Interface Design
`src/auditor/report.py` generates a zero-server, self-contained HTML dashboard with no external CDN assets (`--network none` safe). It presents KPI totals, a proportional verdict bar, a violations-by-rule table (`CONFIRMED` vs `UNCERTAIN`), a per-agent breakdown, and a JavaScript-filtered drill-down displaying HTML-escaped, PII-masked evidence snippets.

## 4. System Architecture & Technical Approach
1. **Streaming Ingestion (`ingest.py`)**: Reads JSONL line-by-line in constant memory, computes canonical SHA-256 `content_hash`, validates strict Pydantic schemas (`models.py`), and isolates malformed JSON, lone surrogates (`\ud800`), deep nesting (`RecursionError`), or `>4300`-digit integers into per-line quarantine (`HUMAN_REVIEW`).
2. **Normalisation & Masking (`normalize.py`, `masking.py`)**: Performs NFKC normalisation, leetspeak decoding, spaced/repeated-letter collapse, Hinglish alias mapping, spoken-digit extraction, clause-scoped negation (splitting commas, `"agar"`/`"if"`, and Hinglish conditional `"to"`), and non-Latin script detection. `mask_pii`/`mask_identifier` redact Aadhaar/cards (space/hyphen/dot/slash/spoken), PAN, phones (including inside `call_id`/`agent_id`), emails, loan/account IDs, and forward/reversed OTP/PIN/CVV (excluding unstructured names/addresses).
3. **Pure Rule Engine (`rules/r1_hours.py`–`r8_identity.py`, `engine.py`)**: Pure `(call, policy) -> list[Finding]` evaluators plus `RISK_SAFETY_NET` and exception isolation (`I2`).
4. **Parallelism & Storage (`pipeline.py`, `store.py`)**: `multiprocessing.Pool` (`imap`) bypasses CPython's GIL for CPU-bound regex evaluation while one main-process writer batches SQLite WAL transactions.

## 5. Invariants, Concurrency & Edge Conditions
Verified by 61 `pytest` and `hypothesis` tests (`tests/test_invariants.py`, `tests/test_ingest_resilience.py`, `tests/test_group2_recall.py`, `tests/test_group3_false_alarms.py`, `tests/test_group4_masking.py`):
- **I1 (Accounting)**: Every line increments `PASS`, `FAIL`, `HUMAN_REVIEW`, or `duplicates_skipped`.
- **I2 (Fail closed)**: Surrogates, deep JSON, `>4300`-digit ints, missing TZ, empty turns, non-Latin scripts, and rule crashes yield `HUMAN_REVIEW`.
- **I3 (Determinism)**: Identical outputs across `workers=1` vs `workers=2` and reversed order.
- **I4 (Idempotency)**: SQLite `UNIQUE(call_id, content_hash, policy_version)` deduplicates retries; differing content triggers `call_conflicts`.
- **I5 (Monotonicity)**: Proven via Hypothesis (`PASS < HUMAN_REVIEW < FAIL`).
- **I6 (PII safety)**: Scrubbed across `engine.py`, `store.py`, and `report.py`.
- **I7 (Immutability)**: Downstream layers may only append `UNCERTAIN` findings.

## 6. Empirical Benchmarks & Performance Metrics
Measured on host **Python 3.14.0** (Windows 11, AMD64, 12 cores, 7.4 GB RAM; Docker was unavailable locally, so `python:3.12.8-slim` container numbers await `make bench` on a Docker host):
- **100k standard calls (`3–4` turns, `seed=42`)**: Latency `p50=0.4297 ms`, `p95=0.7561 ms`, `p99=0.9480 ms`; 5k heap `5.04 MiB`; 1w `89.121s` (`1,122.1/s`, RSS `42.78 MiB`); 2w `35.653s` (`2,804.8/s`, `2.50x`); 4w `20.069s` (`4,982.9/s`, `4.44x`, RSS `51.01 MiB`).
- **10k long calls (`20–60` turns, `seed=42`)**: Latency `p50=3.3193 ms`, `p95=6.5669 ms`, `p99=9.7136 ms`; 5k heap `13.91 MiB`; 1w `50.952s` (`196.3/s`); 2w `23.077s` (`433.3/s`, `2.21x`); 4w `16.636s` (`601.1/s`, `3.06x`, RSS `76.01 MiB`).
- **Accuracy caveat**: `1.0000` precision/recall on `5,000` synthetic calls is inflated by shared assumptions; `data/holdout/` awaits unseen hand-written evaluation.

## 7. Trade-Off Analysis & Scalability Limits (10x)
At 1M calls/day (10x): (1) SQLite single-writer lock across containers bottlenecks—migrate to partitioned PostgreSQL keeping `(call_id, content_hash, policy_version)` uniqueness; (2) batch JSONL files lag—consume Kafka/SQS streams; (3) large HTML tables bloat browsers—paginate via indexed queries.

## 8. AI Assistance Audit Log
- **Tools & models used**: **Antigravity (Gemini 4 Hydrogen)** for implementation, optimization, and testing; **Claude** for problem selection, master prompt design, and code review.
- **Review flaws caught & fixed**: (1) `ingest.py` crashed batches on `\ud800` surrogates, deep JSON, and `>4300`-digit integers; (2) `normalize.py` leaked negation across commas/Hinglish `"to"`/trailing `"agar"` and concatenated ISO timestamps in `words_to_digit_sequences`; (3) postal `"pin code"` and `"a shame"` triggered false alarms; (4) dot/slash IDs, emails/accounts, and `call_id` phones leaked unmasked; (5) `Makefile`/`Dockerfile` needed Linux host UID mapping (`--user $(id -u):$(id -g)`).
