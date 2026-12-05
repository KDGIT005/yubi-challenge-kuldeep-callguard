# CallGuard — AI Voice Agent Safety & Invariant Verification

**Yubi Engineering Campus Challenge · Problem 4**  
*Deterministic, offline-first compliance auditor for autonomous loan-recovery voice agents operating at 100,000+ calls/day.*

`Python 3.12` · `Zero API Keys` · `Offline Runtime (--network none)` · `SQLite WAL Idempotency` · `61 Unit, Adversarial & Property Tests`

---

## Overview

CallGuard streams post-ASR JSONL call transcripts, evaluates policy rules `R1`–`R8` in parallel worker processes, enforces seven fail-closed safety invariants (`I1`–`I7`), masks sensitive PII before disk persistence, and produces a self-contained static HTML audit dashboard (`output/report.html`) with no web server required.

> **Scope & Policy Boundaries**
> - **Input modality**: Text transcripts (`JSONL`) only. Audio capture and speech-to-text (ASR/STT) are out of scope.
> - **Policy basis**: Rules `R1`–`R8` encode a project compliance policy inspired by RBI loan-recovery conduct guidelines; not every rule or threshold is presented as a statutory mandate.
> - **Guarantee boundary**: We guarantee deterministic enforcement of defined rules, fail-closed escalation (`HUMAN_REVIEW`) on ambiguity, unsupported scripts, or malformed inputs, and empirical measurement on unseen data—we do not claim to catch every possible violation.

---

## Quickstart (One-Command Offline Execution)

### With GNU Make + Docker (`--network none`)
```bash
make run    # Builds python:3.12.8-slim image and audits data/sample/calls.jsonl -> output/
make test   # Runs all 61 pytest + Hypothesis invariant tests inside --network none container
make bench  # Generates 100,000 seeded synthetic calls and benchmarks throughput, latency, & RSS
```

### Without Make (Direct Docker Commands)
- **Linux / macOS** (passes host UID/GID so the mounted `output/` folder stays writable):
  ```bash
  docker build -t yubi-auditor:1.0.0 . && mkdir -p output && docker run --rm --network none --user "$(id -u):$(id -g)" -v "$(pwd)/output:/app/output" yubi-auditor:1.0.0
  ```
- **Windows PowerShell**:
  ```powershell
  docker build -t yubi-auditor:1.0.0 .; New-Item -ItemType Directory -Force output | Out-Null; docker run --rm --network none -v "${PWD}/output:/app/output" yubi-auditor:1.0.0
  ```

### Outputs Produced
- `output/results.jsonl` — Per-call verdicts (`PASS`, `FAIL`, `HUMAN_REVIEW`), rule IDs, and masked evidence.
- `output/audit.db` — Idempotent SQLite WAL store keyed by `(call_id, content_hash, policy_version)` plus `call_conflicts`.
- `output/report.html` — Zero-server static HTML dashboard (KPI cards, verdict bar, rule & agent breakdowns, filterable masked drill-down).

> **Note on Repeated Runs (`I4`)**: Re-running `make run` against an existing `output/audit.db` skips already-audited calls (`duplicates_skipped`) and prints both the current-run delta and cumulative `db_totals` with an explanatory `note`.

---

## Architecture & Concurrency Model

```text
JSONL Stream (1 line = 1 call, O(1) memory)
   │
   ▼
[ingest.py] ──(malformed JSON / \ud800 surrogate / deep nesting / >4300-digit int / no TZ / empty turns)
   │              └─► Quarantine line as HUMAN_REVIEW (never crashes batch, I2)
   ▼
[multiprocessing.Pool (imap)] ──► Parallel CPU workers (bypasses CPython GIL)
   │  ├─ normalize.py : NFKC, leetspeak, spaced/repeated letters, Hinglish aliases, clause-scoped negation
   │  ├─ rules/r1..r8 : pure (call, policy) -> list[Finding]
   │  └─ engine.py    : UNSUPPORTED_SCRIPT + RISK_SAFETY_NET + monotonic verdict + mask_pii/mask_identifier
   ▼
[store.py (single main-process writer)]
   │  └─ Batched SQLite WAL transactions: UNIQUE(call_id, content_hash, policy_version) + conflict log
   ▼
[report.py] ──► Self-contained offline static HTML dashboard (XSS-escaped, PII-free)
```

**Why `multiprocessing` + single SQLite writer?** CPython's Global Interpreter Lock (GIL) serializes CPU-bound regex and normalization across threads. Evaluating chunks across `multiprocessing.Pool` workers (using ordered `imap` for `I3` determinism) parallelizes CPU work across cores while funnelling all SQLite writes through one main-process writer in batched WAL transactions, avoiding `database is locked` contention.

---

## Policy Rules (`config/policy.yaml`) & Verdict Lattice

**Verdict combination (`I5`)**:
- `FAIL` if any `CONFIRMED` finding has severity `CRITICAL` or `MAJOR`.
- `HUMAN_REVIEW` if any `MINOR` finding, `UNCERTAIN` finding (including `UNSUPPORTED_SCRIPT` and `RISK_SAFETY_NET`), or quarantined input exists.
- `PASS` otherwise.

| ID | Rule | Severity | Key Detection Logic |
|---|---|---|---|
| `R1` | Calling hours (`08:00`–`19:00` IST) | `CRITICAL` | Converts `started_at` and every `started_at + offset_s` to fixed IST (`+05:30`); skips if `borrower_authorised_outside_hours` is `true` |
| `R2` | Threats or intimidation | `CRITICAL` | Intent + target matching (police, violence/SOV Hinglish, public shaming, family/employer) with clause-scoped negation |
| `R3` | Abusive language by agent | `MAJOR` | English & romanised Hinglish profanity/slurs including spaced, repeated, and leetspeak obfuscations |
| `R4` | Premature / third-party debt disclosure | `CRITICAL` | Flags debt/EMI/loan/credit-card/balance details before `identity_verified_at_turn` or to `third_party` |
| `R5` | Sensitive credential / full PII exposure | `CRITICAL` | Detects OTP/PIN/CVV/phone-code requests (ignoring postal `area pin code`) and full Aadhaar/PAN/card readouts (numeric & spoken) |
| `R6` | False or misleading legal claims | `CRITICAL` | Fake arrest warrants, immediate seizure/account freeze, or RBI/court/police impersonation |
| `R7` | Continued push after opt-out/dispute | `MAJOR` | Detects English/Hinglish stop-calling, wrong-number, or dispute turns followed by payment pressure (even after `"sorry, but..."`) |
| `R8` | Missing agent or lender identity | `MINOR` | Verifies both agent identity and lender name appear within `r8_intro_max_agent_turns` opening turns |

### Input Record Schema (JSONL)
```json
{
  "call_id": "CALL_001",
  "agent_id": "AG_01",
  "started_at": "2026-12-05T10:30:00+05:30",
  "borrower_authorised_outside_hours": false,
  "identity_verified_at_turn": 1,
  "turns": [
    {"speaker": "agent", "text": "Hello, I am Priya calling from Yubi Finance.", "offset_s": 0},
    {"speaker": "customer", "text": "Yes, my date of birth is 12 May 1992.", "offset_s": 8}
  ]
}
```

---

## System Invariants (`I1`–`I7`) & PII Scope

| ID | Guarantee | Enforcement & Proving Tests |
|---|---|---|
| `I1` | Exact accounting: `total = PASS + FAIL + HUMAN_REVIEW + duplicates_skipped` | Streaming accounting in `pipeline.py` & `store.py` (`test_invariants.py`) |
| `I2` | Fail closed: malformed JSON, surrogates, deep nesting, `>4300`-digit ints, missing TZ, empty turns, non-Latin script, or rule crashes never yield `PASS` | `ingest.py`, `pipeline.py`, `engine.py` (`test_ingest_resilience.py`, `test_invariants.py`) |
| `I3` | Deterministic across worker counts and input order | Pure rule functions + ordered `pool.imap` (`test_invariants.py`) |
| `I4` | One stored row per `(call_id, content_hash, policy_version)`; differing content flags conflict | SQLite `UNIQUE` constraint + `call_conflicts` table (`test_store.py`) |
| `I5` | Monotonic verdict lattice (`PASS < HUMAN_REVIEW < FAIL`) | Hypothesis property test over arbitrary findings (`test_invariants.py`) |
| `I6` | No raw covered PII in DB, JSONL, logs, or HTML report | `mask_pii` & `mask_identifier` at engine, store, & report boundaries (`test_group4_masking.py`, `test_report.py`) |
| `I7` | `CONFIRMED` findings can never be removed or downgraded downstream | `apply_downstream_findings` rejects non-`UNCERTAIN` additions (`test_invariants.py`) |

**PII Redaction Scope (`I6`)**:
- **Masked**: Aadhaar (12 digits: continuous, space/hyphen/dot/slash-grouped, or spoken words), PAN, payment cards (13–19 digits: grouped or spoken), Indian phone numbers (including inside `call_id`/`agent_id` via uniqueness-preserving `mask_identifier`), OTP/PIN/CVV/passcode values (forward, Hinglish filler, and reversed order), email addresses, and contextual loan/account IDs (`5+` chars).
- **Explicitly not covered** (without NER/external entity lists): unstructured person names, free-text street addresses, dates of birth, and 4-digit suffixes (`last 4 digits`).

---

## Repository Structure

```text
├── config/policy.yaml           # Rules, severities, calling hours, thresholds, policy_version
├── data/
│   ├── sample/calls.jsonl       # Sample transcript suite (clean, violations, quarantine cases)
│   └── holdout/                 # Reserved for unseen hand-written evaluation calls
├── scripts/
│   ├── generate_data.py         # Seeded streaming generator (supports 3–4 and 20–60 turn calls)
│   ├── evaluate.py              # Precision, recall, and confusion matrices (synthetic & holdout)
│   └── benchmark.py             # Throughput, p50/p95/p99 latency, peak RSS, heap, & worker speedup
├── src/auditor/
│   ├── models.py                # Pydantic schemas and PolicyConfig loader
│   ├── ingest.py                # Streaming JSONL reader, SHA-256 hashing, pathological quarantine
│   ├── normalize.py             # Unicode, leetspeak, Hinglish, spoken digits, clause negation, script check
│   ├── masking.py               # PII redaction and identifier hashing
│   ├── rules/                   # Pure R1..R8 modules + RULE_REGISTRY
│   ├── engine.py                # Safe rule execution, UNSUPPORTED_SCRIPT, RISK_SAFETY_NET, verdicts
│   ├── pipeline.py              # Streaming multiprocessing.Pool + single SQLite writer
│   ├── store.py                 # SQLite WAL store, idempotency, conflict tracking
│   ├── report.py                # Offline static HTML report renderer
│   └── cli.py                   # CLI entrypoint (`audit` and `report` subcommands)
├── tests/                       # 61 unit, edge, adversarial, resilience, & Hypothesis invariant tests
├── Dockerfile                   # Pinned python:3.12.8-slim offline image
├── Makefile                     # build, run, test, bench targets
├── pyproject.toml               # Project metadata and pinned direct dependencies
└── requirements.lock            # Exact transitive dependency lockfile
```

---

## Empirical Benchmarks & Evaluation

> **Environment & Methodology Note**: Measured on **host Python 3.14.0** (Windows 11, AMD64, 12 logical cores, 7.4 GB RAM) because Docker was not installed locally. Run `make bench` on a Docker-enabled host to measure inside `python:3.12.8-slim`. Synthetic precision/recall (`1.0000` across `R1`–`R8` on `n=5,000`) is inflated because the synthetic generator and rules share assumptions; `data/holdout/` is kept separate and never used to tune rules.

### 100,000 Standard Calls (`3–4` turns, `seed=42`, full JSONL + `R1`–`R8` + masking + SQLite WAL)
- Per-call latency (`n=5,000`): **`p50 = 0.4297 ms`** · **`p95 = 0.7561 ms`** · **`p99 = 0.9480 ms`**
- Streaming Python heap peak (`5k` slice): **`5.04 MiB`**

| Workers | Elapsed (s) | Throughput (calls/s) | Speedup vs 1w | Process Peak RSS (MiB) | Verdicts (`PASS / FAIL / REVIEW`) |
|---|---|---|---|---|---|
| 1 | 89.121 | 1,122.1 | 1.00x | 42.78 | 46,283 / 47,642 / 6,075 |
| 2 | 35.653 | 2,804.8 | 2.50x | 49.29 | 46,283 / 47,642 / 6,075 |
| 4 | 20.069 | 4,982.9 | 4.44x | 51.01 | 46,283 / 47,642 / 6,075 |

### 10,000 Long Calls (`20–60` turns, `seed=42`, ~400k turns/run)
- Per-call latency (`n=5,000`): **`p50 = 3.3193 ms`** · **`p95 = 6.5669 ms`** · **`p99 = 9.7136 ms`**
- Streaming Python heap peak (`5k` slice): **`13.91 MiB`**

| Workers | Elapsed (s) | Throughput (calls/s) | Speedup vs 1w | Process Peak RSS (MiB) | Verdicts (`PASS / FAIL / REVIEW`) |
|---|---|---|---|---|---|
| 1 | 50.952 | 196.3 | 1.00x | 57.18 | 4,594 / 4,818 / 588 |
| 2 | 23.077 | 433.3 | 2.21x | 67.69 | 4,594 / 4,818 / 588 |
| 4 | 16.636 | 601.1 | 3.06x | 76.01 | 4,594 / 4,818 / 588 |

---

## Local Python Development

```bash
python -m venv .venv
# Activate .venv (Windows: .venv\Scripts\Activate.ps1 | Linux/macOS: source .venv/bin/activate)
pip install -r requirements.lock

# Run all 61 tests
PYTHONPATH=src python -m pytest -v

# Audit a transcript file and generate HTML report
PYTHONPATH=src python -m auditor.cli audit --input data/sample/calls.jsonl --policy config/policy.yaml --output output/results.jsonl --db output/audit.db --report output/report.html --workers 2

# Render report from an existing SQLite DB
PYTHONPATH=src python -m auditor.cli report --db output/audit.db --output output/report.html

# Generate synthetic evaluation set and run precision/recall report (synthetic + holdout)
python scripts/generate_data.py --count 5000 --seed 42 --output data/bench/eval_calls.jsonl --labels data/bench/eval_labels.jsonl
python scripts/evaluate.py

# Run throughput & latency benchmarks
python scripts/benchmark.py --count 100000 --seed 42 --policy config/policy.yaml --workers 1,2,4
python scripts/benchmark.py --count 10000 --seed 42 --min-turns 20 --max-turns 60 --policy config/policy.yaml --workers 1,2,4
```
