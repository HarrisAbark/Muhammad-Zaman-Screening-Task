# Minimal Policy-Gated Packet Assembler

A Python command-line tool that assembles a "micro-packet" from a YAML input file, runs it through a set of policy rules, and either produces a signed output (SHA-256 hash) or rejects it with a structured error.

Built as a solution to the **BFS Technical Screening Task — Engineer #1**.

---

## Table of Contents

1. [Setup](#setup)
2. [Execution](#execution)
3. [Test Outputs](#test-outputs)
4. [Architecture & Design Decisions](#architecture--design-decisions)
5. [Assumptions](#assumptions)
6. [Simplifications](#simplifications)
7. [Why Packet Integrity Hashing Matters](#why-packet-integrity-hashing-matters)
8. [Time Spent](#time-spent)

---

## Setup

**Prerequisites:** Python 3.10+ (developed and tested on Python 3.11.3).

```bash
# Clone the repository
git clone <repo-url>
cd packet-assembler

# Create and activate a virtual environment
python -m venv venv

# Windows (PowerShell)
venv\Scripts\Activate.ps1
# Windows (cmd)
venv\Scripts\activate.bat
# Linux/macOS
source venv/bin/activate

# Install dependencies (only PyYAML is required)
pip install -r requirements.txt
```

---

## Execution

```bash
python assembler.py <input.yaml> [--db packets.db]
```

- `<input.yaml>` — path to the YAML component definition file.
- `--db` — (optional) path to the SQLite counter database. Defaults to `packets.db`.

### Exit Codes

| Code | Meaning |
|------|---------|
| `0`  | All policies passed — signed packet output to stdout. |
| `1`  | One or more policy rules failed — structured rejection JSON output to stdout. |
| `2`  | Operational error (missing file, invalid YAML, counter failure). |

---

## Test Outputs

All tests were run with a fresh `packets.db` (for the sequence reset test) unless otherwise noted. Outputs are reproduced below; note that timestamps and hashes will differ on each run since `assembled_at` and `packet_id` are time/sequence dependent.

### Test 1 — Valid C-007 Component (All Rules Pass)

```bash
python assembler.py tests/test1_c007.yaml
```

**Exit code: 0**

```json
{
  "acceptance_tests": [
    "AT-REQ-001",
    "AT-REQ-002",
    "AT-REQ-004"
  ],
  "assembled_at": "2026-07-13T11:06:04Z",
  "assembler_version": "test-assembler-v0.1",
  "component_id": "C-007",
  "component_name": "Sentinel Request Gateway",
  "cr_authority": "BFS-SPEC-003 Section 4.2",
  "does_not_own": "Downstream service routing, payload transformation, response caching",
  "fail_closed_behaviour": "If the gateway is unavailable, all inbound requests are rejected with HTTP 503. No requests are passed downstream without gateway validation.",
  "owns": "Inbound request authentication, rate limiting, structured request logging",
  "packet_hash": "8f6162f0146148e9b20e9dda0320e96e3c93aeb2d42d0e0afc5980cd4d296b3c",
  "packet_id": "BAP-20260713-001",
  "release": "Release1-MVP",
  "zones": [
    "Zone-External"
  ]
}
```

---

### Test 2 — `does_not_own` Set to "None" (RULE-004 Fails)

```bash
python assembler.py tests/test2_none_dno.yaml
```

**Exit code: 1**

```json
{
  "component_id": "C-007",
  "failures": [
    {
      "reason": "does_not_own must not be the literal string 'None'; every component must have explicit non-responsibilities.",
      "rule": "RULE-004"
    }
  ],
  "packet_id": "BAP-20260713-002",
  "status": "rejected"
}
```

---

### Test 3 — `acceptance_tests` Set to Empty List (RULE-006 Fails)

```bash
python assembler.py tests/test3_empty_at.yaml
```

**Exit code: 1**

```json
{
  "component_id": "C-007",
  "failures": [
    {
      "reason": "acceptance_tests must be a non-empty list.",
      "rule": "RULE-006"
    }
  ],
  "packet_id": "BAP-20260713-003",
  "status": "rejected"
}
```

---

### Test 4 — `release` Set to "Release2" (RULE-002 Fails)

```bash
python assembler.py tests/test4_release2.yaml
```

**Exit code: 1**

```json
{
  "component_id": "C-007",
  "failures": [
    {
      "reason": "release must be exactly 'Release1-MVP'.",
      "rule": "RULE-002"
    }
  ],
  "packet_id": "BAP-20260713-004",
  "status": "rejected"
}
```

---

### Test 5 — Atomic Counter Increment (Run Test 1 Twice)

```bash
# Reset the database first to demonstrate the sequence from 001
del packets.db
python assembler.py tests/test1_c007.yaml
python assembler.py tests/test1_c007.yaml
```

**First run — Exit code: 0**

```json
{
  "acceptance_tests": ["AT-REQ-001", "AT-REQ-002", "AT-REQ-004"],
  "assembled_at": "2026-07-13T11:06:04Z",
  "assembler_version": "test-assembler-v0.1",
  "component_id": "C-007",
  "component_name": "Sentinel Request Gateway",
  "cr_authority": "BFS-SPEC-003 Section 4.2",
  "does_not_own": "Downstream service routing, payload transformation, response caching",
  "fail_closed_behaviour": "If the gateway is unavailable, all inbound requests are rejected with HTTP 503. No requests are passed downstream without gateway validation.",
  "owns": "Inbound request authentication, rate limiting, structured request logging",
  "packet_hash": "8f6162f0146148e9b20e9dda0320e96e3c93aeb2d42d0e0afc5980cd4d296b3c",
  "packet_id": "BAP-20260713-001",
  "release": "Release1-MVP",
  "zones": ["Zone-External"]
}
```

**Second run — Exit code: 0**

```json
{
  "acceptance_tests": ["AT-REQ-001", "AT-REQ-002", "AT-REQ-004"],
  "assembled_at": "2026-07-13T11:06:04Z",
  "assembler_version": "test-assembler-v0.1",
  "component_id": "C-007",
  "component_name": "Sentinel Request Gateway",
  "cr_authority": "BFS-SPEC-003 Section 4.2",
  "does_not_own": "Downstream service routing, payload transformation, response caching",
  "fail_closed_behaviour": "If the gateway is unavailable, all inbound requests are rejected with HTTP 503. No requests are passed downstream without gateway validation.",
  "owns": "Inbound request authentication, rate limiting, structured request logging",
  "packet_hash": "51bfcbcab892ad0cd07c8a32956b01ead9cb58a216230942ca3c0e4382b02405",
  "packet_id": "BAP-20260713-002",
  "release": "Release1-MVP",
  "zones": ["Zone-External"]
}
```

The `packet_id` correctly incremented from `BAP-20260713-001` to `BAP-20260713-002`. Note the `packet_hash` also differs because the `packet_id` and `assembled_at` fields changed.

---

## Architecture & Design Decisions

The code is intentionally separated into logical components as recommended by the specification:

| Module | Responsibility |
|--------|---------------|
| `yaml_parser.py` | **Step 1** — Reads and parses the YAML file; validates the top-level `component` key exists and is a mapping. |
| `counter.py` | SQLite-backed atomic sequence counter. Uses `BEGIN IMMEDIATE` transactions to serialise concurrent access. |
| `packet.py` | **Steps 2 & 4** — Assembles the 12-field packet dict and computes the deterministic SHA-256 hash. |
| `policies.py` | **Step 3** — Seven individually named policy functions, each returning pass/fail with a reason. |
| `assembler.py` | CLI entry point — orchestrates the pipeline and manages exit codes. |

### Key Decisions

1. **Atomic counter via `BEGIN IMMEDIATE`:** The SQLite counter acquires a write lock at the start of the transaction (`BEGIN IMMEDIATE`), guaranteeing that concurrent processes/threads cannot interleave and produce duplicate `NNN` values. The sequence is keyed by date (`YYYYMMDD`) so it resets each UTC day, matching the `BAP-YYYYMMDD-NNN` format.

2. **Deterministic SHA-256 hashing:** The hash is computed over `json.dumps(packet, sort_keys=True)` *before* the `packet_hash` field is added. This avoids the circular dependency of hashing a value that contains itself, and `sort_keys=True` ensures the hash is reproducible regardless of dict insertion order.

3. **Policy functions with a registry:** Each rule is a standalone function registered via a `@rule("RULE-XXX")` decorator. The evaluator iterates all registered rules and collects *every* failure, so the output lists all violations at once rather than failing fast on the first.

4. **Exit code 2 for operational errors:** The spec mandates exit 0 (success) and exit 1 (policy rejection). I added exit 2 for operational errors (missing file, invalid YAML, database failures) to cleanly distinguish between "your input violated policy" and "something went wrong operationally." This is engineering judgement beyond the spec.

5. **Thread-local SQLite connections:** Each thread gets its own SQLite connection to avoid sharing a connection across threads, which is not safe by default.

---

## Assumptions

1. **`packet_id` date resets:** The sequence `NNN` resets at the start of each UTC day (keyed by `YYYYMMDD`). This matches the `BAP-YYYYMMDD-NNN` format, where the date is part of the ID.

2. **All field values come directly from the YAML:** The packet fields map 1:1 from the YAML `component` keys (e.g., `id` → `component_id`, `name` → `component_name`). No transformation is applied beyond field renaming.

3. **`zones` is not policy-checked:** The spec defines 7 rules; none of them validate `zones`. I did not add an extra rule for `zones` to stay faithful to the specification.

4. **Case-insensitive keyword matching for RULE-003 and RULE-005:** The checks for "TBD"/"TODO" (RULE-003) and "rejected"/"blocked"/"denied"/"refused" (RULE-005) are case-insensitive, so "Rejected" and "REJECTED" also satisfy RULE-005.

5. **RULE-004 checks for the literal string "None":** YAML can represent `null` in several ways (`null`, `~`, `Null`, `NULL`). The spec specifically says the value "None" is not acceptable. I interpret this as the literal string `"None"` — if the YAML is parsed as a Python `None` (null), it would be caught by the non-empty check first.

---

## Simplifications

1. **No real cryptographic signing:** The spec says to simulate the signing step with a SHA-256 hash and explicitly states real Sigstore integration is not needed. I used a deterministic hash of the canonical JSON to demonstrate the principle.

2. **Single-file SQLite database:** A local SQLite file is used for the counter. In a production system, this might be a distributed counter service or a database with remote replication. For this task, a local SQLite file satisfies the atomicity requirement.

3. **Timestamp granularity:** `assembled_at` uses second-level precision (`%Y-%m-%dT%H:%M:%SZ`). Microsecond precision was omitted for readability; the format is valid ISO 8601 UTC.

---

## Why Packet Integrity Hashing Matters

Packet integrity hashing ensures that once a packet is assembled and validated, any subsequent modification — intentional or accidental — can be detected by recomputing the hash and comparing it against the stored `packet_hash`. This is the foundation of tamper detection in build pipelines: if a malicious actor or a buggy process alters a field after signing, the hash will no longer match, and downstream consumers can reject the packet. In the real Build Machine system, this would be backed by a cryptographic signature (e.g., Sigstore) so that not only integrity but also **authenticity** (provenance) is verifiable — you can prove *who* produced the packet and that it was not modified after production.

---

## Time Spent

- **Started:** 2026-07-13
- **Submitted:** 2026-07-13
- **Approximate time:** ~1 hour (design and implementation were straightforward given the clear specification).

### What I Found Straightforward

- Separating the pipeline into parser → packet → policies → output was clean and well-defined.
- The policy rules are simple boolean checks with clear pass/fail semantics.
- SQLite's `BEGIN IMMEDIATE` + upsert pattern is a well-trodden approach for atomic counters.

### What I Found Harder Than Expected

- The circular-dependency subtlety in hashing (the hash must not include itself) required careful ordering — compute the hash first, then insert it.
- Interpreting the `does_not_own: "None"` requirement: I had to decide whether YAML `null` and the literal string `"None"` should be treated identically or separately.