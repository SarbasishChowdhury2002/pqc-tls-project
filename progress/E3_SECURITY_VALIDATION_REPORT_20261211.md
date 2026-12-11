# E3 Security Validation Report

**Project:** Post-Quantum Cryptography on Network Protocols  
**Research framing:** Policy-Constrained Context-Aware TLS 1.3 Configuration Selection for Incremental Post-Quantum Migration  
**Date:** 11 December 2026  
**Status:** PARTIALLY COMPLETE — CORE EVIDENCE PRESERVED

---

## 1. Executive Summary

The E3 security validation has produced evidence across parser robustness,
TLS adapter behavior, negotiation failure handling, configuration snapshot
isolation, retry instrumentation, and source-level static auditing.

The parser campaigns completed:
- 250,000 deterministic mutation iterations.
- 1,021,991 parser status and invariant checks.
- 71 structured boundary-value checks.
- Zero reported failures in the recorded campaigns.
- AddressSanitizer and UndefinedBehaviorSanitizer instrumentation.

TLS adapter regression evidence includes five F2 smoke cases and eight
F4 alternative-selection cases, all passing.

F3A, F3B, F3C, and F3D recorded scenarios passed. F7 demonstrated a
measurement-failure retry followed by a successful fresh attempt.

The P9 static audit passed for the recorded source scope.

E3 is NOT declared fully complete. Broader P1-P4 adversarial coverage,
additional F7 fault-type coverage, and final evidence reconciliation remain.

## 2. Evidence Register

### 2.1 Parser security

| Evidence | Result | Artifact |
|---|---|---|
| Existing parser regression | 30 checks, 0 failures | build/test_client_hello_parser |
| Deterministic mutation campaign | 250,000 iterations | archive/e3_parser_fuzz_20261211T092751Z.tar.gz |
| Mutation status/invariant checks | 1,021,991 | Same archive |
| Structured boundary campaign | 71 checks, 0 failures | archive/e3_parser_boundaries_20261211T093140Z.tar.gz |
| Sanitizer-instrumented campaigns | PASS, no reported diagnostics | Respective campaign archives |

Mutation campaign seed: 0x20261211.

Boundary coverage included:
- Missing, empty, odd, truncated, and inconsistent supported_groups vectors.
- Duplicate group identifiers.
- Missing and empty key_share vectors.
- Truncated key_share entry headers.
- Zero-length and truncated key exchanges.
- Duplicate key-share identifiers.
- Maximum supported_groups vector.
- Maximum key_share vector.
- Output-structure and allocation-cleanup invariants.

Limitation: the mutation campaign is deterministic and bounded. It is
not coverage-guided fuzzing and does not establish the absence of all
parser vulnerabilities.

### 2.2 TLS adapter and selector integration

| Evidence | Result | Artifact |
|---|---|---|
| F2 adapter regression | 5 smoke cases passed | logs/f2_snapshot_regression.log |
| F4 alternative selection | 8 cases passed, 0 failed | logs/f4_snapshot_regression.log |
| Updated adapter evidence | Archived | archive/e3_updated_adapter_evidence_20261210T104912Z.tar.gz |
| Configuration snapshot/HRR isolation | Archived | archive/config_snapshot_isolation_20261210T103717Z.tar.gz |

F2 includes injected SSL_set1_groups_list application failure and
fail-closed behavior.

F4 includes ranked alternative selection, candidate exhaustion, and
failure handling. The recorded eight cases passed.

Snapshot isolation evidence records that an existing HRR connection
retains its configuration snapshot while a new connection observes
the updated configuration.

### 2.3 F3 failure and adversarial scenarios

| Scenario | Recorded outcome | Evidence |
|---|---|---|
| F3A negotiation failure | PASS | logs/f3a_negotiation_failure.log |
| F3B handshake deadline | PASS | logs/f3b_handshake_deadline.log |
| F3C malformed ClientHello | PASS | logs/f3c_malformed_client_hello_20261209.log |
| F3D HRR mutation | PASS | logs/f3d_hrr_mutation_final.log |

F3C records parser rejection of malformed input and an alert.
F3D records rejection of a mutated ClientHello during the HRR flow.

These results establish the recorded scenarios only. They do not establish
complete coverage of every P1-P4 adversarial case.

### 2.4 F7 retry instrumentation

Evidence: logs/f7_real_tls_retry_20261210_142053.jsonl

Recorded attempts:
- Attempt 1: INVALID; classified F7 because
  client_handshake_duration_invalid was recorded.
- Attempt 2: PASS; no measurement errors.

This demonstrates one real TLS retry path. It does not demonstrate
all possible instrumentation and fault-injection categories.

### 2.5 P9 static audit

Result: PASS.

Evidence:
logs/p9_static_audit_20261210T104624Z.log

Recorded audit scope:
- src/tls_adapter.c
- src/selector.c
- src/tls_adapter.h

Recorded findings:
- Forbidden API: NONE.
- Default or wildcard string literal: NONE.
- Production adapter group-application call:
  SSL_set1_groups_list.
- Production adapter group-call count: 1.

Recorded source hashes:

selector.c:
40b609edca30e43ce968da06de53ba1781b47c3ef639573b62ec806663e51543

tls_adapter.c:
7e11581e0be99ed4b5588c080f6310467fdd1ea0468ccc498c5a96d01acdec8e

tls_adapter.h:
96da1f8631b3e47d244b18d7f4b7b2f2fcf168f94cc20ab2625b4f4105fb41c6

### 2.6 Netem instrumentation and live TLS evidence

Archive:
archive/e3_netem_stats_milestone_20261211T092346Z_corrected.tar.gz

Archive SHA-256:
659ddd0e849d8f4844710ceaa0ec02e3149aab164b420547437f6542c8aa026f

Recorded live trial:
logs/e3_high_loss_10pct_stats_B2_P0_M0_20261211.jsonl

Result:
- TLS 1.3 handshake completed.
- Negotiated group: MLKEM768.
- Measurement errors: none.
- Client egress: 11 packets, 1 dropped.
- Server egress: 8 packets, 2 dropped.

This is one successful trial with observed packet drops in both directions.
It is not a reliability estimate or a statistically sufficient
performance characterization.

## 3. Archive Integrity Register

The following archive SHA-256 values were recorded after verification.

| Archive | SHA-256 |
|---|---|
| e3_netem_stats_milestone_20261211T092346Z_corrected.tar.gz | 659ddd0e849d8f4844710ceaa0ec02e3149aab164b420547437f6542c8aa026f |
| e3_parser_fuzz_20261211T092751Z.tar.gz | 51b3a700185337270b38935c3c75c3fd670e9589672755c9041ab14d02126b50 |
| e3_parser_boundaries_20261211T093140Z.tar.gz | ce6536ac51bde9ccea9b376f5281f0e4a92b895ec714875912ebc755f18e333f |
| e3_updated_adapter_evidence_20261210T104912Z.tar.gz | b39f460f526f352f02db6981b1afd38f60267be3c3e981ab984f72d2d61b6606 |
| config_snapshot_isolation_20261210T103717Z.tar.gz | 61a72cb8fbebdb304ea3f366a2b519fb1b2e0b05d4e02f180c7c717b3375c6aa |

The three December 11 archives have internal file checksum verification
and external archive checksum verification recorded as PASS.

## 4. Outstanding E3 Work

The following work remains open:

1. Broader P1-P4 adversarial scenario coverage.
2. Additional F7 fault-injection categories beyond the demonstrated
   measurement-invalid retry path.
3. Final cross-check of test requirements against the implementation
   specification and evidence artifacts.
4. Final E3 evidence freeze and reproducibility review.

Do not interpret a passing targeted test as proof of complete scenario
coverage.

## 5. Research Reporting Guidance

The paper may report:
- A deterministic bounded parser mutation campaign of 250,000 iterations.
- 1,021,991 recorded parser status and invariant checks.
- A 71-check structured parser boundary campaign.
- Sanitizer-instrumented execution with no reported diagnostics.
- Five passing F2 smoke cases and eight passing F4 cases.
- Passing recorded F3A-F3D scenarios.
- One demonstrated F7 measurement retry path.
- A passing P9 source-level static audit within its stated scope.
- One live TLS trial with MLKEM768 and observed netem drops in both
  directions.

The paper must not claim:
- Exhaustive parser security.
- Coverage-guided fuzzing.
- Complete P1-P4 adversarial coverage.
- Complete F7 fault-type coverage.
- General high-loss TLS reliability from one successful trial.
- Fully post-quantum TLS: the tested configuration uses PQ key
  establishment with classical authentication.

## 6. Overall Status

E3 SECURITY VALIDATION: PARTIALLY COMPLETE.

The evidence collected to date is preserved in individual archives and
identified by SHA-256. Outstanding adversarial and fault-injection work
must be completed or explicitly documented as a limitation before
claiming E3 completion.

Target manuscript deadline: 20 December 2026.
