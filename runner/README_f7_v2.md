# PQC TLS experiment runner / F7 patch (initial integration)

Source bundle SHA-256 used to prepare this patch:
`65623cca491ae7e9e374aebe07df42ba87afc78696949b2a533de6e06d2aea37`.

## Scope

This patch adds a separate one-connection TLS executable and Python controller.
It does not modify the T-10 calibration harness or the existing selector,
ClientHello parser, or TLS adapter. The C executable links the production
adapter; do not define `PQC_ENABLE_TEST_FAULT_INJECTION` when building it.

This is an initial runner integration for measurement validation and F7 retry.
It is not yet a complete ratified E1 implementation: the frozen seeded
interleaving schedule, complete decision-time telemetry/RA-1 replay,
per-run environment manifest, capture-audit reconciliation, and full
controller deadline/cleanup semantics still require integration and tests.
Do not use this patch to collect confirmatory data.

## Files

- `src/experiment_trial.c`: one-connection TLS 1.3 server/client. Uses the
  current production adapter and fixed TLS_AES_128_GCM_SHA256 / ECDSA cert.
  Client offers key shares for all three groups.
- `runner/experiment_controller.py`: process controller, two-sided netem
  configuration, append-only JSONL attempt records, measurement validation,
  and one fresh-seed retry after F7.
- `tests/test_experiment_controller.py`: deterministic tests for F7
  measurement fault classes and retry/logging semantics.

## Build on the workstation

From `~/pqc-tls-project`, after copying the files into their corresponding
locations:

```bash
OPENSSL_PREFIX="$HOME/pqc-tls-project/install/openssl-3.5.9"
if [ -d "$OPENSSL_PREFIX/lib64" ]; then
  OPENSSL_LIBDIR="$OPENSSL_PREFIX/lib64"
else
  OPENSSL_LIBDIR="$OPENSSL_PREFIX/lib"
fi

gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror \
  -I"$OPENSSL_PREFIX/include" -Isrc \
  src/selector.c src/client_hello_parser.c src/tls_adapter.c \
  src/experiment_trial.c \
  -L"$OPENSSL_LIBDIR" -Wl,-rpath,"$OPENSSL_LIBDIR" \
  -lssl -lcrypto -pthread \
  -o build/experiment_trial
```

No test fault-injection macro is used.

Run Python unit tests:

```bash
python3 -m unittest discover -s tests -p 'test_experiment_controller.py' -v
```

Run controller F7 self-test (compliance-only synthetic measurements):

```bash
python3 runner/experiment_controller.py self-test --output-dir logs/f7_selftest
```

Both tests should report PASS. These tests validate the Python telemetry
boundary, not actual network execution. The patch's C executable was strict-
compiled in the preparation environment against OpenSSL 3.5.5; it must still
be built and exercised against the workstation's pinned OpenSSL 3.5.9.

## Actual single-trial smoke test

Only after successful strict compilation and F7 self-tests, with namespaces
and veth topology present:

```bash
python3 runner/experiment_controller.py run \
  --binary build/experiment_trial \
  --output logs/runner_smoke.jsonl \
  --cert probes/certs/leaf.pem \
  --key probes/certs/leaf.key \
  --ca probes/certs/root.pem \
  --mode B2 --policy P0 --migration M0 \
  --loss 0 --rtt-ms 20 --trials 1
```

This invokes `tc netem` in both namespaces and requires root/sudo privileges
for qdisc configuration. The controller itself does not request sudo.
Run it from an appropriately privileged shell or adapt invocation to the
approved sudo workflow. Do not run confirmatory trials yet.

## Measurement and classification

F7 is assigned only when a required measurement is missing or malformed.
A TLS failure with valid measurements remains a TLS outcome (e.g. F3a/F3b),
not F7. RTT unavailable at callback entry is not by itself F7.
A failed attempt is fsync-appended before a retry is attempted; retries use a
new seed and both records remain in the JSONL file.

The seed currently identifies the deterministic controller schedule/retry
attempt; it is recorded as provenance. This initial patch does not yet seed
the kernel netem RNG. Do not claim otherwise.
