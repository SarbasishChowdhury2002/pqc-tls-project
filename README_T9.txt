# T-9 TCP / packet-capture cross-check

This bundle is a separate probe. It does not modify the existing adapter,
selector, parser, or the archived 378-case matrix.

## Scope

Six TLS 1.3 TCP loopback handshakes:
- C1, C2, C3 with the selected group offered as the first key share.
- C1, C2, C3 with a different first key share to force HRR.

The C program checks:
- adapter-selected configuration,
- callback count and HRR retry state,
- `SSL_get0_group_name()`,
- `SSL_get_negotiated_group()` (OpenSSL NID),
- `SSL_group_to_name()`,
- client-side negotiated group and certificate verification.

The Python pcap parser independently checks the visible TLS 1.3 ServerHello
`key_share` group, including the HRR selected-group value and final ServerHello.

## Build

From `~/pqc-tls-project`:

```bash
mkdir -p build logs
PREFIX="$HOME/pqc-tls-project/install/openssl-3.5.9"

gcc -std=c11 -O2 -g -Wall -Wextra -Werror -pedantic \
  -Isrc -I"$PREFIX/include" \
  probes/t9_tcp_capture.c \
  src/tls_adapter.c src/client_hello_parser.c src/selector.c \
  -o build/t9_tcp_capture \
  -L"$PREFIX/lib64" -Wl,-rpath,"$PREFIX/lib64" \
  -lssl -lcrypto -lpthread

echo "T9_COMPILE_EXIT_CODE=$?"
```

## Capture and run

Run from the project root. `sudo` is used for packet capture; the OpenSSL
probe itself runs as the normal user.

```bash
sudo -v
sudo env -u LD_LIBRARY_PATH /usr/bin/tcpdump \
  -i lo -s 0 -U -w logs/t9_tls.pcap 'tcp port 44341' \
  > logs/t9_tcpdump.log 2>&1 &
TCPDUMP_PID=$!

sleep 1

PREFIX="$HOME/pqc-tls-project/install/openssl-3.5.9"
LD_LIBRARY_PATH="$PREFIX/lib64" ./build/t9_tcp_capture \
  > logs/t9_tcp_probe.log 2>&1
T9_PROBE_STATUS=$?
echo "T9_PROBE_EXIT_CODE=$T9_PROBE_STATUS"

sudo pkill -INT -x tcpdump
wait "$TCPDUMP_PID"
echo "TCPDUMP_STOPPED"

python3 probes/verify_t9_pcap.py logs/t9_tls.pcap
echo "T9_PCAP_AUDIT_EXIT_CODE=$?"
```

If `sudo pkill` reports that no process matched, inspect `logs/t9_tcpdump.log`
and the process list before retrying; do not delete the capture.

## Expected successful result

The C probe should report `T9_TOTAL=6`, `T9_PASSED=6`,
`T9_FAILED=0`, `T9_TCP_PROBE_RESULT=PASS`.

The pcap audit should report six flows, six final-group matches,
six HRR-pattern matches, and `T9_PCAP_RESULT=PASS`.

A failed or incomplete capture is not evidence of a TLS mismatch. Preserve
all logs and the pcap, then diagnose the specific failure.

## Important interpretation

This is a focused TCP/pcap cross-check, not a substitute for the full
confirmatory experiment. It covers three static baseline selections and
forced-HRR variants under loopback conditions. The existing 378-case
integration matrix remains a separate test result.

Port 44341 must be free during the run. The certificate paths are the
existing project paths under `probes/certs/`.
