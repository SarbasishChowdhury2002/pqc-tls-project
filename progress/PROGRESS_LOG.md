
## T-2 — Per-connection TLS group control

Status: PASS — Variant A.

Date: 2026-11-27

Test:
SSL_set1_groups_list() invoked from the TLS 1.3 ClientHello callback.
Each test used a context-level default deliberately different from the
callback-selected target group.

Results:
- C1: X25519 selected; actual negotiated group x25519 — PASS.
- C2: X25519MLKEM768 selected; actual negotiated group
  X25519MLKEM768 — PASS.
- C3: MLKEM768 selected; actual negotiated group MLKEM768 — PASS.
- Callback count: 1 for each case.
- SSL_set1_groups_list() return value: 1 for each case.
- Client and server handshakes succeeded for all cases.
- T2_VARIANT_A_RESULT=PASS; exit code 0.

Harness correction:
The initial C1 run reported FAIL because strcmp() treated the
case difference between X25519 and x25519 as unequal. The comparison
was changed to strcasecmp(). This changed only test-result comparison,
not TLS configuration or negotiation behavior. All three cases were
rerun successfully.

Corrected source SHA-256:
84e828d8d407955cb46aa8243d4e002ba7d0256868bb8b2433170b67a7cedb28

Corrected binary SHA-256:
421effcabb0904ea9cc65c29d0b0641a61bc88472d3fbfb655e9c922f310497a

Original Variant A log SHA-256:
8e4ce858653c721eac11a0c6fddca10ea87ba631c1f68a1e1946b9f0e9964507

Corrected Variant A log SHA-256:
5947b21782e56237b99386cc98c17a80fdbead1b103994cae1f052b064d57a96

Variant B was not required.

## 2026-11-27 — T-3: Raw supported_groups parser

Status: PASS

- TLS 1.3 TCP loopback handshake completed successfully.
- ClientHello callback invoked once.
- Raw extension type 10 parsed successfully.
- Extension length: 8 bytes.
- Supported-groups vector length: 6 bytes.
- Parsed groups, in order: 0x11ec, 0x001d, 0x0201.
- OpenSSL SSL_get0_iana_groups returned 3 host-order uint16_t entries.
- Raw parser and OpenSSL accessor matched in count and order.
- Independent tcpdump capture contained the expected extension bytes:
  00 0a 00 08 00 06 11 ec 00 1d 02 01.
- Client and server handshakes succeeded.
- T3_RESULT=PASS; exit code 0.

Artifacts:
- probes/t3_supported_groups.c
- build/t3_supported_groups
- logs/t3_supported_groups.log
- logs/t3_supported_groups.pcap

SHA-256:
- Source: 4da4a0d5472013ea7eb403cb0d9ad5e3d1ca80646ac09235b6ac2cf5ef8d567d
- Binary: c3fe880ed6c9a06dab328db855774a9b91f3d87359de4d3cd3b77bbaea2be8c4
- Log: 393a24bf861dd0b3ced7ef3c7095193a752cdd8faa935ad11e3679be70f96b24
- PCAP: 9c38566719367585abf93dcbc3ea8c200507eb265b0307892c7e1b0169b71679

Scope limitation:
- T-3 validates supported_groups parsing and its OpenSSL accessor cross-check.
- It does not validate key_share parsing or selector behavior.

## T-3b — Raw TLS 1.3 key_share parser validation: PASS

- Separate probe: `probes/t3b_key_share.c`
- Binary: `build/t3b_key_share`
- Transport: TCP loopback, port 44340
- TLS: 1.3; TLS_AES_128_GCM_SHA256
- ClientHello callback invoked once.
- Raw extension type: 51 (`key_share`)
- Extension body length: 1222 bytes
- Client-shares vector length: 1220 bytes
- Parsed entries: 1
- Group ID: 0x11ec (X25519MLKEM768)
- Key-exchange length: 1216 bytes
- Client and server handshake: successful.
- Independent tcpdump hex inspection confirmed extension type, extension length, vector length, group ID, and key-exchange length against the parser output.
- Only group IDs and key-exchange lengths were logged; ephemeral key-exchange bytes were not printed.
- Result: T3B_RESULT=PASS

SHA-256:
- Source: d4783bc82660b0702b978b5b04de9de487311deb146bfe4589d6f28d93335a93
- Binary: 81d08266679948b151de073d37a8605e5e332b8be2803b83c13285a67b9a129e
- Runtime log: c85fbed83d2c5a89f7685197e2172465b6e1e992f987a083a09adbcf856b0bae
- PCAP: cac9087e39f7f019e944b3ec9180aaed5cb6a763125f2dbc93e2f732ccd7c422

Scope limitation:
- This validates ClientHello key_share parsing and packet-capture agreement for the observed configuration. It does not establish behavior for every possible key_share vector or HRR scenario.

## T-4 — TCP_INFO RTT measurement validation
Status: PASS for tested RTT conditions

Measurement point:
- TCP_INFO sampled at ClientHello callback entry.
- Linux TCP_INFO tcpi_rtt reported in microseconds.
- Fresh TCP/TLS connections; 10 samples per RTT condition.

Results:
- Nominal 10 ms RTT: mean 10.0311 ms, range 10.022–10.059 ms.
  Client handshakes 10/10; server handshakes 10/10;
  TCP_INFO measurements 10/10.
- Nominal 40 ms RTT: mean 40.2331 ms, range 40.080–40.333 ms.
  Client handshakes 10/10; server handshakes 10/10;
  TCP_INFO measurements 10/10.
- Nominal 100 ms RTT: mean 100.2706 ms, range 100.148–100.426 ms.
  Client handshakes 10/10; server handshakes 10/10;
  TCP_INFO measurements 10/10.

Archived evidence:
- logs/t4_server_10ms_pass.log
- logs/t4_client_10ms_pass.log
- logs/t4_10ms_sha256.txt
- logs/t4_server_40ms_pass.log
- logs/t4_client_40ms_pass.log
- logs/t4_40ms_sha256.txt
- logs/t4_server_100ms_pass.log
- logs/t4_client_100ms_pass.log
- logs/t4_100ms_sha256.txt

Interpretation:
- TCP_INFO instrumentation returned nonzero RTT values for all
  30 tested connections.
- Measured RTT tracked the three nominal netem RTT conditions.
- This validates the measurement probe under these tested
  conditions; it does not establish final experimental-grid
  calibration or selector performance.


## T-5 — C1 standalone TLS 1.3 interoperability
Status: PASS

Configuration:
- TLS 1.3 over TCP.
- Key establishment: X25519.
- Authentication: ECDSA P-256.
- Cipher suite: TLS_AES_128_GCM_SHA256.
- Server and client used isolated network namespaces.
- Server and client group constraint: X25519.
- Certificate chain and hostname verification enabled.

Observed evidence:
- Client reported Protocol version TLSv1.3.
- Client reported TLS_AES_128_GCM_SHA256.
- Peer temporary key: X25519, 253 bits.
- Signature type: ecdsa_secp256r1_sha256.
- Certificate verification: OK.
- Verified peername: probe.test.
- Server completed the TLS handshake and read client Finished.

Archived evidence:
- logs/t5_c1_server_pass.log
- logs/t5_c1_client_pass.log
- logs/t5_c1_sha256.txt

Scope limitation:
- This validates standalone C1 interoperability only.
- It does not validate adapter-level selection, callback integration,
  or selector-to-negotiated-group agreement.


## T-6 — C2 hybrid TLS 1.3 interoperability
Status: PASS

Configuration:
- TLS 1.3 over TCP.
- Key establishment: X25519MLKEM768.
- Authentication: ECDSA P-256.
- Cipher suite: TLS_AES_128_GCM_SHA256.
- Certificate chain and hostname verification enabled.

Observed evidence:
- Negotiated TLS 1.3 group: X25519MLKEM768.
- Signature type: ecdsa_secp256r1_sha256.
- Certificate verification: OK.
- Verified peername: probe.test.
- Client and server handshake completed.

Archived evidence:
- logs/t5_c2_server_pass.log
- logs/t5_c2_client_pass.log
- logs/t5_c2_sha256.txt

Scope limitation:
- Standalone interoperability only; adapter-level selection is
  not established by this test.

## T-7 — C3 ML-KEM-768 TLS 1.3 interoperability
Status: PASS — critical STOP condition cleared

Configuration:
- TLS 1.3 over TCP.
- Key establishment: MLKEM768.
- Authentication: ECDSA P-256.
- Cipher suite: TLS_AES_128_GCM_SHA256.
- Certificate chain and hostname verification enabled.

Observed evidence:
- Negotiated TLS 1.3 group: MLKEM768.
- Signature type: ecdsa_secp256r1_sha256.
- Certificate verification: OK.
- Verified peername: probe.test.
- Client and server handshake completed.

Archived evidence:
- logs/t5_c3_server_pass.log
- logs/t5_c3_client_pass.log
- logs/t5_c3_sha256.txt

Scope limitation:
- This validates standalone C3 interoperability with classical
  authentication. It does not establish adapter-level selection
  or fully post-quantum authentication.


## T-8 — Explicit-configuration behavior (R3): PASS

Date: 2026-12-07
OpenSSL: 3.5.9
Probe: probes/t8_explicit_config_r3.c
Binary: build/t8_explicit_config_r3
Runtime log: logs/t8_explicit_config_r3_20261207T041040Z.log
Evidence manifest: logs/t8_r3_sha256_20261207T041139Z.txt
Probe exit code: 0

Acceptance criteria:
- AC-1 PASS: Default client group configuration did not include MLKEM768
  (0x0201); M4 negotiated X25519MLKEM768 (0x11ec).
- AC-2 PASS: Explicit MLKEM768 on both sides negotiated successfully (M3).
  Server-only (M1) and client-only (M2) configurations failed at both
  endpoints. Server reported "no suitable key share"; client received
  TLS handshake_failure alert.
- AC-3 PASS: MLKEM768 control string returned 1 through both group-list
  APIs. Five misspelled group strings returned 0 through both APIs.

Supplementary INFO-1 and INFO-2 observations were excluded from the
acceptance verdict.

Scope: Establishes explicit-configuration behavior for the tested
OpenSSL 3.5.9 build and tested TLS 1.3 configurations. Does not establish
universal behavior across TLS implementations or versions.

Source SHA-256:
b42d1b4ed2fcf64a9bf8b85d178a054da2dc20939532543940d18cc288faa306
Binary SHA-256:
6255f52bfeed2337e6f4e4b4bfa3e45215b851a71d3add59cf8d3e87cdac3c04
Log SHA-256:
37d7051a394823c92060df9d96a73472e3455bdf35228bfc2a7178f4b05d3a72

## E0-A — Selector-core exhaustive and property testing: PASS

Date: 2026-12-07
Compiler: GCC 11.4.0
Language standard: C11
Warnings: -Wall -Wextra -Werror -pedantic

Implementation:
- src/selector.h
- src/selector.c

Tests:
- tests/test_selector.c
- tests/test_selector_properties.c

Results:
- Exhaustive/reference test checks: 45,280
- Exhaustive/reference failures: 0
- Property test checks: 1,345
- Property test failures: 0
- AddressSanitizer: no reported errors
- UndefinedBehaviorSanitizer: no reported errors
- Selector object undefined symbols: none
- Selector test dynamic dependencies: standard C runtime only
- OpenSSL dependency in selector core: none

E0A_RESULT=PASS

B3 test limitation:
Positive-loss B3 tests used synthetic segment-count fixtures to
exercise minimum-n and tie-breaking behavior. These values are not
T-10 calibration measurements and are not experimental data.
The selector must be retested with the frozen measured n(C) table
before confirmatory experimental use.

Scope:
Establishes selector-core behavior for the enumerated finite input
space and tested properties. Does not establish ClientHello parser
integration, OpenSSL adapter behavior, HRR policy preservation,
E0-B stack-level correctness, or the T-9 selector-to-negotiated-group
invariant. Those remain separate acceptance requirements.

SHA-256:
selector.h:
b0a4f1e096a3db07772a087d887baea5018ad6edad31fc82d19594a3d9e49474
selector.c:
1f2171257cf5a393c54dfdafa2ca084ab6bdaa1ad810b1eeaacc95ed57e64c44
test_selector.c:
868c225764e283f4cdb2cd6b092c7cf717c8c6cde28937c47028053d5fe0fa98
test_selector_properties.c:
2d91cd71eb1ed2ccc41500bd2938f424c65a03f70bfef020b9d057d6d80ab46a
test_selector:
74cd7cc4b52089753957049f8b423789b1fa2fada4f5bdeaf872d374a78a36dc
test_selector_properties:
de8c7f66be6d5347b22b2d08df78282808e0d9b6d9ef9f27e50ebc1f9a857b65
test_selector_sanitized:
f6663208039d415323c7db31b52982ba9dfe769a84dc3ac125364d3ee4dcbf0a

## ClientHello parser unit tests — PASS

Date: 2026-12-07
Compiler: GCC 11.4.0
Language standard: C11
Warnings: -Wall -Wextra -Werror -pedantic

Implementation:
- src/client_hello_parser.h
- src/client_hello_parser.c

Tests:
- tests/test_client_hello_parser.c

Results:
- Parser checks: 30
- Parser failures: 0
- AddressSanitizer: no reported errors
- UndefinedBehaviorSanitizer: no reported errors
- GCC -fanalyzer: exit 0

PARSER_RESULT=PASS

Coverage:
- supported_groups parsing and vector-length validation
- unknown NamedGroup retention
- duplicate supported-group rejection
- key_share parsing and entry-length validation
- duplicate key-share rejection
- absent and empty key_share represented as no immediate shares
- C_supported and C_immediate mapping for C1/C2/C3
- C_immediate is constrained to be a subset of C_supported

Scope:
Establishes parser behavior for the tested extension bodies. Does not
establish OpenSSL callback integration, actual HRR behavior, malformed
ClientHello handling by the TLS stack, E0-B, or T-9.

SHA-256:
client_hello_parser.h:
42de12152daa84359d41257b8eeb3df0e77934a9022f38daa6e536a1280f3708
client_hello_parser.c:
a62c63d25b099aaf2b7dab831222489528b4846dfc39fa2acf4d95aac3e37a27
test_client_hello_parser.c:
74b52b249767b805d43c7a40773ee10c79f96c2b1d4a8495bf3aaa7efd63ada3
test_client_hello_parser:
b4c3cc42428cdbd056e83b9513f924180b9c17f68c6f35603f44463fd8ee130e
test_client_hello_parser_sanitized:
34ae134aa9ae81c468011017170f6729be3575955fc0c27334dea6fb5476bf4b
