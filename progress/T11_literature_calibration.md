# T-11 — Positive-Control Literature Calibration

Status: COMPLETE — POSITIVE CONTROL UNCALIBRATED
Date: 2026-12-08

## 1. Henrich et al. (2023)

Johanna Henrich, Andreas Heinemann, Alexander Wiesmaier, Nicolai Schmitt.
"Performance Impact of PQC KEMs on TLS 1.3 Under Varying Network
Characteristics." ISC 2023, LNCS 14411, pp. 267–287.
DOI: https://doi.org/10.1007/978-3-031-49187-0_14

Reported experimental parameters:
- TLS 1.3; OQS-based OpenSSL and NGINX.
- Baseline: 500 Mbps in both directions and 2.648 ms delay per packet;
  other parameters set to zero.
- Delay sweep: 16 values between 0 and 120 ms.
- Jitter: 0–20 ms around a nominal 20 ms latency, yielding packet-delay
  values in [0, 40] ms.
- Transmission rates: 0.1–2000 Mbps, varied independently for client
  and server.
- Packet loss: 0–20%.
- 200 measurements per network configuration and KEM.
- The paper discusses MTU/MSS effects, but no explicit experimental MTU
  value was identified in the reported parameter description.

Reference location: Sections 4–6, approximately pp. 274–282.

## 2. Souvatzidaki and Limniotis (2025)

Konstantina Souvatzidaki and Konstantinos Limniotis.
"Post-Quantum Key Exchange in TLS 1.3: Further Analysis on Performance
of New Cryptographic Standards." Cryptography 9(4), 73 (2025).
DOI: https://doi.org/10.3390/cryptography9040073

Reported experimental parameters:
- TLS 1.3; OpenSSL 3.4 with OQS Provider 0.8 and NGINX.
- Two Linux network namespaces within a VM.
- Packet loss varied from 0% to 12%, applied at both ends.
- Reported loss levels include 0, 0.1, 0.5, 1, 1.5, 2, 2.5, 3, 4,
  6, 8, 10, and 12%.
- 500 TLS handshakes per KEM/loss pair.
- Dilithium-3 certificates used for both client and server.
- Handshake timing uses timestamps around the TLS handshake.
- TCP setup and certificate verification are excluded.
- No explicit RTT, bandwidth, or MTU values were identified for
  this experiment.

Reference location: Sections 4.1–4.2, pp. 8–9; results in pp. 10–12.

## 3. Comparability assessment

Neither study provides a sufficiently comparable condition across the
relevant dimensions:
- Authentication differs from the project's fixed ECDSA P-256 setup.
- Implementation and OpenSSL versions differ.
- No explicit experimental MTU value was identified.
- The 2025 study does not report RTT/bandwidth conditions.
- Handshake measurement boundaries differ, particularly TCP setup
  and certificate-verification treatment.

## 4. Decision

T-11 is complete. The positive control is classified as UNCALIBRATED.

Published loss ranges may inform pilot feasibility, but they do not
establish a directly comparable network condition or a mandatory
directional result for this project.

The B1a-versus-B1c comparison may still be reported descriptively
within the project's own experiment. It must not be presented as a
replication of either cited study.

## 5. Sources

1. Henrich et al., DOI 10.1007/978-3-031-49187-0_14.
2. Souvatzidaki and Limniotis, DOI 10.3390/cryptography9040073.
