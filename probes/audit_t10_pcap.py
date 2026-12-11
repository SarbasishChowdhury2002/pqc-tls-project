#!/usr/bin/env python3
"""Audit T-10 TLS 1.3 handshake TCP-segment counts using tshark + TLS key log."""

import argparse
import collections
import pathlib
import subprocess
import sys

CLIENT_IP = "10.200.1.1"

def tshark_rows(pcap, keylog, display_filter, fields):
    cmd = ["tshark", "-r", str(pcap), "-o", f"tls.keylog_file:{keylog}"]
    if display_filter:
        cmd += ["-Y", display_filter]
    cmd += ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for field in fields:
        cmd += ["-e", field]
    proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError(
            f"tshark failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr}"
        )
    rows = []
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < len(fields):
            cols += [""] * (len(fields) - len(cols))
        rows.append(cols)
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--keylog", required=True)
    ap.add_argument("--expected", type=int, required=True)
    ap.add_argument("--target", required=True, choices=["C1", "C2", "C3"])
    args = ap.parse_args()

    pcap = pathlib.Path(args.pcap)
    keylog = pathlib.Path(args.keylog)
    if not pcap.is_file() or pcap.stat().st_size <= 24:
        print("AUDIT_ERROR=pcap_missing_or_empty")
        return 2
    if not keylog.is_file() or keylog.stat().st_size == 0:
        print("AUDIT_ERROR=keylog_missing_or_empty")
        return 2

    # Every non-zero-payload TCP segment on the flow is a candidate handshake
    # segment; the endpoint is independently identified by decrypted client Finished.
    payload_rows = tshark_rows(
        pcap, keylog, "tcp.len > 0",
        ["tcp.stream", "frame.number", "tcp.len", "ip.src", "ip.dst"]
    )
    hello_rows = tshark_rows(
        pcap, keylog, "tls.handshake.type == 1",
        ["tcp.stream", "frame.number", "ip.src"]
    )
    finished_rows = tshark_rows(
        pcap, keylog,
        f"tls.handshake.type == 20 && ip.src == {CLIENT_IP}",
        ["tcp.stream", "frame.number", "ip.src"]
    )
    ticket_rows = tshark_rows(
        pcap, keylog, "tls.handshake.type == 4",
        ["tcp.stream", "frame.number", "ip.src"]
    )
    retrans_rows = tshark_rows(
        pcap, keylog,
        "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || "
        "tcp.analysis.spurious_retransmission",
        ["tcp.stream", "frame.number"]
    )

    payload_by_stream = collections.defaultdict(list)
    for stream, frame, length, src, dst in payload_rows:
        if not stream or not frame or not length:
            continue
        payload_by_stream[int(stream)].append(
            (int(frame), int(length), src, dst)
        )

    hellos = collections.defaultdict(list)
    for stream, frame, src in hello_rows:
        if stream and frame:
            hellos[int(stream)].append((int(frame), src))

    client_finished = collections.defaultdict(list)
    for stream, frame, src in finished_rows:
        if stream and frame:
            client_finished[int(stream)].append((int(frame), src))

    tickets = collections.defaultdict(list)
    for stream, frame, src in ticket_rows:
        if stream and frame:
            tickets[int(stream)].append((int(frame), src))

    retrans = collections.defaultdict(list)
    for stream, frame in retrans_rows:
        if stream and frame:
            retrans[int(stream)].append(int(frame))

    streams = sorted(hellos.keys())
    print(f"T10_AUDIT_TARGET={args.target}")
    print(f"PCAP={pcap}")
    print(f"KEYLOG={keylog}")
    print(f"TSHARK_STREAMS_WITH_CLIENT_HELLO={len(streams)}")
    if len(streams) != args.expected:
        print(f"AUDIT_ERROR=expected_{args.expected}_streams_got_{len(streams)}")
        return 1

    counts = []
    all_ok = True

    for stream in streams:
        problems = []
        if len(hellos[stream]) != 1:
            problems.append(f"clienthello_count={len(hellos[stream])}")
        hello_frames = [f for f, src in hellos[stream] if src == CLIENT_IP]
        if len(hello_frames) != 1:
            problems.append(f"clienthello_client_direction_count={len(hello_frames)}")

        fins = client_finished.get(stream, [])
        if len(fins) != 1:
            problems.append(f"client_finished_count={len(fins)}")

        payloads = sorted(payload_by_stream.get(stream, []))
        if not payloads:
            problems.append("no_tcp_payload")
        if not hello_frames or len(fins) != 1 or not payloads:
            all_ok = False
            print(f"FLOW={stream} STATUS=FAIL REASONS={';'.join(problems)}")
            continue

        first_payload_frame = payloads[0][0]
        finished_frame = fins[0][0]
        if first_payload_frame > hello_frames[0]:
            problems.append("first_payload_after_clienthello_decode_frame")
        if finished_frame < hello_frames[0]:
            problems.append("finished_before_clienthello")
        in_scope = [p for p in payloads
                    if first_payload_frame <= p[0] <= finished_frame]
        after_finished = [p for p in payloads if p[0] > finished_frame]
        if after_finished:
            problems.append(f"payload_after_client_finished={len(after_finished)}")
        if tickets.get(stream):
            problems.append(f"new_session_ticket_count={len(tickets[stream])}")
        if retrans.get(stream):
            problems.append(f"retransmission_count={len(retrans[stream])}")

        # The client Finished must be the final payload-bearing packet in this
        # no-application-data, no-ticket calibration connection.
        if not in_scope or in_scope[-1][0] != finished_frame:
            problems.append("finished_frame_not_last_payload_frame")

        count = len(in_scope)
        if problems:
            all_ok = False
            print(f"FLOW={stream} STATUS=FAIL SEGMENTS={count} "
                  f"FIRST_PAYLOAD_FRAME={first_payload_frame} "
                  f"CLIENT_FINISHED_FRAME={finished_frame} "
                  f"REASONS={';'.join(problems)}")
        else:
            counts.append(count)
            print(f"FLOW={stream} STATUS=PASS TCP_PAYLOAD_SEGMENTS={count} "
                  f"FIRST_PAYLOAD_FRAME={first_payload_frame} "
                  f"CLIENT_FINISHED_FRAME={finished_frame}")

    if len(counts) != args.expected:
        all_ok = False

    if counts:
        freq = collections.Counter(counts)
        max_frequency = max(freq.values())
        modes = sorted(v for v, n in freq.items() if n == max_frequency)
        print("SEGMENT_COUNT_DISTRIBUTION=" +
              ",".join(f"{k}:{freq[k]}" for k in sorted(freq)))
        print(f"VALID_FLOWS={len(counts)}")
        if len(modes) == 1:
            print(f"UNIQUE_MODE={modes[0]}")
            print(f"MODE_FREQUENCY={max_frequency}/{len(counts)}")
        else:
            print("UNIQUE_MODE=NONE")
            print("MODE_VALUES=" + ",".join(map(str, modes)))
            all_ok = False

    if len(counts) < 100:
        print("CALIBRATION_SAMPLE_SIZE=VALIDATION_ONLY")
    else:
        print("CALIBRATION_SAMPLE_SIZE=100_OR_MORE")

    print(f"T10_AUDIT_RESULT={'PASS' if all_ok else 'FAIL'}")
    return 0 if all_ok else 1

if __name__ == "__main__":
    sys.exit(main())
