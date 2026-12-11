#!/usr/bin/env python3
"""Audit TLS 1.3 ServerHello key_share groups in a classic pcap capture."""
import socket
import struct
import sys

PORT = 44341
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c"
)
NAMES = {0x001D: "X25519", 0x11EC: "X25519MLKEM768", 0x0201: "MLKEM768"}
EXPECTED_GROUPS = [0x001D, 0x11EC, 0x0201, 0x001D, 0x11EC, 0x0201]
EXPECTED_HRR = [False, False, False, True, True, True]


def fail(message):
    raise ValueError(message)


def decode_link(packet, linktype):
    if linktype == 1:  # Ethernet
        if len(packet) < 14:
            return None
        offset = 14
        proto = struct.unpack("!H", packet[12:14])[0]
        while proto in (0x8100, 0x88A8, 0x9100):
            if len(packet) < offset + 4:
                return None
            proto = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
            offset += 4
        return packet[offset:] if proto == 0x0800 else None
    if linktype == 113:  # Linux cooked v1
        if len(packet) < 16:
            return None
        return packet[16:] if struct.unpack("!H", packet[14:16])[0] == 0x0800 else None
    if linktype == 276:  # Linux cooked v2
        if len(packet) < 20:
            return None
        return packet[20:] if struct.unpack("!H", packet[:2])[0] == 0x0800 else None
    if linktype in (101, 12):  # Raw IP
        return packet if packet and packet[0] >> 4 == 4 else None
    if linktype in (0, 108):  # NULL / LOOP
        if len(packet) < 4:
            return None
        family_le = struct.unpack("<I", packet[:4])[0]
        family_be = struct.unpack(">I", packet[:4])[0]
        return packet[4:] if 2 in (family_le, family_be) else None
    fail(f"Unsupported pcap linktype {linktype}")


def read_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        fail("Capture is shorter than a pcap global header")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        fail(f"Unsupported pcap magic {magic.hex()} (pcapng is not supported)")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    offset = 24
    packets = []
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl_len, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            fail("Truncated pcap packet record")
        packets.append((ts_sec, ts_frac, data[offset:offset + incl_len]))
        offset += incl_len
    return packets, linktype


def extract_flows(packets, linktype):
    flows = {}
    for ts_sec, ts_frac, frame in packets:
        ip = decode_link(frame, linktype)
        if ip is None or len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        ihl = (ip[0] & 15) * 4
        if len(ip) < ihl or ip[9] != 6:
            continue
        total_len = struct.unpack("!H", ip[2:4])[0]
        tcp = ip[ihl:min(len(ip), total_len)]
        if len(tcp) < 20:
            continue
        src_port, dst_port, seq = struct.unpack("!HHI", tcp[:8])
        if PORT not in (src_port, dst_port):
            continue
        tcp_hlen = (tcp[12] >> 4) * 4
        if tcp_hlen < 20 or len(tcp) < tcp_hlen:
            continue
        payload = tcp[tcp_hlen:]
        if not payload:
            continue
        src_ip = socket.inet_ntoa(ip[12:16])
        dst_ip = socket.inet_ntoa(ip[16:20])
        if dst_port == PORT:
            client_port, direction = src_port, "client"
        else:
            client_port, direction = dst_port, "server"
        key = (client_port, src_ip if direction == "client" else dst_ip)
        flow = flows.setdefault(key, {"first": (ts_sec, ts_frac), "client": [], "server": []})
        flow["first"] = min(flow["first"], (ts_sec, ts_frac))
        flow[direction].append((seq, payload))
    return flows


def reassemble(segments):
    if not segments:
        return b""
    segments = sorted(segments, key=lambda item: item[0])
    output = bytearray()
    end = segments[0][0]
    for seq, payload in segments:
        if seq > end:
            fail(f"TCP stream gap: expected sequence {end}, got {seq}")
        overlap = end - seq
        if overlap < len(payload):
            start = max(0, overlap)
            output.extend(payload[start:])
            end += len(payload) - start
    return bytes(output)


def parse_server_hello(body):
    if len(body) < 38:
        fail("ServerHello body too short")
    is_hrr = body[2:34] == HRR_RANDOM
    pos = 34
    session_id_len = body[pos]
    pos += 1 + session_id_len
    if pos + 5 > len(body):
        fail("Malformed ServerHello fixed fields")
    pos += 3  # cipher suite and legacy compression
    ext_len = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    ext_end = pos + ext_len
    if ext_end > len(body):
        fail("ServerHello extensions exceed message length")
    group = None
    while pos + 4 <= ext_end:
        ext_type, length = struct.unpack("!HH", body[pos:pos + 4])
        pos += 4
        ext = body[pos:pos + length]
        if pos + length > ext_end:
            fail("Truncated ServerHello extension")
        pos += length
        if ext_type == 51:
            if is_hrr:
                if len(ext) != 2:
                    fail("HRR key_share must contain selected_group only")
                group = struct.unpack("!H", ext)[0]
            else:
                if len(ext) < 4:
                    fail("ServerHello key_share extension too short")
                group = struct.unpack("!H", ext[:2])[0]
                key_len = struct.unpack("!H", ext[2:4])[0]
                if key_len != len(ext) - 4:
                    fail("ServerHello key_exchange length mismatch")
    if group is None:
        fail("ServerHello has no key_share extension")
    return {"hrr": is_hrr, "group": group}


def parse_server_hellos(stream):
    handshake = bytearray()
    offset = 0
    while offset + 5 <= len(stream):
        content_type = stream[offset]
        length = struct.unpack("!H", stream[offset + 3:offset + 5])[0]
        if offset + 5 + length > len(stream):
            break
        if content_type == 22:
            handshake.extend(stream[offset + 5:offset + 5 + length])
        offset += 5 + length
    hellos = []
    offset = 0
    while offset + 4 <= len(handshake):
        msg_type = handshake[offset]
        length = int.from_bytes(handshake[offset + 1:offset + 4], "big")
        if offset + 4 + length > len(handshake):
            break
        if msg_type == 2:
            hellos.append(parse_server_hello(bytes(handshake[offset + 4:offset + 4 + length])))
        offset += 4 + length
    return hellos


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <capture.pcap>")
        return 2
    packets, linktype = read_pcap(sys.argv[1])
    flows = extract_flows(packets, linktype)
    ordered = sorted(flows.items(), key=lambda item: item[1]["first"])
    print(f"PCAP_LINKTYPE={linktype}")
    print(f"PCAP_PACKETS={len(packets)}")
    print(f"T9_PCAP_FLOWS={len(ordered)}")
    if len(ordered) != 6:
        print("T9_PCAP_RESULT=FAIL")
        print("Reason: expected exactly six TCP connections on port 44341")
        return 1

    group_matches = 0
    hrr_matches = 0
    for index, (key, flow) in enumerate(ordered):
        hellos = parse_server_hellos(reassemble(flow["server"]))
        expected_group = EXPECTED_GROUPS[index]
        expected_hrr = EXPECTED_HRR[index]
        actual_hrr = len(hellos) == 2 and hellos[0]["hrr"]
        final = hellos[-1] if hellos else None
        final_match = final is not None and not final["hrr"] and final["group"] == expected_group
        hrr_match = actual_hrr == expected_hrr and (
            not expected_hrr or (len(hellos) == 2 and hellos[0]["group"] == expected_group)
        )
        group_matches += int(final_match)
        hrr_matches += int(hrr_match)
        message_text = ",".join(
            ("HRR" if hello["hrr"] else "SH") + f":0x{hello['group']:04x}"
            for hello in hellos
        )
        if final is None:
            print(f"T9_PCAP_FLOW={index + 1} client_port={key[0]} no_server_hello")
        else:
            print(
                f"T9_PCAP_FLOW={index + 1} client_port={key[0]} "
                f"messages={message_text} final_group=0x{final['group']:04x} "
                f"final_name={NAMES.get(final['group'], 'UNKNOWN')} "
                f"expected_group=0x{expected_group:04x} "
                f"final_match={int(final_match)} hrr_match={int(hrr_match)}"
            )

    print(f"T9_PCAP_FINAL_GROUP_MATCHES={group_matches}")
    print(f"T9_PCAP_HRR_PATTERN_MATCHES={hrr_matches}")
    passed = group_matches == 6 and hrr_matches == 6
    print(f"T9_PCAP_RESULT={'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"T9_PCAP_ERROR={exc}")
        print("T9_PCAP_RESULT=FAIL")
        sys.exit(1)
