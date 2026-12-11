import socket, sys, json, time
bind_ip, port, output, ready = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((bind_ip, port))
s.settimeout(8)
open(ready, "w").write("READY")
received = []
start = time.monotonic()
while len(received) < 500 and time.monotonic() - start < 9:
    try:
        data, _ = s.recvfrom(128)
        if len(data) == 4:
            received.append(int.from_bytes(data, "big"))
    except socket.timeout:
        break
with open(output, "w") as f:
    json.dump(received, f)
print(f"RECEIVED={len(received)}")
