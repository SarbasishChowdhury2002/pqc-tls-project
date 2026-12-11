import socket, struct, time, json, sys

received = []
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
s.bind(("198.18.250.2", 39001))
s.settimeout(0.1)

deadline = time.monotonic() + 3
while time.monotonic() < deadline:
    try:
        data, _ = s.recvfrom(128)
        if len(data) == 4:
            received.append(struct.unpack("!I", data)[0])
    except socket.timeout:
        pass

s.close()
with open(sys.argv[1], "w") as f:
    json.dump(received, f)
print("RECEIVED=" + str(len(received)))
