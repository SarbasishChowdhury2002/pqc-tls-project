import socket, struct, sys, time, json

mode, path = sys.argv[1], sys.argv[2]

if mode == "receive":
    received = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind(("198.18.250.2", 39001))
    deadline = time.monotonic() + 2.5

    while time.monotonic() < deadline:
        s.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            data, _ = s.recvfrom(128)
            if len(data) == 4:
                received.append(struct.unpack("!I", data)[0])
        except socket.timeout:
            break

    s.close()
    with open(path, "w") as f:
        json.dump(received, f)
    print("RECEIVED=" + str(len(received)))

elif mode == "send":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("198.18.250.1", 0))
    for i in range(500):
        s.sendto(struct.pack("!I", i), ("198.18.250.2", 39001))
        time.sleep(0.001)
    s.close()
    print("SENT=500")
