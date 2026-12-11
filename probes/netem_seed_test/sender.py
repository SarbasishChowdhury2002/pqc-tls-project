import socket, struct, time

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.18.250.1", 0))

for i in range(500):
    s.sendto(struct.pack("!I", i), ("198.18.250.2", 39001))
    time.sleep(0.002)

s.close()
print("SENT=500")
