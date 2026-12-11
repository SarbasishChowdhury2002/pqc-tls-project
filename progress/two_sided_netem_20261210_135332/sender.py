import socket, sys, time
dest, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(500):
    s.sendto(i.to_bytes(4, "big"), (dest, port))
    time.sleep(0.002)
print("SENT=500")
