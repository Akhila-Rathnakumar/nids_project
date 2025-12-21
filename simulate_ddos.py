import socket
import time

target = ("example.com", 80)

for i in range(500):
    try:
        s = socket.socket()
        s.connect(target)
        s.send(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        s.close()
    except:
        pass
    time.sleep(0.01)