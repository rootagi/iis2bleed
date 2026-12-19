"""One-shot TCP listener for reverse-shell tests."""
import socket
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 4444
command = sys.argv[2] if len(sys.argv) > 2 else None
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", port))
server.listen(1)
server.settimeout(30)
print(f"listening on {port}", flush=True)
try:
    conn, addr = server.accept()
except socket.timeout:
    print("no connection", flush=True)
    sys.exit(1)
print(f"connection from {addr}", flush=True)
conn.settimeout(8)
if command:
    conn.sendall((command + "\n").encode())
try:
    while True:
        data = conn.recv(4096)
        if not data:
            break
        print(data.decode("latin1"), end="", flush=True)
except socket.timeout:
    pass
print("\n[listener done]", flush=True)
