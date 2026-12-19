#!/usr/bin/env python3
"""Mock vulnerable HTTP.sys - test double for the iis2bleed over-read.

Serves a vehicle file over HTTP/2 (TLS) and, for `Range: bytes=<size>-,<N>-`,
returns the exact stale-count multipart response the exploit expects:

  part 1: Content-Range: bytes N-(size-1)/size  data = vehicle[N:]
  part 2: Content-Range: bytes N-(N-2)/size     data = vehicle[N:] + adjacent[:N]

`adjacent` stands in for the kernel heap block after the cached vehicle; the
last N bytes of part 2 are the simulated out-of-bounds read. This is a test
harness for the exploit pipeline, not a Windows component.

Usage: mock_vuln_server.py [--port 19443] [--vehicle FILE] [--adjacent FILE]
"""
import argparse
import socket
import ssl
import subprocess
import sys
import threading
import tempfile

import h2.config
import h2.connection
import h2.events

BOUNDARY = "<q1w2e3r4t5y6u7i8o9p0zaxscdvfbgnhmjklkl>"


def make_multipart(vehicle, adjacent, n):
    size = len(vehicle)
    tail = (adjacent + b"\x00" * n)[:n]
    parts = []
    for start, end, data in (
            (n, size - 1, vehicle[n:]),
            (n, (n - 2) % (2 ** 64), vehicle[n:] + tail)):
        head = (f"--{BOUNDARY}\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Range: bytes {start}-{end}/{size}\r\n\r\n").encode()
        parts.append(head + data + b"\r\n")
    body = b"".join(parts) + f"--{BOUNDARY}--\r\n".encode()
    return f"multipart/byteranges; boundary={BOUNDARY}", body


class Handler:
    def __init__(self, vehicle, adjacent):
        self.vehicle = vehicle
        self.adjacent = adjacent

    def route(self, path, range_header):
        if "vehicle.bin" not in path:
            return 404, "text/plain", b"not found"
        size = len(self.vehicle)
        if not range_header:
            return 200, "application/octet-stream", self.vehicle
        parts = [p.strip() for p in range_header.split("=", 1)[-1].split(",")]
        try:
            first = parts[0].split("-", 1)[0]
            second = parts[1].split("-", 1)[0]
            starts = int(first), int(second)
        except (IndexError, ValueError):
            return 200, "application/octet-stream", self.vehicle
        if starts[0] == size and 0 < starts[1] < size:
            return 206, *make_multipart(self.vehicle, self.adjacent, starts[1])
        return 206, "application/octet-stream", self.vehicle[starts[1]:]

    def handle(self, sock):
        cfg = h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        while True:
            data = sock.recv(65536)
            if not data:
                return
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.RequestReceived):
                    headers = dict(event.headers)
                    status, ctype, body = self.route(
                        headers.get(":path", ""), headers.get("range"))
                    conn.send_headers(event.stream_id, [
                        (":status", str(status)),
                        ("content-type", ctype),
                        ("content-length", str(len(body))),
                    ])
                    self.send_body(conn, sock, event.stream_id, body)
            sock.sendall(conn.data_to_send())

    def send_body(self, conn, sock, stream_id, body):
        while body:
            window = conn.local_flow_control_window(stream_id)
            if window <= 0:
                data = sock.recv(65536)
                if not data:
                    return
                conn.receive_data(data)
                sock.sendall(conn.data_to_send())
                continue
            chunk, body = body[:min(window, 16384)], body[min(window, 16384):]
            conn.send_data(stream_id, chunk)
            sock.sendall(conn.data_to_send())
        conn.end_stream(stream_id)
        sock.sendall(conn.data_to_send())


def self_signed_context(tmpdir):
    cert = f"{tmpdir}/cert.pem"
    key = f"{tmpdir}/key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=iis2bleed-mock"],
        check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_alpn_protocols(["h2"])
    return ctx


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=19443)
    parser.add_argument("--vehicle", default="vehicle.bin")
    parser.add_argument("--adjacent", default="web.config")
    args = parser.parse_args()

    vehicle = open(args.vehicle, "rb").read()
    adjacent = open(args.adjacent, "rb").read()
    handler = Handler(vehicle, adjacent)

    with tempfile.TemporaryDirectory() as tmpdir:
        ctx = self_signed_context(tmpdir)
        srv = socket.create_server((args.bind, args.port))
        print(f"mock http.sys listening on {args.bind}:{args.port} "
              f"(vehicle {len(vehicle)} B, adjacent {len(adjacent)} B)",
              flush=True)
        while True:
            raw, _ = srv.accept()
            def serve(raw=raw):
                try:
                    sock = ctx.wrap_socket(raw, server_side=True)
                except ssl.SSLError:
                    raw.close()
                    return
                try:
                    if sock.selected_alpn_protocol() != "h2":
                        sock.close()
                        return
                    handler.handle(sock)
                except (OSError, h2.exceptions.H2Error):
                    pass
                finally:
                    try:
                        sock.close()
                    except OSError:
                        pass
            threading.Thread(target=serve, daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
