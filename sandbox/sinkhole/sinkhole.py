#!/usr/bin/env python3
"""SecBox network sinkhole.

Runs in its own container on an INTERNAL podman network (no route to the real
internet). It answers every DNS query with its own address and accepts TCP on
the ports malware commonly beacons to, logging each contact as JSON lines. This
lets us observe C2 / download / scan behaviour without any traffic leaving the
VM. Pure standard library.
"""
import json
import socket
import struct
import sys
import threading
import time

TCP_PORTS = [80, 443, 8080, 8443, 53, 1965, 3333, 4444, 6667, 8888, 9001]
SELF_IP = sys.argv[1] if len(sys.argv) > 1 else "10.188.0.2"


def log(ev):
    ev["ts"] = time.time()
    print(json.dumps(ev), flush=True)


def dns_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    while True:
        try:
            data, addr = s.recvfrom(512)
            qname, i = [], 12
            while data[i]:
                l = data[i]; qname.append(data[i + 1:i + 1 + l].decode("latin-1")); i += l + 1
            name = ".".join(qname)
            log({"proto": "dns", "peer": addr[0], "query": name})
            # response: copy header+question, add one A record -> SELF_IP
            resp = data[:2] + b"\x81\x80" + data[4:6] + b"\x00\x01" + b"\x00\x00\x00\x00"
            resp += data[12:i + 5]
            resp += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_aton(SELF_IP)
            s.sendto(resp, addr)
        except Exception as e:
            log({"proto": "dns", "error": str(e)})


def tcp_server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port)); s.listen(16)
    except OSError:
        return
    while True:
        try:
            conn, addr = s.accept()
            conn.settimeout(2)
            try:
                first = conn.recv(512)
            except socket.timeout:
                first = b""
            log({"proto": "tcp", "port": port, "peer": addr[0],
                 "bytes": len(first), "preview": first[:120].decode("latin-1", "replace")})
            # minimal replies so clients proceed and reveal more behaviour
            if port in (80, 8080, 8888):
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            elif port == 3333:  # stratum mining
                conn.sendall(b'{"id":1,"result":true,"error":null}\n')
            conn.close()
        except Exception as e:
            log({"proto": "tcp", "port": port, "error": str(e)})


if __name__ == "__main__":
    log({"event": "sinkhole_start", "ip": SELF_IP, "tcp_ports": TCP_PORTS})
    threading.Thread(target=dns_server, daemon=True).start()
    for p in TCP_PORTS:
        threading.Thread(target=tcp_server, args=(p,), daemon=True).start()
    while True:
        time.sleep(3600)
