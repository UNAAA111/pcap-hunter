#!/usr/bin/env python3
"""Write a synthetic capture with normal traffic and five planted attacks, for the demo and the tests."""
import hashlib
import socket
import struct
import sys

START = 1773180000  # 2026-03-10 22:00:00 UTC
PC, SCANNER, SERVER, GATEWAY = "10.0.0.21", "10.0.0.66", "10.0.0.5", "10.0.0.1"
C2 = "203.0.113.66"
SYN, SYN_ACK, RST, PUSH = 0x02, 0x12, 0x14, 0x18


def checksum(data):
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet(kind, body, vlan=False):
    return bytes.fromhex("020000000001020000000002") + (b"\x81\x00\x00\x0a" if vlan else b"") + struct.pack(">H", kind) + body


def ip(src, dst, proto, body):
    if ":" in src:
        return struct.pack(">IHBB", 6 << 28, len(body), proto, 64) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + body
    head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return head[:10] + struct.pack(">H", checksum(head)) + head[12:] + body


def frame(src, dst, proto, body, **options):
    return ethernet(0x86DD if ":" in src else 0x0800, ip(src, dst, proto, body), **options)


def tcp(src, sport, dst, dport, flags, payload=b"", **options):
    return frame(src, dst, 6, struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 64240, 0, 0) + payload, **options)


def udp(src, sport, dst, dport, payload, **options):
    return frame(src, dst, 17, struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload, **options)


def arp(mac, sender, target):
    return ethernet(0x0806, struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + bytes.fromhex(mac) + socket.inet_aton(sender) + bytes(6) + socket.inet_aton(target))


def dns(name, answer=None):
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    if answer is None:
        return struct.pack(">6H", 1, 0x0100, 1, 0, 0, 0) + question
    return struct.pack(">6H", 1, 0x8180, 1, 1, 0, 0) + question + struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(answer)


def client_hello(name, key_share=0):
    name = name.encode()
    sni = struct.pack(">HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    extensions = struct.pack(">HH", 0x0033, key_share) + bytes(key_share) + sni
    body = b"\x03\x03" + bytes(32) + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack(">H", len(extensions)) + extensions
    return b"\x16\x03\x01" + struct.pack(">H", len(body) + 4) + b"\x01" + len(body).to_bytes(3, "big") + body


def story():
    out = [(0, arp("0200000000aa", GATEWAY, PC))]
    # Normal browsing
    for i, (name, address) in enumerate((("www.example.test", "198.51.100.10"), ("cdn.example.test", "198.51.100.11"), ("mail.corp.test", "198.51.100.12"))):
        t = 5 + i * 37
        out += [(t, udp(PC, 50000 + i, GATEWAY, 53, dns(name))), (t + .02, udp(GATEWAY, 53, PC, 50000 + i, dns(name, address))),
                (t + .05, tcp(PC, 51000 + i, address, 443, SYN)), (t + .07, tcp(address, 443, PC, 51000 + i, SYN_ACK)),
                (t + .09, tcp(PC, 51000 + i, address, 443, PUSH, client_hello(name)))]
    # Port scan: 22 and 445 are open
    for i, port in enumerate([*range(20, 60), 80, 443, 445, 3389]):
        out += [(200 + i * .05, tcp(SCANNER, 40000, SERVER, port, SYN)),
                (200.01 + i * .05, tcp(SERVER, port, SCANNER, 40000, SYN_ACK if port in (22, 445) else RST))]
    # Someone else claims to be the gateway
    out.append((230, arp("0200000000bb", GATEWAY, PC)))
    # FTP login in clear text
    out += [(240, tcp(PC, 52000, SERVER, 21, PUSH, b"USER backup\r\n")), (241, tcp(PC, 52000, SERVER, 21, PUSH, b"PASS example-only\r\n"))]
    # Beacon about every 60 seconds
    out.append((299, udp(GATEWAY, 53, PC, 50100, dns("update.c2.test", C2))))
    out += [(300 + i * 60 + (i * 7 % 5) - 2, tcp(PC, 53000 + i, C2, 443, SYN)) for i in range(15)]
    # Data hidden in DNS names
    for i in range(40):
        out.append((400 + i * .3, udp(PC, 54000 + i, GATEWAY, 53, dns(hashlib.sha256(bytes([i])).hexdigest()[:48] + ".t.tunnel.test"))))
    return sorted(out, key=lambda x: x[0])


def pcap(packets, order="<", nano=False, link=1):
    scale = 10**9 if nano else 10**6
    out = struct.pack(order + "IHHiIII", 0xA1B23C4D if nano else 0xA1B2C3D4, 2, 4, 0, 0, 65535, link)
    for time, data in packets:
        seconds, fraction = divmod(round((START + time) * scale), scale)
        out += struct.pack(order + "4I", seconds, fraction, len(data), len(data)) + data
    return out


def pcapng(packets, order="<", nano=False, link=1):
    def block(kind, body):
        body += bytes(-len(body) % 4)
        return struct.pack(order + "2I", kind, len(body) + 12) + body + struct.pack(order + "I", len(body) + 12)
    options = struct.pack(order + "2HB3x2H", 9, 1, 9, 0, 0) if nano else b""
    out = block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack(order + "HHI", link, 0, 65535) + options)
    for time, data in packets:
        ticks = round((START + time) * (10**9 if nano else 10**6))
        out += block(6, struct.pack(order + "5I", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)) + data)
    return out


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    with open(target, "wb") as f:
        f.write(pcap(story()))
    print("wrote", target)
