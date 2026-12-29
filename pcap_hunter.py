#!/usr/bin/env python3
"""pcap-hunter: read a packet capture and find scans, beacons, DNS tunnels, ARP spoofing and exposed logins."""
import argparse
import base64
import binascii
import ipaddress
import json
import math
import re
import socket
import struct
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import lru_cache
from statistics import mean, median

TWO_PART = {f"{a}.{b}" for b in ("uk", "pk", "in", "au", "nz", "za", "br", "jp", "bd", "tr") for a in ("com", "co", "org", "net", "gov", "edu", "ac")}
INTERNAL = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                                              "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")]
HTTP = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH) (\S+) HTTP/1\.[01]\r\n")
LOGIN = re.compile(rb"^(USER|PASS) ([^\r\n]+)", re.I)
SYN, ACK = 0x02, 0x10
LINKS = {0, 1, 12, 14, 101, 113, 228, 229, 276}  # link types network_layer can read


@dataclass
class Packet:
    time: float
    size: int
    src: str
    dst: str
    proto: str = ""
    sport: int = 0
    dport: int = 0
    flags: int = 0
    payload: bytes = b""


@dataclass
class Finding:
    severity: str
    technique: str
    title: str
    source: str
    target: str
    first_seen: str
    detail: str


# ---------- capture files ----------

def read_capture(path):
    """Yield (time, link type, wire size, bytes) from a pcap or pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from read_pcapng(f)
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            yield from read_pcap(f, magic)
        else:
            raise ValueError("not a pcap or pcapng file")


def read_pcap(f, magic):
    order = "<" if magic[0] in (0xD4, 0x4D) else ">"
    scale = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    header = f.read(24)
    if len(header) < 24:
        raise ValueError("capture header is cut off")
    link = struct.unpack_from(order + "I", header, 20)[0] & 0xFFFF
    while len(head := f.read(16)) == 16:
        seconds, fraction, captured, wire = struct.unpack(order + "4I", head)
        data = f.read(captured) if captured <= 1 << 26 else b""
        if len(data) < captured:
            return  # the last packet is cut off
        yield seconds + fraction / scale, link, wire, data


def read_pcapng(f):
    order, interfaces = "<", []
    while len(head := f.read(8)) == 8:
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if f.read(4) == b"\x4d\x3c\x2b\x1a" else ">"
            f.seek(-4, 1)
            interfaces = []
        kind, length = struct.unpack(order + "2I", head)
        if length < 12 or length % 4 or length > 1 << 26:
            return
        body = f.read(length - 8)
        if len(body) < length - 8:
            return
        if kind == 1:
            interfaces.append((struct.unpack_from(order + "H", body)[0], time_unit(body, order)))
        elif kind == 6 and len(body) >= 24:
            number, high, low, captured, wire = struct.unpack_from(order + "5I", body)
            if number < len(interfaces):
                link, unit = interfaces[number]
                yield (high << 32 | low) * unit, link, wire, body[20:20 + captured]


def time_unit(body, order):
    pos = 8
    while pos + 4 <= len(body) - 4:
        code, length = struct.unpack_from(order + "2H", body, pos)
        if code == 0:
            break
        if code == 9 and length == 1:  # if_tsresol
            value = body[pos + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        pos += 4 + (length + 3 & ~3)
    return 1e-6


# ---------- packets ----------

def network_layer(link, data):
    """Strip the link layer. Returns (ethertype, bytes)."""
    if link == 1:
        kind, pos = struct.unpack_from(">H", data, 12)[0], 14
        while kind in (0x8100, 0x88A8):  # VLAN tags
            kind, pos = struct.unpack_from(">H", data, pos + 2)[0], pos + 4
        return kind, data[pos:]
    if link == 113:  # Linux "any" device
        return struct.unpack_from(">H", data, 14)[0], data[16:]
    if link == 276:
        return struct.unpack_from(">H", data, 0)[0], data[20:]
    if link == 0:  # BSD loopback
        data = data[4:]
    return {4: 0x0800, 6: 0x86DD}.get(data[0] >> 4, 0), data


def parse_packet(time, size, kind, data):
    """Turn an IP packet into a Packet, or return None."""
    if kind == 0x0800:
        header, total = (data[0] & 15) * 4, struct.unpack_from(">H", data, 2)[0]
        fragment, proto = struct.unpack_from(">H", data, 6)[0] & 0x1FFF, data[9]
        src, dst = socket.inet_ntop(socket.AF_INET, data[12:16]), socket.inet_ntop(socket.AF_INET, data[16:20])
        body = data[header:total or None]  # total is 0 when the network card splits packets
    elif kind == 0x86DD:
        length, proto = struct.unpack_from(">HB", data, 4)
        src, dst = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40])
        body, fragment = data[40:40 + length if length else None], 0
        while proto in (0, 43, 44, 60) and len(body) >= 8:
            if proto == 44:
                fragment = struct.unpack_from(">H", body, 2)[0] >> 3
            proto, body = body[0], body[8 if proto == 44 else (body[1] + 1) * 8:]
    else:
        return None
    packet = Packet(time, size, src, dst, {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(proto, str(proto)))
    if fragment:  # later fragments have no port numbers
        return packet
    if proto == 6 and len(body) >= 20:
        packet.sport, packet.dport = struct.unpack_from(">HH", body)
        packet.flags, packet.payload = body[13], body[(body[12] >> 4) * 4:]
    elif proto == 17 and len(body) >= 8:
        packet.sport, packet.dport = struct.unpack_from(">HH", body)
        packet.payload = body[8:]
    return packet


def dns_name(data, pos):
    labels, end, jumps = [], None, 0
    while True:
        length = data[pos]
        if length >= 0xC0:
            end = end or pos + 2
            pos, jumps = (length & 0x3F) << 8 | data[pos + 1], jumps + 1
            if jumps > 20:
                raise ValueError("compression loop")
            continue
        pos += 1
        if not length:
            return ".".join(labels).lower(), end or pos
        labels.append(data[pos:pos + length].decode("ascii", "backslashreplace"))
        pos += length


def parse_dns(data):
    """Returns (is response, question name, [addresses])."""
    flags, questions, answers = struct.unpack_from(">HHH", data, 2)
    if not questions:
        raise ValueError("no question")
    name, pos = dns_name(data, 12)
    pos += 4
    addresses = []
    for _ in range(answers if flags & 0x8000 else 0):
        _, pos = dns_name(data, pos)
        kind, _, _, length = struct.unpack_from(">HHIH", data, pos)
        value, pos = data[pos + 10:pos + 10 + length], pos + 10 + length
        if (kind, length) in ((1, 4), (28, 16)):
            addresses.append(socket.inet_ntop(socket.AF_INET if kind == 1 else socket.AF_INET6, value))
    return bool(flags & 0x8000), name, addresses


def tls_server_name(data):
    """Server name from a TLS ClientHello, or None."""
    if len(data) < 44 or data[0] != 0x16 or data[5] != 1:
        return None
    try:
        pos = 43
        pos += 1 + data[pos]
        pos += 2 + struct.unpack_from(">H", data, pos)[0]
        pos += 1 + data[pos]
        end = pos + 2 + struct.unpack_from(">H", data, pos)[0]
        pos += 2
        while pos + 4 <= end:
            kind, length = struct.unpack_from(">HH", data, pos)
            if kind == 0:
                size = struct.unpack_from(">H", data, pos + 7)[0]
                name = data[pos + 9:pos + 9 + size]
                return name.decode("ascii").lower() if len(name) == size else None
            pos += 4 + length
    except (IndexError, struct.error, UnicodeDecodeError):
        pass
    return None


# ---------- helpers ----------

@lru_cache(maxsize=65536)
def is_internal(ip):
    address = ipaddress.ip_address(ip)
    return any(address in network for network in INTERNAL)


def base_domain(name):
    parts = name.split(".")
    return ".".join(parts[-(3 if ".".join(parts[-2:]) in TWO_PART else 2):])


def entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values()) if text else 0.0


def clock(time):
    return datetime.fromtimestamp(time, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def busiest_window(items, seconds):
    """Most distinct values seen inside any time window. items are (time, value)."""
    window, inside, best = deque(), Counter(), 0
    for time, value in sorted(items):
        window.append((time, value))
        inside[value] += 1
        while time - window[0][0] > seconds:
            old = window.popleft()[1]
            inside[old] -= 1
            if not inside[old]:
                del inside[old]
        best = max(best, len(inside))
    return best


# ---------- analysis ----------

class Analyzer:
    def __init__(self, scan_ports=20, beacon_count=8, exfil_mb=50):
        self.scan_ports, self.beacon_count, self.exfil_bytes = scan_ports, beacon_count, exfil_mb * 1_000_000
        self.packets = self.bytes = self.unreadable = 0
        self.first, self.last = math.inf, -math.inf
        self.traffic = Counter()                 # (src, dst) -> bytes
        self.protocols = Counter()
        self.unsupported = Counter()             # link type -> packets that were skipped
        self.starts = defaultdict(list)          # (src, dst) -> [(time, port)]
        self.last_syn = {}
        self.open_ports = defaultdict(set)       # server -> ports that answered
        self.queries = defaultdict(set)          # (src, domain) -> full names
        self.query_time = {}
        self.dns_count = Counter()
        self.names = {}                          # ip -> name from DNS
        self.sites = Counter()                   # HTTP hosts and TLS server names
        self.hello = {}                          # flow -> TLS hello that is not complete yet
        self.arp = defaultdict(dict)             # ip -> {mac: first time}
        self.logins = {}                         # (src, dst, port, text) -> first time

    def feed(self, time, link, size, data):
        self.packets, self.bytes = self.packets + 1, self.bytes + size
        self.first, self.last = min(self.first, time), max(self.last, time)
        if link not in LINKS:
            self.unsupported[link] += 1
            return
        try:
            kind, body = network_layer(link, data)
            if kind == 0x0806:
                self.protocols["ARP"] += 1
                self.see_arp(time, body)
                return
            packet = parse_packet(time, size, kind, body)
        except (struct.error, IndexError, ValueError):
            self.unreadable += 1
            return
        if packet:
            self.protocols[packet.proto] += 1
            self.traffic[packet.src, packet.dst] += size
            self.see_packet(packet)
        else:
            self.protocols["other"] += 1

    def see_arp(self, time, body):
        mac, ip = body[8:14], body[14:18]
        if struct.unpack_from(">HHBB", body) == (1, 0x0800, 6, 4) and len(ip) == 4 and any(ip):
            self.arp[socket.inet_ntop(socket.AF_INET, ip)].setdefault(mac.hex(":"), time)

    def see_packet(self, p):
        if p.proto == "TCP":
            if p.flags & (SYN | ACK) == SYN:
                flow = (p.src, p.sport, p.dst, p.dport)
                if p.time - self.last_syn.get(flow, -math.inf) > 60:  # a repeat within a minute is a retransmission
                    self.starts[p.src, p.dst].append((p.time, p.dport))
                self.last_syn[flow] = p.time
            elif p.flags & (SYN | ACK) == SYN | ACK:
                self.open_ports[p.src].add(p.sport)
        if not p.payload:
            return
        if p.proto == "UDP" and 53 in (p.sport, p.dport):
            self.see_dns(p)
        elif p.proto == "TCP":
            self.see_stream(p)

    def see_dns(self, p):
        try:
            response, name, addresses = parse_dns(p.payload)
        except (struct.error, IndexError, ValueError):
            return
        if response:
            for address in addresses:
                self.names[address] = name
        elif name:
            domain = base_domain(name)
            self.dns_count[domain] += 1
            self.queries[p.src, domain].add(name)
            self.query_time.setdefault((p.src, domain), p.time)

    def see_stream(self, p):
        login = None
        request = HTTP.match(p.payload)
        if request:
            headers = p.payload.split(b"\r\n\r\n", 1)[0]
            host = re.search(rb"\r\nHost: *([^\r\n]+)", headers, re.I)
            if host:
                self.sites[host[1].decode("ascii", "backslashreplace")] += 1
            basic = re.search(rb"\r\nAuthorization: *Basic +([A-Za-z0-9+/=]+)", headers, re.I)
            if basic:
                try:
                    user = base64.b64decode(basic[1]).decode("utf-8", "replace").split(":", 1)[0]
                    login = f"HTTP Basic login as '{user}'"
                except binascii.Error:
                    pass
        elif name := self.see_hello(p):
            self.sites[name] += 1
        elif p.dport in (21, 110):
            match = LOGIN.match(p.payload)
            if match:
                what = f"as '{match[2].decode('utf-8', 'replace')}'" if match[1].upper() == b"USER" else "password sent"
                login = f"{'FTP' if p.dport == 21 else 'POP3'} login {what}"
        elif p.dport == 23:
            login = "Telnet session"
        if login:
            self.logins.setdefault((p.src, p.dst, p.dport, login), p.time)

    def see_hello(self, p):
        """Server name from a TLS hello. Browsers often need two packets for one, because of large post-quantum keys."""
        flow = (p.src, p.sport, p.dst, p.dport)
        waiting = self.hello.pop(flow, b"")
        if p.payload[0] == 0x16 and p.payload[5:6] == b"\x01":
            data = p.payload
        elif waiting:
            data = waiting + p.payload
        else:
            return None
        name = tls_server_name(data)
        if not name and len(data) < min(5 + int.from_bytes(data[3:5], "big"), 1 << 14):
            self.hello[flow] = data
        return name

    def label(self, ip):
        return f"{ip} ({self.names[ip]})" if ip in self.names else ip

    def findings(self):
        out = [*self.arp_spoofing(), *self.scans(), *self.beacons(), *self.dns_tunnels(), *self.uploads(), *self.exposed_logins()]
        rank = {"high": 0, "medium": 1}
        return sorted(out, key=lambda f: (rank[f.severity], f.first_seen))

    def arp_spoofing(self):
        for ip, macs in self.arp.items():
            if len(macs) > 1:
                yield Finding("high", "T1557.002", "Possible ARP spoofing", ", ".join(macs), ip, clock(sorted(macs.values())[1]),
                              f"{len(macs)} network cards claim {ip}. Rule out a replaced device or a failover pair.")

    def scans(self):
        sweeps = defaultdict(list)
        for (src, dst), starts in self.starts.items():
            ports = {port for _, port in starts}
            if len(ports) >= self.scan_ports and busiest_window(starts, 60) >= self.scan_ports:
                answered = sorted(ports & self.open_ports[dst])
                yield Finding("high", "T1046", "Port scan", src, dst, clock(starts[0][0]),
                              f"{len(ports)} ports tried, open: {', '.join(map(str, answered[:15])) or 'none seen'}")
            elif is_internal(dst):  # browsers contact many internet hosts, so only count local ones
                for time, port in starts:
                    sweeps[src, port].append((time, dst))
        for (src, port), hosts in sweeps.items():
            if (count := busiest_window(hosts, 60)) >= self.scan_ports:
                yield Finding("high", "T1018", "Host sweep", src, f"port {port}", clock(min(hosts)[0]), f"{count} local hosts tried within a minute")

    def beacons(self):
        for (src, dst), starts in self.starts.items():
            if is_internal(dst):
                continue
            by_port = defaultdict(list)
            for time, port in starts:
                by_port[port].append(time)
            for port, times in by_port.items():
                if len(times) < self.beacon_count:
                    continue
                times.sort()
                gaps = [b - a for a, b in zip(times, times[1:])]
                usual = median(gaps)
                steady = [g for g in gaps if g <= 3 * usual]  # leave out pauses, such as a sleeping laptop
                if usual < 5 or len(steady) < 0.85 * len(gaps):
                    continue
                jitter = mean(abs(g - usual) for g in steady) / usual
                if jitter <= 0.2:
                    yield Finding("medium", "T1071", "Regular beaconing", src, f"{self.label(dst)}:{port}", clock(times[0]),
                                  f"{len(times)} connections, one every {usual:.0f}s, jitter {jitter:.0%}. Update checks can look the same.")

    def dns_tunnels(self):
        for (src, domain), names in self.queries.items():
            if domain.endswith(".arpa"):  # reverse lookups, IPv6 ones are long and look random
                continue
            heads = [n[:-len(domain)].replace(".", "") for n in names if n != domain]
            if len(heads) >= 30 and mean(map(len, heads)) >= 25 and mean(map(entropy, heads)) >= 3.3:
                yield Finding("high", "T1071.004", "Possible DNS tunnel", src, domain, clock(self.query_time[src, domain]),
                              f"{len(heads)} unique names, average {mean(map(len, heads)):.0f} characters, for example {min(names)[:70]}")

    def uploads(self):
        for (src, dst), sent in self.traffic.items():
            received = self.traffic.get((dst, src), 0)
            if sent >= self.exfil_bytes and sent >= 5 * received and is_internal(src) and not is_internal(dst):
                yield Finding("medium", "T1048", "Large upload", src, self.label(dst), clock(self.first),
                              f"{sent / 1e6:.0f} MB sent, {received / 1e6:.1f} MB received")

    def exposed_logins(self):
        for (src, dst, port, text), time in self.logins.items():
            yield Finding("medium", "T1040", "Login without encryption", src, f"{dst}:{port}", clock(time), text)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture", help=".pcap or .pcapng file")
    p.add_argument("--scan-ports", type=int, default=20, help="ports or hosts per minute that count as a scan (default 20)")
    p.add_argument("--beacon-count", type=int, default=8, help="connections needed to judge a beacon (default 8)")
    p.add_argument("--exfil-mb", type=int, default=50, help="upload size to report (default 50)")
    p.add_argument("--json", metavar="FILE", help="write findings to JSON")
    args = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")

    a = Analyzer(args.scan_ports, args.beacon_count, args.exfil_mb)
    try:
        for item in read_capture(args.capture):
            a.feed(*item)
    except (OSError, ValueError) as e:
        p.exit(2, f"error: {e}\n")
    if not a.packets:
        p.exit(2, "error: the capture has no packets\n")

    print(f"Packets: {a.packets}  ({a.bytes / 1e6:.1f} MB)  unreadable: {a.unreadable}")
    print(f"Time:    {clock(a.first)} to {clock(a.last)}")
    print("Types:   " + ", ".join(f"{k} {n}" for k, n in a.protocols.most_common()))
    for link, count in a.unsupported.items():
        print(f"Warning: {count} packets were skipped, link type {link} is not supported"
              + (" (Wi-Fi monitor mode)" if link in (105, 119, 127, 163) else ""))
    print("\nTop talkers")
    for (src, dst), size in a.traffic.most_common(5):
        print(f"  {size / 1e3:>10.1f} kB  {a.label(src)} -> {a.label(dst)}")
    for title, counter in (("Top DNS domains", a.dns_count), ("Top sites (HTTP and TLS)", a.sites)):
        if counter:
            print(f"\n{title}")
            for name, count in counter.most_common(5):
                print(f"  {count:>6}  {name}")

    found = a.findings()
    print(f"\nFindings: {len(found)}")
    for f in found:
        print(f"[{f.severity.upper():6}] {f.technique:9} {f.title}\n         {f.first_seen}  {f.source} -> {f.target}\n         {f.detail}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as out:
            json.dump([asdict(f) for f in found], out, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
