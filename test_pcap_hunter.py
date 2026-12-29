import base64
import contextlib
import io
import ipaddress
import json
import random
import tempfile
import unittest
from pathlib import Path

import make_sample as ms
import pcap_hunter as ph

ALL = ["Possible ARP spoofing", "Port scan", "Possible DNS tunnel", "Regular beaconing", "Login without encryption", "Login without encryption"]


def analyse(capture, **options):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "x.pcap"
        path.write_bytes(capture)
        a = ph.Analyzer(**options)
        for item in ph.read_capture(path):
            a.feed(*item)
    return a


def titles(packets, **options):
    return [f.title for f in analyse(ms.pcap(packets), **options).findings()]


class PcapHunterTest(unittest.TestCase):
    def test_every_file_format_gives_the_same_result(self):
        for write in (ms.pcap, ms.pcapng):
            for order in "<>":
                for nano in (False, True):
                    with self.subTest(write=write.__name__, order=order, nano=nano):
                        a = analyse(write(ms.story(), order, nano))
                        self.assertEqual(sorted(f.title for f in a.findings()), sorted(ALL))
                        self.assertEqual((a.packets, a.unreadable, ph.clock(a.first)), (len(ms.story()), 0, "2026-03-10T22:00:00Z"))

    def test_details(self):
        found = {f.title: f for f in analyse(ms.pcap(ms.story())).findings()}
        self.assertEqual(found["Port scan"].detail, "44 ports tried, open: 22, 445")
        self.assertIn("one every 62s, jitter 3%", found["Regular beaconing"].detail)
        self.assertEqual(found["Regular beaconing"].target, "203.0.113.66 (update.c2.test):443")
        self.assertEqual(found["Possible DNS tunnel"].target, "tunnel.test")
        self.assertEqual(found["Possible ARP spoofing"].first_seen, "2026-03-10T22:03:50Z")

    def test_sites_and_password_is_never_shown(self):
        a = analyse(ms.pcap(ms.story()))
        self.assertEqual(set(a.sites), {"www.example.test", "cdn.example.test", "mail.corp.test"})
        self.assertNotIn("example-only", str(a.findings()))

    def test_normal_browsing_is_quiet(self):
        rnd = random.Random(1)
        packets = [(rnd.uniform(0, 600), ms.tcp(ms.PC, 1025 + i, f"198.51.100.{i % 60 + 1}", 443, ms.SYN)) for i in range(400)]
        packets += [(i, ms.udp(ms.PC, 50000, ms.GATEWAY, 53, ms.dns(f"img{i}.static.example.test"))) for i in range(100)]
        self.assertEqual(titles(sorted(packets)), [])

    def test_slow_port_use_is_not_a_scan(self):
        self.assertEqual(titles([(i * 30, ms.tcp(ms.PC, 5000, ms.SERVER, 100 + i, ms.SYN)) for i in range(40)]), [])

    def test_host_sweep(self):
        self.assertEqual(titles([(i * .1, ms.tcp(ms.SCANNER, 5000, f"10.0.0.{i}", 445, ms.SYN)) for i in range(1, 40)]), ["Host sweep"])

    def test_retransmitted_syn_counts_once(self):
        a = analyse(ms.pcap([(t, ms.tcp(ms.PC, 5000, ms.C2, 443, ms.SYN)) for t in (0, 1, 3, 7)]))
        self.assertEqual(len(a.starts[ms.PC, ms.C2]), 1)

    def test_upload(self):
        packets = [(i * .01, ms.tcp(ms.PC, 5000, ms.C2, 443, ms.PUSH, bytes(60000))) for i in range(20)]
        self.assertEqual(titles(packets, exfil_mb=1), ["Large upload"])
        self.assertEqual(titles(packets, exfil_mb=2), [])

    def test_ipv6_vlan_and_http_basic(self):
        request = b"GET / HTTP/1.1\r\nHost: nas.test\r\nAuthorization: Basic " + base64.b64encode(b"admin:example-only") + b"\r\n\r\n"
        a = analyse(ms.pcap([(0, ms.tcp("fd00::1", 5000, "fd00::2", 80, ms.PUSH, request, vlan=True))]))
        self.assertEqual([f.detail for f in a.findings()], ["HTTP Basic login as 'admin'"])
        self.assertEqual(a.sites["nas.test"], 1)

    def test_raw_ip_capture(self):
        a = analyse(ms.pcap([(0, ms.tcp(ms.PC, 5000, ms.C2, 443, ms.SYN)[14:])], link=101))
        self.assertEqual(a.protocols["TCP"], 1)

    def test_site_name_split_over_two_packets(self):
        hello = ms.client_hello("www.example.test", key_share=1200)
        first, second = (ms.tcp(ms.PC, 5000, ms.C2, 443, ms.PUSH, part) for part in (hello[:1000], hello[1000:]))
        other = ms.tcp(ms.PC, 5001, ms.C2, 443, ms.PUSH, ms.client_hello("other.example.test"))
        a = analyse(ms.pcap([(0, first), (1, other), (2, second)]))
        self.assertEqual(a.sites, {"www.example.test": 1, "other.example.test": 1})
        self.assertEqual(a.hello, {})
        self.assertEqual(analyse(ms.pcap([(0, first), (1, first), (2, second)])).sites, {"www.example.test": 1})

    def test_unfinished_hello_is_dropped(self):
        packets = [(0, ms.tcp(ms.PC, 5000, ms.C2, 443, ms.PUSH, b"\x16\x03\x01\xff\xff\x01" + bytes(1000)))]
        packets += [(i, ms.tcp(ms.PC, 5000, ms.C2, 443, ms.PUSH, bytes(1000))) for i in range(1, 30)]
        a = analyse(ms.pcap(packets))
        self.assertEqual((a.sites, a.hello), ({}, {}))

    def test_unsupported_capture_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wifi.pcap"
            path.write_bytes(ms.pcap([(0, bytes(60))], link=127))
            stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            with contextlib.redirect_stdout(stdout):
                ph.main([str(path)])
            stdout.seek(0)
            self.assertIn("1 packets were skipped, link type 127 is not supported (Wi-Fi", stdout.read())

    def test_beacon_with_a_long_pause(self):
        beacon = [(i * 60 + i % 3 + (28800 if i > 9 else 0), ms.tcp(ms.PC, 5000 + i, ms.C2, 443, ms.SYN)) for i in range(20)]
        self.assertEqual(titles(beacon), ["Regular beaconing"])

    def test_random_visits_are_not_a_beacon(self):
        rnd = random.Random(7)
        times = sorted(rnd.uniform(0, 7200) for _ in range(40))
        self.assertEqual(titles([(t, ms.tcp(ms.PC, 5000 + i, ms.C2, 443, ms.SYN)) for i, t in enumerate(times)]), [])

    def test_ipv6_reverse_lookups_are_not_a_tunnel(self):
        rnd = random.Random(7)
        names = [ipaddress.IPv6Address((0x20010DB8 << 96) + rnd.getrandbits(80)).reverse_pointer for _ in range(60)]
        self.assertEqual(titles([(i, ms.udp(ms.PC, 5000, ms.GATEWAY, 53, ms.dns(n))) for i, n in enumerate(names)]), [])

    def test_dns_compression_loop(self):
        with self.assertRaises(ValueError):
            ph.dns_name(bytes(12) + b"\xc0\x0c", 12)

    def test_damaged_packets_do_not_crash(self):
        rnd = random.Random(3)
        packets = []
        for time, data in ms.story() * 5:
            data = bytearray(data)
            for _ in range(4):
                data[rnd.randrange(12, len(data))] = rnd.randrange(256)
            packets.append((time, bytes(data[:rnd.randrange(1, len(data) + 1)])))
        analyse(ms.pcap(packets)).findings()

    def test_cut_off_files(self):
        for write in (ms.pcap, ms.pcapng):
            capture = write(ms.story()[:5])
            for cut in range(len(write([])), len(capture), 7):
                self.assertLess(analyse(capture[:cut]).packets, 5)
        with self.assertRaises(ValueError):
            analyse(b"hello world")

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture, out = Path(tmp) / "a.pcap", Path(tmp) / "a.json"
            capture.write_bytes(ms.pcap(ms.story()))
            with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())):
                ph.main([str(capture), "--json", str(out)])
            self.assertEqual(len(json.loads(out.read_text(encoding="utf-8"))), 6)


if __name__ == "__main__":
    unittest.main()
