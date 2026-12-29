# pcap-hunter

Read a packet capture and get a short list of what looks wrong in it.
One Python file, no dependencies, Python 3.11 or newer. The pcap, pcapng, IP, TCP, UDP, DNS, ARP and TLS parsing is written from scratch.

## Try it

```
python make_sample.py sample.pcap
python pcap_hunter.py sample.pcap
```

```
Findings: 6
[HIGH  ] T1046     Port scan
         2026-03-10T22:03:20Z  10.0.0.66 -> 10.0.0.5
         44 ports tried, open: 22, 445
[HIGH  ] T1557.002 Possible ARP spoofing
         2026-03-10T22:03:50Z  02:00:00:00:00:aa, 02:00:00:00:00:bb -> 10.0.0.1
         2 network cards claim 10.0.0.1. Rule out a replaced device or a failover pair.
[HIGH  ] T1071.004 Possible DNS tunnel
         2026-03-10T22:06:40Z  10.0.0.21 -> tunnel.test
         40 unique names, average 49 characters, for example 01ba4719c80b6fe911b091a7c05124b64eeece964e09c058.t.tunnel.test
[MEDIUM] T1071     Regular beaconing
         2026-03-10T22:04:58Z  10.0.0.21 -> 203.0.113.66 (update.c2.test):443
         15 connections, one every 62s, jitter 3%. Update checks can look the same.
...
```

It also prints the top talkers, DNS domains and websites.

## What it detects

| Detection | How |
|---|---|
| Port scan, host sweep | 20 or more ports or local hosts tried within a minute, with the ports that answered |
| Beaconing | 8 or more connections to one public address at a steady interval |
| DNS tunnel | Many long, random-looking names under one domain |
| ARP spoofing | One IP address claimed by several network cards |
| Large upload | 50 MB or more sent out with little coming back |
| Exposed logins | FTP, POP3, Telnet and HTTP Basic. Passwords are never printed |

Limits can be changed with `--scan-ports`, `--beacon-count` and `--exfil-mb`.

## Limits

- TCP streams are not fully reassembled. A TLS hello split over several packets is joined in arrival order, but a split HTTP request can be missed.
- Wi-Fi monitor mode captures are not supported. The tool warns about packets it had to skip.
- Beacons that keep one connection open, or use UDP or QUIC, are not detected.
- The tests use synthetic captures. Compare results with Wireshark before relying on them.

Capture traffic only on networks you own or have permission to monitor.

## Tests

`python -m unittest`

## License

[MIT](LICENSE)
