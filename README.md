# Honeypot Logger

[![CI](https://github.com/rumaiiis/honeypot-logger/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/honeypot-logger/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/honeypot-logger/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/honeypot-logger/actions/workflows/codeql.yml)

Drop fake SSH, HTTP, and SMB services on your network. When something touches them, you know it shouldn't be there.

Every connection gets logged to SQLite with structured metadata: credentials tried, paths requested, client banners, timestamps. The analyzer scores each source IP by threat level and flags brute force and port scan patterns. Export the IOCs as STIX 2.1 or CSV and feed them straight into your SIEM or TIP.

## Quick start

```bash
git clone https://github.com/rumaiiis/honeypot-logger.git
cd honeypot-logger
pip install -e .

honeypot start                        # all services
honeypot start --services ssh,http    # just SSH and HTTP
```


## Docker

```bash
docker build -t rumaiiis/honeypot-logger .
docker run --rm -p 2222:2222 -p 8080:8080 rumaiiis/honeypot-logger --help
```

## What it catches

```
$ honeypot analyze

Total events: 847
Unique attackers: 23

Brute force detected (4 sources):
  198.51.100.10: 156 attempts (ssh)
  203.0.113.42: 89 attempts (ssh)

Port scanning detected (3 sources):
  198.51.100.10: ssh, http, smb

Top credentials attempted:
  root:password123 (34x)
  admin:admin (28x)
  root:toor (19x)

Top attackers by threat score:
  198.51.100.10: score=85/100 events=203 services=ssh,http,smb
  203.0.113.42: score=62/100 events=89 services=ssh
```

## Services

| Service | Port | Banner |
| --- | --- | --- |
| SSH | 2222 | SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6 |
| HTTP | 8080 | Apache/2.4.56 (Ubuntu) |
| SMB | 4450 | Windows Server 2019 Standard |

**SSH** captures usernames, passwords, client versions. **HTTP** logs requests, paths, user agents, POST bodies. Responds on `/`, `/login`, `/admin` (403). **SMB** records connection attempts, client hostnames, share access.

Ports and banners are configurable.

## Commands

```bash
honeypot start                              # start listeners
honeypot analyze                            # profile attackers
honeypot analyze --threshold 10             # custom brute-force threshold
honeypot export --format stix -o ./output   # STIX 2.1 bundle
honeypot export --format csv -o ./output    # CSV with threat scores
honeypot report -o ./output                 # HTML activity report
honeypot clear                              # wipe event store
honeypot clear --service ssh                # wipe SSH events only
```

## Sample output

```text
$ honeypot stats

Honeypot Activity Summary
=========================
  Total events:         3,842
  Unique sources:          47
  Active services:     SSH, HTTP, SMB

  SSH:    2,104 events (brute force: 12 sources)
  HTTP:     891 events (path traversal: 34, scanner: 19)
  SMB:      847 events (share enum: 8, relay attempt: 3)

  Top attackers:
    198.51.100.14       412 events  threat=87/100  [brute-force, scanner]
    203.0.113.201       284 events  threat=72/100  [path-traversal]
    198.51.100.88       198 events  threat=65/100  [share-enum, brute-force]

  [+] STIX 2.1 bundle: honeypot export --format stix -o ./output
  [+] HTML report:     honeypot report -o ./output
```

## How it works

```
Attacker --> SSH/HTTP/SMB listener --> Event Logger --> SQLite
                                                         |
                                          Analyzer -- Exporter -- Reporter
                                          (scores)   (STIX/CSV)   (HTML)
```

Events stored in SQLite with indexed queries. Filter by service, source IP, time range, event type. Analyzer groups by source IP, detects brute force (configurable threshold), port scans (multi-service correlation), and assigns threat scores 0-100.

## Limitations

- No real network socket binding yet. Current version provides structured APIs for event recording. Network listeners for production deployment are planned.
- Single-writer SQLite. One process at a time.
- SSH honeypot simulates banners, doesn't implement the full handshake.

## See also

- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- IOC aggregation from public feeds
- [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) -- PCAP analysis with beacon detection
- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- automated IR playbook execution

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
