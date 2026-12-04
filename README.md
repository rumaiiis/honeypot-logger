# Honeypot Logger

[![CI](https://github.com/rumaiiis/honeypot-logger/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/honeypot-logger/actions/workflows/ci.yml)

> **Status:** v0.1.0 -- SSH/HTTP/SMB honeypot simulation, attacker profiling, IOC export, 30+ tests

Lightweight honeypot service that logs attacker interactions, profiles threat actors by behavior, and exports indicators of compromise. Simulates SSH, HTTP, and SMB services for internal network deception and threat intelligence collection.

## Overview

Deploy fake services on your network to detect unauthorized access attempts, lateral movement, and reconnaissance. Every interaction is logged in structured JSON, stored in SQLite, and available for analysis and export.

1. **Service simulation** -- fake SSH, HTTP, and SMB listeners that capture credentials, requests, and connection metadata
2. **Attacker profiling** -- group events by source IP, detect brute force and port scanning patterns, assign threat scores
3. **IOC export** -- export attacker indicators as STIX 2.1 bundles or CSV for integration with SIEM and TIP platforms
4. **Reporting** -- dark-themed HTML activity reports with top attackers, service stats, and threat classifications

## Features

### Service Honeypots
- **SSH** -- capture usernames, passwords, client versions, session tracking
- **HTTP** -- capture requests, paths, user agents, POST payloads, configurable fake pages
- **SMB** -- capture connection attempts, client hostnames, share access, authentication

### Analysis
- Attacker profiling with threat scoring (0-100)
- Brute force detection with configurable thresholds
- Port scan detection (multi-service correlation)
- Top credentials and path analysis
- Session grouping and timeline reconstruction

### Export and Reporting
- STIX 2.1 indicator bundles with observed-data objects
- CSV export with threat scores and classifications
- Dark-themed HTML activity report
- Structured JSON log files (JSONL format)

### Storage
- SQLite event store with indexed queries
- Filter by service, source IP, time range, event type
- Top attacker aggregation with first/last seen
- Service statistics and unique IP tracking

## Installation

```bash
git clone https://github.com/rumaiiis/honeypot-logger.git
cd honeypot-logger
pip install -e .
```

## Usage

### Start honeypot services

```bash
# Start all services
honeypot start

# Start specific services only
honeypot start --services ssh,http
```

### Analyze captured events

```bash
# Run analysis with default brute force threshold (5 attempts)
honeypot analyze

# Custom threshold
honeypot analyze --threshold 10
```

Sample output:

```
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

### Export IOCs

```bash
# Export as STIX 2.1
honeypot export --format stix -o ./output

# Export as CSV
honeypot export --format csv -o ./output

# Export both formats
honeypot export --format all -o ./output
```

### Generate HTML report

```bash
honeypot report -o ./output
```

### Clear events

```bash
honeypot clear
honeypot clear --service ssh
```

## Configuration

Service ports and banners are configurable:

| Service | Default Port | Default Banner |
| --- | --- | --- |
| SSH | 2222 | SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6 |
| HTTP | 8080 | Apache/2.4.56 (Ubuntu) |
| SMB | 4450 | Windows Server 2019 Standard |

HTTP fake pages respond to /, /login, and /admin by default. The /admin path returns 403 to simulate a restricted area.

## Architecture

```
Attacker --> [SSH/HTTP/SMB Honeypot] --> Event Logger --> SQLite Store
                                                              |
                                            +--------+--------+--------+
                                            |        |        |        |
                                        Analyzer  Exporter  Reporter  CLI
                                            |        |        |
                                        Profiles  STIX/CSV   HTML
```

## Limitations

1. **No real network listeners.** The current version provides structured APIs for recording events. Network socket binding for production deployment is planned.

2. **Single-writer SQLite.** One process at a time. For distributed deployments, use an external message queue feeding a central store.

3. **No encryption.** SSH honeypot simulates protocol banners but does not implement the full SSH handshake. It captures credentials from the application layer.

## See Also

- [threat-intel-aggregator](https://github.com/rumaiiis/threat-intel-aggregator) -- aggregate IOCs from public feeds and generate weekly threat digests
- [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) -- PCAP parsing, DNS/HTTP/TLS extraction, beaconing detection
- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- automated incident response playbook execution

## Tech Stack

Python, SQLite, asyncio

## Author

**Rumais PP** -- Cyber Threat Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
