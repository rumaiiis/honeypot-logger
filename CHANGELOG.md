# Changelog

## 0.3.0
- HTML activity report with inline SVG charts (timeline, credential bars, service pie)
- Demo mode generates synthetic attacker profiles for report preview
- IOC export as STIX 2.1 bundles and CSV with threat scores

## 0.2.0
- Attacker profiling with threat score calculation (0-100)
- Brute-force detection with configurable attempt threshold
- Port scan detection via multi-service correlation
- Top credentials and HTTP path analysis
- SQLite storage with indexed queries for filtering by service, IP, and time range

## 0.1.0
- Initial release
- SSH, HTTP, and SMB honeypot service simulation with configurable ports and banners
- Structured event logging with session tracking and metadata capture
- Event store with clear and per-service wipe support
