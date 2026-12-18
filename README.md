# dnsrecon

Forward and reverse DNS inventory in pure Python. The DNS protocol is implemented
from scratch on `asyncio`, with no third-party dependencies.

## Features
- About 40 record types, including HTTPS/SVCB, CAA, TLSA and DNSSEC records
- Probes for SRV services, DMARC, DKIM, MTA-STS, TLS-RPT and BIMI names
- Optional subdomain discovery with wildcard detection, and zone transfer (AXFR)
- Reverse lookups for IPv4, IPv6, CIDR blocks and ranges, with forward confirmation (FCrDNS)
- Findings for SPF, DMARC, CAA, DNSSEC, dangling CNAMEs and PTR mismatches
- Text, JSON, CSV and searchable HTML reports

## Usage
Requires Python 3.10+.

```bash
python -m dnsrecon example.com --subdomains
python -m dnsrecon example.com -f html -o report.html
python -m dnsrecon 192.0.2.0/28 2001:db8::1
python -m dnsrecon example.com --types A MX TXT -s 9.9.9.9
pip install .   # adds the `dnsrecon` command
```

Exit codes: `0` success, `1` some lookups failed, `2` bad input, `130` interrupted.

`--types` limits the scan to those types and skips service probes and findings.

## Design
| Module | Role |
|---|---|
| `wire.py` | Packet encoding and decoding, including name compression |
| `resolver.py` | UDP with retries, TCP fallback, spoof checks, cache, AXFR |
| `scan.py` | Forward inventory and reverse sweeps |
| `analyze.py` | Configuration findings |
| `report.py` | Output formats |

## Limits
- DNS has no "list every record" query. Without a zone transfer, names that are not
  probed stay invisible, so no tool can promise a complete zone.
- DNSSEC records are reported, but signatures are not validated.
- CAA inheritance from parent domains is not evaluated.

## Testing
`python -m unittest -v` runs against a local fake DNS server, so no internet is needed.

## Responsible use
Scan only domains and networks you own or are authorised to test, particularly with
`--subdomains`, `--axfr` and large address ranges.

## License
MIT. Original work © 2026 Kavin Eksith.
