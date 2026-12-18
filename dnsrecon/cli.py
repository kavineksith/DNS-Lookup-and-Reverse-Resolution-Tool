"""Command line interface."""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import sys
from pathlib import Path

from . import __version__, wire, wordlists
from .analyze import analyze
from .report import FORMATS
from .resolver import Resolver
from .scan import Scanner, expand_targets, reverse_sweep


def build_parser():
    p = argparse.ArgumentParser(prog="dnsrecon", description="Forward and reverse DNS inventory.")
    p.add_argument("targets", nargs="+", help="domain, IP, CIDR block or first-last range")
    p.add_argument("--types", nargs="+", metavar="TYPE", help="record types (default: all)")
    p.add_argument("--subdomains", action="store_true", help="probe common subdomain names")
    p.add_argument("--wordlist", type=Path, help="extra subdomain labels, one per line")
    p.add_argument("--dkim-selector", action="append", default=[], help="extra DKIM selector")
    p.add_argument("--no-services", action="store_true", help="skip SRV, DMARC, DKIM probes")
    p.add_argument("--axfr", action="store_true", help="attempt zone transfer (authorised targets only)")
    p.add_argument("--no-reverse", action="store_true", help="skip PTR lookups for found addresses")
    p.add_argument("-s", "--server", action="append", help="resolver IP (repeatable)")
    p.add_argument("--port", type=int, default=53)
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--retries", type=int, default=2)
    p.add_argument("--concurrency", type=int, default=50)
    p.add_argument("--max-hosts", type=int, default=4096, help="limit per CIDR or range")
    p.add_argument("-f", "--format", choices=FORMATS, default="text")
    p.add_argument("-o", "--output", type=Path)
    p.add_argument("--version", action="version", version=__version__)
    return p


def _is_address_target(target: str) -> bool:
    try:
        ipaddress.ip_network(target.split("-")[0], strict=False)
        return True
    except ValueError:
        return False


async def run(args):
    domains, ips = [], []
    for target in args.targets:
        if _is_address_target(target):
            ips += expand_targets(target, args.max_hosts)
        else:
            wire.encode_name(target)
            domains.append(target)

    types = [t.upper() for t in args.types] if args.types else None
    bad = [t for t in types or [] if t not in wire.TYPES or t in ("OPT", "AXFR")]
    if bad:
        raise ValueError(f"unsupported record type: {', '.join(bad)}")

    labels = list(wordlists.SUBDOMAINS) if args.subdomains or args.wordlist else []
    if args.wordlist:
        labels += [w.strip() for w in args.wordlist.read_text().splitlines()
                   if w.strip() and not w.startswith("#")]

    resolver = Resolver(args.server or ("1.1.1.1", "8.8.8.8"), args.port,
                        args.timeout, args.retries, args.concurrency)
    services = not (args.no_services or types)
    selectors = [] if not services else wordlists.DKIM_SELECTORS
    scanner = Scanner(resolver, types=types, subdomains=dict.fromkeys(labels),
                      dkim_selectors=[*selectors, *args.dkim_selector],
                      services=services, axfr=args.axfr,
                      reverse=not args.no_reverse)
    forward = []
    for domain in domains:
        result = await scanner.scan(domain)
        # Findings need the full record set, so skip them on filtered scans.
        if not types and not args.no_services:
            result.findings = analyze(result)
        forward.append(result)
    reverse = await reverse_sweep(resolver, ips)
    print(f"{resolver.queries} queries sent", file=sys.stderr)
    return forward, reverse


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.concurrency < 1 or args.retries < 0:
        parser.error("--concurrency must be at least 1 and --retries at least 0")
    try:
        forward, reverse = asyncio.run(run(args))
        report = FORMATS[args.format](forward, reverse)
        if args.output:
            args.output.write_text(report, encoding="utf-8")
        else:
            print(report)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    failed = any(f.errors for f in forward) or any(r.error for r in reverse)
    return 1 if failed else 0
