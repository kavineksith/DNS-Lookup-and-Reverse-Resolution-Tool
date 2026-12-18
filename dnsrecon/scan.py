"""Forward inventory and reverse (PTR) sweeps."""
from __future__ import annotations

import asyncio
import ipaddress
import secrets
from dataclasses import asdict, dataclass, field

from . import wordlists
from .resolver import QueryError, Resolver
from .wire import Record


@dataclass
class Forward:
    domain: str
    exists: bool = True
    records: list[Record] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    wildcard: list[str] = field(default_factory=list)
    zone_transfers: list[str] = field(default_factory=list)
    reverse: list["Reverse"] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)

    def values(self, rtype: str, name: str | None = None) -> list[str]:
        name = (name or self.domain).lower().rstrip(".") + "."
        return [r.value for r in self.records
                if r.type == rtype and r.name.lower() == name]

    def to_dict(self):
        return asdict(self)


@dataclass
class Reverse:
    ip: str
    ptr_name: str
    hostnames: list[str] = field(default_factory=list)
    confirmed: list[str] = field(default_factory=list)  # forward-confirmed
    error: str | None = None

    def to_dict(self):
        return asdict(self)


async def lookup_ip(resolver: Resolver, ip: str) -> Reverse:
    """PTR lookup, then forward-confirm each hostname (FCrDNS)."""
    addr = ipaddress.ip_address(ip)
    result = Reverse(str(addr), addr.reverse_pointer + ".")
    try:
        msg = await resolver.query(result.ptr_name, "PTR")
    except QueryError as exc:
        result.error = str(exc)
        return result
    result.hostnames = [r.value for r in msg.answers if r.type == "PTR"]
    rtype = "A" if addr.version == 4 else "AAAA"
    for host in result.hostnames:
        try:
            back = await resolver.query(host, rtype)
        except (QueryError, ValueError):
            continue
        if any(r.type == rtype and ipaddress.ip_address(r.value) == addr for r in back.answers):
            result.confirmed.append(host)
    return result


def expand_targets(target: str, limit: int = 4096) -> list[str]:
    """Accept an IP, a CIDR block, or a range such as 10.0.0.1-10.0.0.9."""
    if "-" in target:
        first, last = (ipaddress.ip_address(p.strip()) for p in target.split("-", 1))
        if first.version != last.version or last < first:
            raise ValueError(f"invalid range: {target}")
        count = int(last) - int(first) + 1
        addresses = (first + i for i in range(count))
    else:
        net = ipaddress.ip_network(target, strict=False)
        count, addresses = net.num_addresses, iter(net)
    if count > limit:
        raise ValueError(f"{target} has {count} addresses; raise --max-hosts above {limit}")
    return [str(a) for a in addresses]


async def reverse_sweep(resolver: Resolver, ips: list[str]) -> list[Reverse]:
    return list(await asyncio.gather(*(lookup_ip(resolver, ip) for ip in ips)))


class Scanner:
    def __init__(self, resolver: Resolver, *, types=None, subdomains=(),
                 dkim_selectors=(), services=True, axfr=False, reverse=True):
        self.resolver = resolver
        self.types = list(types or wordlists.ALL_TYPES)
        self.subdomains, self.dkim_selectors = list(subdomains), list(dkim_selectors)
        self.services, self.axfr, self.reverse = services, axfr, reverse

    async def scan(self, domain: str) -> Forward:
        domain = domain.lower().rstrip(".")
        result = Forward(domain)
        seen: set[tuple] = set()

        def add(records):
            for r in records:
                key = (r.name.lower(), r.type, r.value)
                if key not in seen and r.type != "OPT":
                    seen.add(key)
                    result.records.append(r)

        async def ask(name, rtype):
            try:
                msg = await self.resolver.query(name, rtype)
            except (QueryError, ValueError) as exc:
                result.errors[f"{name} {rtype}"] = str(exc)
                return None
            add(msg.answers)
            return msg

        # Check existence first so a dead domain costs one query.
        try:
            first = await self.resolver.query(domain, "SOA")
        except QueryError:
            first = None  # the full lookups below record any failure
        if first and first.rcode == "NXDOMAIN":
            result.exists = False
            return result

        jobs = [ask(domain, t) for t in self.types]
        if self.services:
            jobs += [ask(f"{n}.{domain}", t) for n, t in wordlists.SERVICE_NAMES.items()]
        jobs += [ask(f"{s}._domainkey.{domain}", "TXT") for s in self.dkim_selectors]
        await asyncio.gather(*jobs)

        if self.subdomains:
            await self._subdomains(result, ask, add)
        if self.axfr:
            await self._transfer(result, add)
        await self._follow(result, ask)

        if self.reverse:
            ips = sorted({r.value for r in result.records if r.type in ("A", "AAAA")})
            result.reverse = await reverse_sweep(self.resolver, ips)
        result.records.sort(key=lambda r: (r.name.lower(), r.type, r.value))
        return result

    async def _subdomains(self, result, ask, add):
        # A random label that resolves means the zone has a wildcard.
        probe = f"{secrets.token_hex(8)}.{result.domain}"
        wild = set()
        for rtype in ("A", "AAAA", "CNAME"):
            try:
                msg = await self.resolver.query(probe, rtype)
                wild |= {(r.type, r.value) for r in msg.answers}
            except (QueryError, ValueError):
                pass
        result.wildcard = sorted(f"{t} {v}" for t, v in wild)

        async def check(label):
            name = f"{label}.{result.domain}"
            for rtype in ("A", "AAAA"):
                try:
                    msg = await self.resolver.query(name, rtype)
                except (QueryError, ValueError) as exc:
                    result.errors[f"{name} {rtype}"] = str(exc)
                    continue
                if msg.rcode == "NXDOMAIN" and not msg.answers:
                    return
                if not {(r.type, r.value) for r in msg.answers} <= wild:
                    add(msg.answers)

        await asyncio.gather(*(check(s) for s in self.subdomains))

    async def _follow(self, result, ask):
        """Resolve addresses of hosts named by NS, MX, SRV and CNAME records."""
        targets = set()
        for r in result.records:
            if r.type in ("NS", "CNAME", "MX", "SRV"):
                host = r.value.split()[-1]
                if host != ".":
                    targets.add(host)
        await asyncio.gather(*(ask(h.rstrip("."), t) for h in targets for t in ("A", "AAAA")))

    async def _transfer(self, result, add):
        for ns in result.values("NS"):
            try:
                msg = await self.resolver.query(ns, "A")
                for ip in [r.value for r in msg.answers if r.type == "A"]:
                    add(await self.resolver.axfr(result.domain, ip))
                    result.zone_transfers.append(f"{ns} ({ip})")
                    break
            except (QueryError, ValueError) as exc:
                result.errors[f"AXFR {ns}"] = str(exc)
