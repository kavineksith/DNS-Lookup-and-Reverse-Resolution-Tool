"""Turn raw records into configuration findings."""
from __future__ import annotations

from .scan import Forward


def _txt(value: str) -> str:
    """Join the character-strings of a TXT value."""
    return value[1:-1].replace('" "', "")


def analyze(result: Forward) -> list[dict]:
    out: list[dict] = []
    add = lambda level, message: out.append({"level": level, "message": message})
    if not result.exists:
        add("high", "Domain does not exist (NXDOMAIN).")
        return out

    d = result.domain
    # A failed lookup must not be reported as a missing record.
    unknown = lambda name, t: f"{name} {t}" in result.errors
    is_zone = bool(result.values("SOA"))

    if result.zone_transfers:
        add("high", "Zone transfer is open on " + ", ".join(result.zone_transfers))

    if is_zone:
        spf = [v for v in map(_txt, result.values("TXT")) if v.lower().startswith("v=spf1")]
        if not spf and not unknown(d, "TXT"):
            add("medium", "No SPF record.")
        elif len(spf) > 1:
            add("high", "Multiple SPF records; receivers treat this as an error.")
        elif spf and "+all" in spf[0].lower().split():
            add("high", "SPF ends in +all, so any server may send as this domain.")

        dmarc = [v for v in map(_txt, result.values("TXT", f"_dmarc.{d}"))
                 if v.startswith("v=DMARC1")]
        if not unknown(f"_dmarc.{d}", "TXT"):
            if not dmarc:
                add("medium", "No DMARC record.")
            elif "p=none" in dmarc[0].replace(" ", "").split(";"):
                add("low", "DMARC policy is p=none (monitor only).")

        if not result.values("CAA") and not unknown(d, "CAA"):
            add("low", "No CAA record at this name; any public CA may issue certificates.")

        if not unknown(d, "DS") and not unknown(d, "DNSKEY"):
            ds, key = result.values("DS"), result.values("DNSKEY")
            if key and not ds:
                add("medium", "DNSKEY published without a DS record in the parent zone.")
            elif ds and not key:
                add("high", "DS exists but no DNSKEY was returned.")
            elif not ds:
                add("info", "DNSSEC is not enabled.")

        if len(result.values("NS")) == 1:
            add("medium", "Only one nameserver.")

    for r in result.records:
        if r.type != "CNAME":
            continue
        target = r.value
        resolved = any(x.name.lower() == target.lower() and x.type in ("A", "AAAA", "CNAME")
                       for x in result.records)
        if not resolved and not unknown(target.rstrip("."), "A"):
            add("medium", f"{r.name} points to {target}, which has no address (possibly dangling).")

    for rev in result.reverse:
        if rev.error:
            continue
        if not rev.hostnames:
            add("info", f"{rev.ip} has no PTR record.")
        elif not rev.confirmed:
            add("low", f"{rev.ip}: PTR name does not resolve back to this address.")

    if result.wildcard:
        add("info", "Wildcard DNS detected: " + ", ".join(result.wildcard))
    order = ["high", "medium", "low", "info"]
    return sorted(out, key=lambda f: order.index(f["level"]))
