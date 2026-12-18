"""DNS wire format (RFC 1035, 3596, 3597, 4034, 6891, 9460)."""
from __future__ import annotations

import base64
import ipaddress
import struct
from dataclasses import dataclass, field

TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15,
    "TXT": 16, "RP": 17, "AFSDB": 18, "AAAA": 28, "LOC": 29, "SRV": 33,
    "NAPTR": 35, "KX": 36, "CERT": 37, "DNAME": 39, "OPT": 41, "APL": 42,
    "DS": 43, "SSHFP": 44, "IPSECKEY": 45, "RRSIG": 46, "NSEC": 47,
    "DNSKEY": 48, "DHCID": 49, "NSEC3": 50, "NSEC3PARAM": 51, "TLSA": 52,
    "SMIMEA": 53, "HIP": 55, "CDS": 59, "CDNSKEY": 60, "OPENPGPKEY": 61,
    "CSYNC": 62, "ZONEMD": 63, "SVCB": 64, "HTTPS": 65, "SPF": 99,
    "EUI48": 108, "EUI64": 109, "AXFR": 252, "URI": 256, "CAA": 257,
}
NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}


class WireError(ValueError):
    """Malformed or truncated DNS data."""


def type_name(code: int) -> str:
    return NAMES.get(code, f"TYPE{code}")


@dataclass(frozen=True)
class Record:
    name: str
    type: str
    ttl: int
    value: str


@dataclass
class Message:
    id: int
    flags: int
    rcode: str
    question: tuple[str, int] | None = None
    answers: list[Record] = field(default_factory=list)
    authority: list[Record] = field(default_factory=list)

    @property
    def truncated(self) -> bool:
        return bool(self.flags & 0x0200)


def encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    out = bytearray()
    for label in name.split(".") if name else []:
        raw = label.encode("idna") if not label.isascii() else label.encode()
        if not 0 < len(raw) <= 63:
            raise WireError(f"bad label in {name!r}")
        out += bytes([len(raw)]) + raw
    if len(out) > 254:
        raise WireError("name too long")
    return bytes(out) + b"\0"


def _label(raw: bytes) -> str:
    """Escape so that hostile server data cannot inject terminal codes."""
    return "".join(
        "\\" + chr(b) if chr(b) in '.\\"' else
        chr(b) if 33 <= b <= 126 else f"\\{b:03d}"
        for b in raw)


def decode_name(data: bytes, pos: int) -> tuple[str, int]:
    labels, end, seen = [], None, set()
    while True:
        if pos >= len(data):
            raise WireError("name runs past end of message")
        length = data[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data) or pos in seen:
                raise WireError("bad compression pointer")
            seen.add(pos)
            end = end if end is not None else pos + 2
            pos = ((length & 0x3F) << 8) | data[pos + 1]
            continue
        if length & 0xC0:
            raise WireError("unsupported label type")
        pos += 1
        if not length:
            break
        labels.append(_label(data[pos:pos + length]))
        pos += length
    return ".".join(labels) + ".", end if end is not None else pos


def _text(raw: bytes) -> str:
    return "".join(
        "\\" + chr(b) if chr(b) in '"\\' else
        chr(b) if 32 <= b <= 126 else f"\\{b:03d}"
        for b in raw)


def _strings(raw: bytes) -> list[str]:
    out, i = [], 0
    while i < len(raw):
        out.append(_text(raw[i + 1:i + 1 + raw[i]]))
        i += 1 + raw[i]
    return out


def _bitmap(raw: bytes) -> str:
    types, i = [], 0
    while i + 2 <= len(raw):
        window, size = raw[i], raw[i + 1]
        for n, byte in enumerate(raw[i + 2:i + 2 + size]):
            types += [type_name(window * 256 + n * 8 + bit)
                      for bit in range(8) if byte & (0x80 >> bit)]
        i += 2 + size
    return " ".join(types)


def _svcb(data: bytes, pos: int, end: int) -> str:
    priority = struct.unpack_from("!H", data, pos)[0]
    target, pos = decode_name(data, pos + 2)
    parts = [str(priority), target]
    keys = {1: "alpn", 3: "port", 4: "ipv4hint", 5: "ech", 6: "ipv6hint"}
    while pos + 4 <= end:
        key, size = struct.unpack_from("!HH", data, pos)
        value = data[pos + 4:pos + 4 + size]
        pos += 4 + size
        if key == 1:
            shown = ",".join(_strings(value))
        elif key == 3:
            shown = str(int.from_bytes(value, "big"))
        elif key in (4, 6):
            width = 4 if key == 4 else 16
            shown = ",".join(str(ipaddress.ip_address(value[i:i + width]))
                             for i in range(0, len(value), width))
        else:
            shown = base64.b64encode(value).decode()
        parts.append(f"{keys.get(key, f'key{key}')}={shown}")
    return " ".join(parts)


def decode_rdata(data: bytes, pos: int, length: int, rtype: str) -> str:
    """Render RDATA in zone-file style. Unknown types use RFC 3597 form."""
    end = pos + length
    raw = data[pos:end]
    u = lambda fmt: struct.unpack_from(fmt, data, pos)
    name = lambda at: decode_name(data, at)

    if rtype in ("A", "AAAA"):
        return str(ipaddress.ip_address(raw))
    if rtype in ("NS", "CNAME", "PTR", "DNAME"):
        return name(pos)[0]
    if rtype in ("MX", "KX", "AFSDB"):
        return f"{u('!H')[0]} {name(pos + 2)[0]}"
    if rtype == "SOA":
        mname, at = name(pos)
        rname, at = name(at)
        return " ".join([mname, rname, *map(str, struct.unpack_from("!5I", data, at))])
    if rtype in ("TXT", "SPF", "HINFO"):
        return " ".join(f'"{s}"' for s in _strings(raw))
    if rtype == "RP":
        mbox, at = name(pos)
        return f"{mbox} {name(at)[0]}"
    if rtype == "SRV":
        return " ".join(map(str, u("!3H"))) + " " + name(pos + 6)[0]
    if rtype == "NAPTR":
        order, pref = u("!2H")
        at, strings = pos + 4, []
        for _ in range(3):
            strings.append(f'"{_text(data[at + 1:at + 1 + data[at]])}"')
            at += 1 + data[at]
        return " ".join([str(order), str(pref), *strings, name(at)[0]])
    if rtype == "CAA":
        tag_end = 2 + raw[1]
        return f'{raw[0]} {_text(raw[2:tag_end])} "{_text(raw[tag_end:])}"'
    if rtype == "URI":
        priority, weight = u("!2H")
        return f'{priority} {weight} "{_text(raw[4:])}"'
    if rtype in ("DS", "CDS"):
        tag, alg, digest = u("!HBB")
        return f"{tag} {alg} {digest} {raw[4:].hex()}"
    if rtype in ("DNSKEY", "CDNSKEY"):
        flags, proto, alg = u("!HBB")
        return f"{flags} {proto} {alg} {base64.b64encode(raw[4:]).decode()}"
    if rtype == "SSHFP":
        return f"{raw[0]} {raw[1]} {raw[2:].hex()}"
    if rtype in ("TLSA", "SMIMEA"):
        return f"{raw[0]} {raw[1]} {raw[2]} {raw[3:].hex()}"
    if rtype == "RRSIG":
        covered, alg, labels, ttl, exp, inc, tag = u("!HBBIIIH")
        signer, at = name(pos + 18)
        return (f"{type_name(covered)} {alg} {labels} {ttl} {exp} {inc} {tag} "
                f"{signer} {base64.b64encode(data[at:end]).decode()}")
    if rtype == "NSEC":
        nxt, at = name(pos)
        return f"{nxt} {_bitmap(data[at:end])}"
    if rtype == "NSEC3PARAM":
        return f"{raw[0]} {raw[1]} {u('!BBH')[2]} {raw[5:].hex() or '-'}"
    if rtype in ("SVCB", "HTTPS"):
        return _svcb(data, pos, end)
    if rtype == "OPENPGPKEY":
        return base64.b64encode(raw).decode()
    return f"\\# {length} {raw.hex()}"


def build_query(qid: int, name: str, rtype: str) -> bytes:
    code = TYPES[rtype] if rtype in TYPES else int(rtype.removeprefix("TYPE"))
    header = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack("!2H", code, 1)
    opt = b"\0" + struct.pack("!2HIH", TYPES["OPT"], 1232, 0, 0)  # EDNS0
    return header + question + opt


def parse(data: bytes) -> Message:
    try:
        qid, flags, qd, an, ns, _ = struct.unpack_from("!6H", data, 0)
        msg = Message(qid, flags, RCODES.get(flags & 0xF, f"RCODE{flags & 0xF}"))
        pos = 12
        for _ in range(qd):
            name, pos = decode_name(data, pos)
            msg.question = (name.lower(), struct.unpack_from("!H", data, pos)[0])
            pos += 4
        for section, count in ((msg.answers, an), (msg.authority, ns)):
            for _ in range(count):
                name, pos = decode_name(data, pos)
                code, _, ttl, length = struct.unpack_from("!2HIH", data, pos)
                pos += 10
                if pos + length > len(data):
                    raise WireError("record runs past end of message")
                rtype = type_name(code)
                section.append(Record(name, rtype, ttl,
                                      decode_rdata(data, pos, length, rtype)))
                pos += length
        return msg
    except (struct.error, IndexError, ValueError) as exc:
        raise WireError(f"malformed response: {exc}") from exc
