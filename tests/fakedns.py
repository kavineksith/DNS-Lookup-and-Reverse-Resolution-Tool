"""A tiny authoritative DNS server on localhost, for offline tests."""
import asyncio
import ipaddress
import struct

from dnsrecon import wire

name = wire.encode_name


def txt(s):
    return bytes([len(s)]) + s.encode()


def ip(s):
    return ipaddress.ip_address(s).packed


ZONE = {
    ("example.test", "SOA"): [name("ns1.example.test") + name("admin.example.test") + struct.pack("!5I", 1, 2, 3, 4, 5)],
    ("example.test", "NS"): [name("ns1.example.test")],
    ("example.test", "A"): [ip("192.0.2.10")],
    ("example.test", "AAAA"): [ip("2001:db8::10")],
    ("example.test", "MX"): [struct.pack("!H", 10) + name("mail.example.test")],
    ("example.test", "TXT"): [txt("v=spf1 +all")],
    ("_dmarc.example.test", "TXT"): [txt("v=DMARC1; p=none")],
    ("ns1.example.test", "A"): [ip("127.0.0.1")],
    ("mail.example.test", "A"): [ip("192.0.2.25")],
    ("www.example.test", "A"): [ip("192.0.2.10")],
    ("10.2.0.192.in-addr.arpa", "PTR"): [name("example.test")],
    ("25.2.0.192.in-addr.arpa", "PTR"): [name("wrong.example.test")],
}


def answer(query: bytes, tcp: bool) -> list[bytes]:
    msg = wire.parse(query)
    qname, code = msg.question
    qname = qname.rstrip(".")
    rtype = wire.type_name(code)

    def reply(records, rcode=0, flags=0x8400):
        body = b"".join(name(n) + struct.pack("!2HIH", wire.TYPES[t], 1, 300, len(d)) + d
                        for n, t, d in records)
        return (struct.pack("!6H", msg.id, flags | rcode, 1, len(records), 0, 0)
                + name(qname) + struct.pack("!2H", code, 1) + body)

    if rtype == "AXFR":
        soa = ("example.test", "SOA", ZONE[("example.test", "SOA")][0])
        hidden = ("secret.example.test", "A", ip("192.0.2.99"))
        return [reply([soa, hidden]), reply([soa])]
    if qname == "big.test" and not tcp:
        return [reply([], flags=0x8600)]  # truncated: forces TCP
    if qname == "big.test":
        return [reply([(qname, "A", ip("192.0.2.1"))])]
    if qname == "fail.test":
        return [reply([], rcode=2)]
    found = [(qname, rtype, d) for d in ZONE.get((qname, rtype), [])]
    exists = any(n == qname or n.endswith("." + qname) for n, _ in ZONE)
    return [reply(found, rcode=0 if exists else 3)]


class _UDP(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(answer(data, False)[0], addr)


async def _tcp(reader, writer):
    size = struct.unpack("!H", await reader.readexactly(2))[0]
    for out in answer(await reader.readexactly(size), True):
        writer.write(struct.pack("!H", len(out)) + out)
    await writer.drain()
    writer.close()


async def start():
    server = await asyncio.start_server(_tcp, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        _UDP, local_addr=("127.0.0.1", port))
    return port, server, udp
