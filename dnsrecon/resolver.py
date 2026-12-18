"""Async DNS client: UDP with retries, TCP fallback, caching and AXFR."""
from __future__ import annotations

import asyncio
import secrets
import struct

from . import wire


class QueryError(Exception):
    """No configured server gave a usable answer."""


class _UDP(asyncio.DatagramProtocol):
    def __init__(self, qid, question, future):
        self.qid, self.question, self.future = qid, question, future

    def datagram_received(self, data, addr):
        try:
            msg = wire.parse(data)
        except wire.WireError:
            return
        # Ignore anything that does not match our ID and question (anti-spoofing).
        if msg.id == self.qid and msg.question == self.question and not self.future.done():
            self.future.set_result(msg)

    def error_received(self, exc):
        if not self.future.done():
            self.future.set_exception(exc)


class Resolver:
    def __init__(self, servers=("1.1.1.1", "8.8.8.8"), port=53,
                 timeout=3.0, retries=2, concurrency=50):
        self.servers, self.port = list(servers), port
        self.timeout, self.retries = timeout, retries
        self._limit = asyncio.Semaphore(concurrency)
        self._cache: dict[tuple[str, str], asyncio.Task] = {}
        self.queries = 0

    async def query(self, name: str, rtype: str) -> wire.Message:
        key = (name.lower().rstrip("."), rtype.upper())
        if key not in self._cache:
            self._cache[key] = asyncio.ensure_future(self._query(*key))
        return await self._cache[key]

    async def _query(self, name, rtype):
        last = "no servers configured"
        async with self._limit:
            for attempt in range(self.retries + 1):
                server = self.servers[attempt % len(self.servers)]
                qid = secrets.randbits(16)
                packet = wire.build_query(qid, name, rtype)
                self.queries += 1
                try:
                    msg = await asyncio.wait_for(self._udp(server, packet, qid), self.timeout)
                    if msg.truncated:
                        msg = await asyncio.wait_for(self._tcp(server, packet, qid), self.timeout)
                except (asyncio.TimeoutError, TimeoutError):
                    last = f"timeout from {server}"
                except (OSError, asyncio.IncompleteReadError, wire.WireError) as exc:
                    last = f"{server}: {exc}"
                else:
                    if msg.rcode in ("NOERROR", "NXDOMAIN"):
                        return msg
                    last = f"{msg.rcode} from {server}"
        raise QueryError(last)

    async def _udp(self, server, packet, qid):
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        question = wire.parse(packet).question
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDP(qid, question, future), remote_addr=(server, self.port))
        try:
            transport.sendto(packet)
            return await future
        finally:
            transport.close()

    async def _tcp(self, server, packet, qid):
        reader, writer = await asyncio.open_connection(server, self.port)
        try:
            writer.write(struct.pack("!H", len(packet)) + packet)
            msg = await self._read_tcp(reader)
            if msg.id != qid:
                raise wire.WireError("mismatched transaction ID")
            return msg
        finally:
            writer.close()

    @staticmethod
    async def _read_tcp(reader):
        size = struct.unpack("!H", await reader.readexactly(2))[0]
        return wire.parse(await reader.readexactly(size))

    async def axfr(self, zone: str, server_ip: str, max_records=100_000) -> list[wire.Record]:
        """Zone transfer. Succeeds only if the server permits it."""
        qid = secrets.randbits(16)
        packet = wire.build_query(qid, zone, "AXFR")

        async def run():
            reader, writer = await asyncio.open_connection(server_ip, self.port)
            try:
                writer.write(struct.pack("!H", len(packet)) + packet)
                records, soas = [], 0
                while soas < 2 and len(records) < max_records:
                    msg = await self._read_tcp(reader)
                    if msg.id != qid or msg.rcode != "NOERROR" or not msg.answers:
                        raise QueryError(f"transfer refused ({msg.rcode})")
                    records += msg.answers
                    soas += sum(r.type == "SOA" for r in msg.answers)
                return records
            finally:
                writer.close()

        try:
            return await asyncio.wait_for(run(), self.timeout * 4)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, wire.WireError) as exc:
            raise QueryError(f"transfer failed: {exc or 'timeout'}") from exc
