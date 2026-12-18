import unittest

from dnsrecon import report, wire
from dnsrecon.analyze import analyze
from dnsrecon.resolver import QueryError, Resolver
from dnsrecon.scan import Scanner, expand_targets, lookup_ip
from tests import fakedns


class WireTests(unittest.TestCase):
    def test_compression_loop_rejected(self):
        with self.assertRaises(wire.WireError):
            wire.decode_name(b"\xc0\x00", 0)

    def test_garbage_rejected(self):
        with self.assertRaises(wire.WireError):
            wire.parse(b"\x00\x01")

    def test_control_bytes_escaped(self):
        self.assertNotIn("\x1b", wire.decode_rdata(b"\x02\x1b[", 0, 3, "TXT"))

    def test_unknown_type(self):
        self.assertEqual(wire.decode_rdata(b"\xab", 0, 1, "TYPE999"), "\\# 1 ab")

    def test_expand(self):
        self.assertEqual(len(expand_targets("192.0.2.0/30")), 4)
        self.assertEqual(len(expand_targets("192.0.2.1-192.0.2.3")), 3)
        with self.assertRaises(ValueError):
            expand_targets("10.0.0.0/8")


class NetworkTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.port, self.tcp, self.udp = await fakedns.start()
        self.resolver = Resolver(["127.0.0.1"], self.port, timeout=1, retries=0)

    async def asyncTearDown(self):
        self.tcp.close()
        self.udp.close()

    async def test_full_scan(self):
        r = await Scanner(self.resolver, subdomains=["www", "nope"], axfr=True).scan("example.test")
        r.findings = analyze(r)
        names = {x.name for x in r.records}
        self.assertLessEqual({"www.example.test.", "mail.example.test.", "secret.example.test."}, names)
        self.assertNotIn("nope.example.test.", names)
        text = " ".join(f["message"] for f in r.findings)
        for expected in ("Zone transfer", "+all", "p=none", "CAA", "one nameserver"):
            self.assertIn(expected, text)
        self.assertEqual(r.errors, {})
        for render in report.FORMATS.values():
            self.assertIn("192.0.2.10", render([r], []))

    async def test_forward_confirmation(self):
        good = await lookup_ip(self.resolver, "192.0.2.10")
        bad = await lookup_ip(self.resolver, "192.0.2.25")
        self.assertEqual(good.confirmed, ["example.test."])
        self.assertEqual((bad.hostnames, bad.confirmed), (["wrong.example.test."], []))

    async def test_tcp_fallback(self):
        msg = await self.resolver.query("big.test", "A")
        self.assertEqual(msg.answers[0].value, "192.0.2.1")

    async def test_servfail_is_an_error(self):
        with self.assertRaises(QueryError):
            await self.resolver.query("fail.test", "A")

    async def test_nxdomain(self):
        r = await Scanner(self.resolver).scan("missing.test")
        self.assertFalse(r.exists)

    async def test_types_filter(self):
        r = await Scanner(self.resolver, types=["A"], services=False).scan("example.test")
        self.assertEqual({x.type for x in r.records}, {"A"})
        self.assertNotIn(",'", report.to_csv([r], []))
