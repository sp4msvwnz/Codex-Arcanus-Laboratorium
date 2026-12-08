
import unittest

from unittest.mock import patch

from dnslib import DNSRecord, RCODE

from src.scutum_dns import ScutumResolver


class TestScutumDNS(unittest.TestCase):

    def setUp(self):

        self.resolver = ScutumResolver(
            ("blocked.test",),
            live=False
        )

    def query(self, domain, qtype="A"):

        request = DNSRecord.question(
            domain, qtype
        )

        return self.resolver.resolve(
            request, None
        )

    def test_blocked_domain(self):

        response = self.query(
            "blocked.test"
        )

        self.assertEqual(
            response.header.rcode,
            RCODE.REFUSED
        )

    def test_blocked_subdomain(self):

        response = self.query(
            "api.blocked.test"
        )

        self.assertEqual(
            response.header.rcode,
            RCODE.REFUSED
        )

    def test_allowed_ipv4(self):

        response = self.query(
            "example.test"
        )

        self.assertEqual(
            response.header.rcode,
            RCODE.NOERROR
        )

        self.assertEqual(
            str(response.rr[0].rdata),
            "192.0.2.10"
        )

    def test_allowed_ipv6(self):

        response = self.query(
            "example.test", "AAAA"
        )

        self.assertEqual(
            str(response.rr[0].rdata),
            "2001:db8::10"
        )

    def test_unsupported_query(self):

        response = self.query(
            "example.test", "MX"
        )

        self.assertEqual(
            response.header.rcode,
            RCODE.NOTIMP
        )

    @patch("src.scutum_dns.forward_query")
    def test_blocked_never_forwarded(self, mock):

        self.resolver.live = True

        self.query("blocked.test")

        mock.assert_not_called()

    @patch("src.scutum_dns.forward_query")
    def test_offline_never_forwarded(self, mock):

        response = self.query(
            "example.com"
        )

        self.assertEqual(
            response.header.rcode,
            RCODE.SERVFAIL
        )

        mock.assert_not_called()

    @patch("src.scutum_dns.forward_query")
    def test_upstream_failure(self, mock):

        self.resolver.live = True

        mock.side_effect = TimeoutError()

        response = self.query(
            "example.com"
        )

        self.assertEqual(
            response.header.rcode,
            RCODE.SERVFAIL
        )


if __name__ == "__main__":
    unittest.main()

