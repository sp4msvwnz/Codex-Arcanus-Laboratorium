
import ssl
import unittest

from unittest.mock import patch

from dnslib import DNSRecord, QTYPE

from src.silentium import (
    create_tls_context,
    resolve,
    exchange
)


class TestSilentium(unittest.TestCase):

    def test_tls_verification(self):

        context = create_tls_context()

        self.assertTrue(
            context.check_hostname
        )

        self.assertEqual(
            context.verify_mode,
            ssl.CERT_REQUIRED
        )

        self.assertGreaterEqual(
            context.minimum_version,
            ssl.TLSVersion.TLSv1_2
        )

    @patch("src.silentium.exchange")
    def test_valid_response(self, mock):

        mock.side_effect = (
            lambda query: query.reply()
        )

        response = resolve(
            "example.com", QTYPE.A
        )

        self.assertEqual(
            response.header.qr, 1
        )

        mock.assert_called_once()

    @patch("src.silentium.exchange")
    def test_mismatched_id(self, mock):

        def invalid_response(query):

            reply = query.reply()

            reply.header.id = 1

            return reply

        mock.side_effect = invalid_response

        with self.assertRaises(ValueError):

            resolve("example.com", QTYPE.A)

    @patch("src.silentium.exchange")
    def test_wrong_question(self, mock):

        wrong = DNSRecord.question(
            "example.org"
        ).reply()

        wrong.header.id = 0

        mock.return_value = wrong

        with self.assertRaises(ValueError):

            resolve("example.com", QTYPE.A)

    @patch("src.silentium.exchange")
    def test_transport_failure(self, mock):

        mock.side_effect = OSError(
            "Connection unavailable"
        )

        with self.assertRaises(OSError):

            resolve("example.com", QTYPE.A)

        mock.assert_called_once()

    @patch("src.silentium.http.client.HTTPSConnection")
    def test_http_error(self, mock):

        connection = mock.return_value

        connection.getresponse.return_value.status = 503

        with self.assertRaises(OSError):

            exchange(
                DNSRecord.question("example.com")
            )

        connection.close.assert_called_once()

    @patch("src.silentium.http.client.HTTPSConnection")
    def test_wrong_content_type(self, mock):

        connection = mock.return_value

        response = connection.getresponse.return_value

        response.status = 200

        response.getheader.return_value = "text/html"

        with self.assertRaises(ValueError):

            exchange(
                DNSRecord.question("example.com")
            )

        connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()

