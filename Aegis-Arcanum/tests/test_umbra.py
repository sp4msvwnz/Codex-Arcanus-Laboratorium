
import unittest

from unittest.mock import patch

from src.umbra import (
    classify_interface,
    parse_macos_route,
    get_public_ip,
    get_vpn_report
)


class TestUmbra(unittest.TestCase):

    def test_physical_interface(self):

        self.assertEqual(
            classify_interface("en0"),
            "NON_TUNNEL_INTERFACE"
        )

    def test_macos_tunnel(self):

        self.assertEqual(
            classify_interface("utun4"),
            "TUNNEL_CANDIDATE"
        )

    def test_wireguard_interface(self):

        self.assertEqual(
            classify_interface("wg0"),
            "TUNNEL_CANDIDATE"
        )

    def test_unknown_interface(self):

        self.assertEqual(
            classify_interface(None),
            "UNKNOWN"
        )

    def test_parse_route(self):

        output = """
        route to: 1.1.1.1
        destination: default
        gateway: 192.168.1.1
        interface: utun4
        """

        self.assertEqual(
            parse_macos_route(output),
            "utun4"
        )

    @patch("src.umbra.run_command")
    def test_public_ipv4(self, mock):

        mock.return_value = "203.0.113.10"

        self.assertEqual(
            get_public_ip(4),
            "203.0.113.10"
        )

    @patch("src.umbra.run_command")
    def test_wrong_ip_version(self, mock):

        mock.return_value = "2001:db8::1"

        self.assertIsNone(
            get_public_ip(4)
        )

    @patch("src.umbra.run_command")
    def test_invalid_ip(self, mock):

        mock.return_value = "invalid response"

        self.assertIsNone(
            get_public_ip(4)
        )

    @patch("src.umbra.inspect_route")
    @patch("src.umbra.get_public_ip")
    def test_no_automatic_external_lookup(
        self, mock_ip, mock_route
    ):

        mock_route.return_value = {
            "interface": "en0",
            "classification": "NON_TUNNEL_INTERFACE"
        }

        report = get_vpn_report()

        mock_ip.assert_not_called()

        self.assertFalse(
            report["vpn_verified"]
        )


if __name__ == "__main__":
    unittest.main()

