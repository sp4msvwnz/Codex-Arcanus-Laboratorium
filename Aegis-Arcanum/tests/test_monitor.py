
import unittest

from src.monitor import detect_changes


class TestCustos(unittest.TestCase):

    def test_stable_network(self):
        previous = {"Gateway": "192.168.1.1"}
        current = {"Gateway": "192.168.1.1"}

        self.assertEqual(
            detect_changes(previous, current),
            []
        )

    def test_gateway_change(self):
        previous = {"Gateway": "192.168.1.1"}
        current = {"Gateway": "192.168.1.254"}

        self.assertEqual(
            detect_changes(previous, current),
            [
                (
                    "Gateway",
                    "192.168.1.1",
                    "192.168.1.254"
                )
            ]
        )

    def test_dns_change(self):
        previous = {"DNS": ("1.1.1.1",)}
        current = {"DNS": ("8.8.8.8",)}

        self.assertEqual(
            len(detect_changes(previous, current)),
            1
        )


if __name__ == "__main__":
    unittest.main()

