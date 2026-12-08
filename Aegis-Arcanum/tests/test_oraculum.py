
import unittest

from src.oraculum import classify, demo_report


class TestOraculum(unittest.TestCase):

    def test_malicious(self):

        stats = {
            "malicious": 5,
            "suspicious": 1,
            "harmless": 60,
            "undetected": 20
        }

        self.assertEqual(
            classify(stats),
            "MALICIOUS_REPORTED"
        )

    def test_suspicious(self):

        stats = {
            "malicious": 0,
            "suspicious": 2,
            "harmless": 60,
            "undetected": 20
        }

        self.assertEqual(
            classify(stats),
            "SUSPICIOUS_REPORTED"
        )

    def test_no_flags(self):

        stats = {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 60,
            "undetected": 20
        }

        self.assertEqual(
            classify(stats),
            "NO_FLAGS_REPORTED"
        )

    def test_unknown(self):

        stats = {
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0
        }

        self.assertEqual(
            classify(stats),
            "UNKNOWN"
        )

    def test_invalid_statistics(self):

        with self.assertRaises(ValueError):
            classify({"malicious": -1})

    def test_demo(self):

        report = demo_report("example.test")

        self.assertEqual(
            report["source"],
            "SIMULATED DATA"
        )


if __name__ == "__main__":
    unittest.main()

