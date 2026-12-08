
import unittest

from src.scutum import (
    evaluate_domain,
    normalize_domain
)


class TestScutum(unittest.TestCase):

    rules = ("blocked.test",)

    def test_exact_match(self):

        result = evaluate_domain(
            "blocked.test", self.rules
        )

        self.assertEqual(
            result["decision"], "WOULD_BLOCK"
        )

    def test_subdomain(self):

        result = evaluate_domain(
            "api.blocked.test", self.rules
        )

        self.assertEqual(
            result["matched_rule"], "blocked.test"
        )

    def test_unmatched(self):

        result = evaluate_domain(
            "example.test", self.rules
        )

        self.assertEqual(
            result["decision"], "WOULD_ALLOW"
        )

    def test_suffix_boundary(self):

        for domain in (
            "notblocked.test",
            "blocked.test.example.test"
        ):

            with self.subTest(domain=domain):

                self.assertEqual(
                    evaluate_domain(
                        domain, self.rules
                    )["decision"],
                    "WOULD_ALLOW"
                )

    def test_normalization(self):

        self.assertEqual(
            normalize_domain("BLOCKED.Test."),
            "blocked.test"
        )

    def test_invalid_input(self):

        for domain in (
            "https://blocked.test",
            "bad..test",
            "127.0.0.1"
        ):

            with self.subTest(domain=domain):

                with self.assertRaises(ValueError):

                    evaluate_domain(
                        domain, self.rules
                    )


if __name__ == "__main__":
    unittest.main()

