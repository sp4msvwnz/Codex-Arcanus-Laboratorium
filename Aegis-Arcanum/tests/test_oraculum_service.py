
import unittest

from unittest.mock import patch

from src.oraculum_service import (
    ReputationService,
    ServiceError
)


class TestOraculumService(unittest.TestCase):

    def setUp(self):

        self.service = ReputationService()

        self.service.enable("fake-test-key")

    def test_disabled(self):

        service = ReputationService()

        with self.assertRaises(ServiceError) as error:

            service.lookup("example.com")

        self.assertEqual(
            error.exception.status, 503
        )

    @patch("src.oraculum_service.lookup_domain")
    def test_cache(self, mock_lookup):

        mock_lookup.return_value = {
            "domain": "example.com"
        }

        first = self.service.lookup("example.com")

        second = self.service.lookup("example.com")

        self.assertFalse(first["cached"])

        self.assertTrue(second["cached"])

        mock_lookup.assert_called_once()

    @patch("src.oraculum_service.lookup_domain")
    def test_rate_limit(self, mock_lookup):

        mock_lookup.return_value = {
            "domain": "example.com"
        }

        self.service.lookup("example.com")

        with self.assertRaises(ServiceError) as error:

            self.service.lookup("example.org")

        self.assertEqual(
            error.exception.status, 429
        )

        mock_lookup.assert_called_once()

    @patch("src.oraculum_service.lookup_domain")
    def test_private_domain(self, mock_lookup):

        with self.assertRaises(ServiceError) as error:

            self.service.lookup("router.local")

        self.assertEqual(
            error.exception.status, 400
        )

        mock_lookup.assert_not_called()

    @patch("src.oraculum_service.lookup_domain")
    def test_provider_failure(self, mock_lookup):

        mock_lookup.side_effect = RuntimeError(
            "API quota exceeded"
        )

        with self.assertRaises(ServiceError) as error:

            self.service.lookup("example.com")

        self.assertEqual(
            error.exception.status, 429
        )

        self.assertEqual(self.service.cache, {})


if __name__ == "__main__":
    unittest.main()

