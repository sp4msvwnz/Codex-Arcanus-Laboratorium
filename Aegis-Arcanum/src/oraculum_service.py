
import time
import threading

if __package__:
    from .oraculum import lookup_domain
    from .scutum import normalize_domain
else:
    from oraculum import lookup_domain
    from scutum import normalize_domain


CACHE_TTL = 300
CACHE_LIMIT = 128
REQUEST_INTERVAL = 20


class ServiceError(Exception):

    def __init__(self, status, message):

        super().__init__(message)

        self.status = status


class ReputationService:

    def __init__(self):

        self.api_key = None
        self.cache = {}
        self.last_request = None
        self.lock = threading.Lock()

    def enable(self, api_key):

        if not api_key.strip():
            raise ValueError("API key required")

        with self.lock:

            self.api_key = api_key
            self.cache.clear()

    def lookup(self, value):

        try:

            domain = normalize_domain(value)

        except ValueError:

            raise ServiceError(
                400, "Invalid domain"
            ) from None

        reserved = (
            "local",
            "localhost",
            "internal",
            "test",
            "invalid",
            "example",
            "onion",
            "home.arpa"
        )

        if any(
            domain == suffix
            or domain.endswith("." + suffix)
            for suffix in reserved
        ):

            raise ServiceError(
                400,
                "Private or reserved domain rejected"
            )

        if not self.lock.acquire(blocking=False):

            raise ServiceError(
                503, "Oraculum is busy"
            )

        try:

            if not self.api_key:

                raise ServiceError(
                    503,
                    "Live intelligence is disabled"
                )

            now = time.monotonic()

            cached = self.cache.get(domain)

            if cached is not None:

                timestamp, report = cached

                if now - timestamp < CACHE_TTL:

                    return {
                        **report,
                        "cached": True
                    }

                del self.cache[domain]

            if self.last_request is not None:

                elapsed = now - self.last_request

                if elapsed < REQUEST_INTERVAL:

                    remaining = int(
                        REQUEST_INTERVAL - elapsed
                    ) + 1

                    raise ServiceError(
                        429,
                        f"Retry in {remaining} seconds"
                    )

            self.last_request = now

            try:

                report = lookup_domain(
                    domain,
                    self.api_key
                )

            except RuntimeError as error:

                if str(error) == "API quota exceeded":

                    raise ServiceError(
                        429,
                        "VirusTotal quota exceeded"
                    ) from None

                raise ServiceError(
                    502,
                    "Threat intelligence unavailable"
                ) from None

            except (
                OSError,
                ValueError,
                TypeError,
                AttributeError,
                KeyError
            ):

                raise ServiceError(
                    502,
                    "Invalid intelligence response"
                ) from None

            if len(self.cache) >= CACHE_LIMIT:

                oldest = next(iter(self.cache))

                del self.cache[oldest]

            self.cache[domain] = (
                time.monotonic(),
                report
            )

            return {
                **report,
                "cached": False
            }

        finally:

            self.lock.release()

