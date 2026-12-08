
import argparse
import getpass
import json
import sys

from urllib.request import (
    Request,
    build_opener,
    HTTPRedirectHandler
)

from urllib.error import HTTPError, URLError

if __package__:
    from .scutum import normalize_domain
else:
    from scutum import normalize_domain

API_URL = "https://www.virustotal.com/api/v3/domains/"

TIMEOUT = 10

CATEGORIES = (
    "malicious",
    "suspicious",
    "harmless",
    "undetected"
)


class NoRedirect(HTTPRedirectHandler):

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def classify(stats):
    """Interpret reputation statistics."""

    for category in CATEGORIES:

        value = stats.get(category)

        if type(value) is not int or value < 0:
            raise ValueError("Invalid reputation statistics")

    if stats["malicious"] > 0:
        return "MALICIOUS_REPORTED"

    if stats["suspicious"] > 0:
        return "SUSPICIOUS_REPORTED"

    if sum(stats[key] for key in CATEGORIES) == 0:
        return "UNKNOWN"

    return "NO_FLAGS_REPORTED"


def parse_report(domain, payload):

    attributes = payload["data"]["attributes"]

    stats = attributes["last_analysis_stats"]

    classification = classify(stats)

    return {
        "module": "Oraculum",
        "source": "VirusTotal",
        "domain": domain,
        "classification": classification,
        "malicious": stats["malicious"],
        "suspicious": stats["suspicious"],
        "harmless": stats["harmless"],
        "undetected": stats["undetected"],
        "last_analysis_date": attributes.get(
            "last_analysis_date"
        )
    }


def lookup_domain(value, api_key):
    """Retrieve external domain intelligence."""

    domain = normalize_domain(value)

    if not api_key.strip():
        raise ValueError("API key required")

    request = Request(
        API_URL + domain,
        headers={
            "x-apikey": api_key,
            "Accept": "application/json"
        },
        method="GET"
    )

    opener = build_opener(NoRedirect())

    try:

        with opener.open(
            request, timeout=TIMEOUT
        ) as response:

            payload = json.load(response)

    except HTTPError as error:

        messages = {
            401: "Invalid API credentials",
            403: "API access forbidden",
            404: "Domain report unavailable",
            429: "API quota exceeded"
        }

        raise RuntimeError(
            messages.get(
                error.code,
                f"API error: HTTP {error.code}"
            )
        ) from None

    except (URLError, TimeoutError):

        raise RuntimeError(
            "Threat intelligence service unavailable"
        ) from None

    return parse_report(domain, payload)


def demo_report(domain):
    """Generate fictional intelligence for testing."""

    stats = {
        "malicious": 3,
        "suspicious": 2,
        "harmless": 60,
        "undetected": 25
    }

    return {
        "module": "Oraculum",
        "source": "SIMULATED DATA",
        "domain": domain,
        "classification": classify(stats),
        **stats,
        "last_analysis_date": None
    }


def main():

    parser = argparse.ArgumentParser(
        description="Oraculum threat intelligence"
    )

    parser.add_argument("domain")

    parser.add_argument(
        "--live",
        action="store_true",
        help="Authorize an external VirusTotal lookup"
    )

    args = parser.parse_args()

    try:

        domain = normalize_domain(args.domain)

        if args.live:

            if not sys.stdin.isatty():
                raise ValueError(
                    "Interactive terminal required"
                )

            print(
                f"[NOTICE] Sending {domain} "
                "to VirusTotal.",
                file=sys.stderr
            )

            api_key = getpass.getpass(
                "VirusTotal API key: "
            )

            report = lookup_domain(domain, api_key)

        else:

            report = demo_report(domain)

        print(json.dumps(report, indent=4))

    except (
        RuntimeError,
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError
    ) as error:

        print(
            f"[ERROR] {error}",
            file=sys.stderr
        )

        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

