
import argparse
import ipaddress
import json
import re

from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "policies" / "domains.json"

LABEL = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


def normalize_domain(value):
    """Validate and normalize a domain name."""

    if not isinstance(value, str):
        raise ValueError("Domain must be a string")

    domain = value.strip().lower().removesuffix(".")

    labels = domain.split(".")

    if (
        len(domain) > 253
        or len(labels) < 2
        or not all(
            LABEL.fullmatch(label)
            for label in labels
        )
    ):
        raise ValueError(
            f"Invalid ASCII domain: {value!r}"
        )

    try:
        ipaddress.ip_address(domain)

    except ValueError:
        return domain

    raise ValueError("IP addresses are not supported")


def load_policy(path=POLICY):
    """Load and validate the security policy."""

    data = json.loads(
        path.read_text(encoding="utf-8")
    )

    if (
        not isinstance(data, dict)
        or set(data) != {"blocked_domains"}
        or not isinstance(data["blocked_domains"], list)
    ):
        raise ValueError("Invalid domain policy")

    return tuple(sorted(
        {
            normalize_domain(domain)
            for domain in data["blocked_domains"]
        },
        key=lambda domain: (-len(domain), domain)
    ))


def evaluate_domain(value, blocked_domains):
    """Evaluate a domain without contacting it."""

    domain = normalize_domain(value)

    for rule in blocked_domains:

        if (
            domain == rule
            or domain.endswith("." + rule)
        ):
            return {
                "domain": domain,
                "decision": "WOULD_BLOCK",
                "matched_rule": rule,
                "mode": "simulation"
            }

    return {
        "domain": domain,
        "decision": "WOULD_ALLOW",
        "matched_rule": None,
        "mode": "simulation"
    }


def main():

    parser = argparse.ArgumentParser(
        description="Scutum policy simulator"
    )

    parser.add_argument("domains", nargs="+")

    args = parser.parse_args()

    try:

        rules = load_policy()

        results = [
            evaluate_domain(domain, rules)
            for domain in args.domains
        ]

    except (OSError, ValueError) as error:

        parser.error(str(error))

    print(json.dumps(results, indent=4))


if __name__ == "__main__":
    main()

