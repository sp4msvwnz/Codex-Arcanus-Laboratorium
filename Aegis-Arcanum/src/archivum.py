
import json
import subprocess
import ipaddress
import sys

from pathlib import Path
from oculus import get_connections


ROOT = Path(__file__).resolve().parent.parent

JAVA_BUILD = ROOT / "build" / "java"


def analyze_connections(connections):
    """Send native connection records to Java."""

    compiled = JAVA_BUILD / "SecurityAnalyzer.class"

    if not compiled.is_file():
        raise FileNotFoundError(
            "Archivum has not been compiled."
        )

    records = []

    for connection in connections:

        raw_address = connection["local_address"]

        address = ipaddress.ip_address(
            raw_address.split("%", 1)[0]
        )

        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped is not None:
                address = address.ipv4_mapped

        records.append(
            "\t".join([
                str(int(connection["pid"])),
                str(address),
                str(int(connection["local_port"])),
                connection["state"]
            ])
        )

    payload = "\n".join(records)

    result = subprocess.run(
        [
            "java",
            "-cp",
            str(JAVA_BUILD),
            "SecurityAnalyzer"
        ],
        input=payload,
        capture_output=True,
        text=True,
        timeout=10,
        check=True
    )

    return json.loads(result.stdout)


def get_security_report():
    """Analyze current-user native TCP connections."""

    connections = get_connections()

    return analyze_connections(connections)


def main():

    print("=" * 48)
    print("       AEGIS ARCANUM")
    print("       ARCHIVUM - SECURITY INTELLIGENCE")
    print("=" * 48)

    try:

        report = get_security_report()

        print(json.dumps(report, indent=4))

    except (OSError,
            subprocess.SubprocessError,
            ValueError,
            KeyError) as error:

        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

