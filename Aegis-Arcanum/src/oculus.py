import json
import subprocess

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

BUILD = ROOT / "build"

def get_interfaces():
    """Retrieve Structured data from native Oculus."""

    executable = BUILD / "oculus"

    if not executable.is_file():
        raise FileNotFoundError(
                "Oculus executable missing. Run make."
        )

    result = subprocess.run(
            [str(executable), "--json"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True
    )

    data = json.loads(result.stdout)

    return data["interfaces"]

def get_traffic(interface="en0"):
    """Retrieve native network traffic telemetry."""

    executable = BUILD / "traffic"

    if not executable.is_file():
        raise FileNotFoundError(
            "Traffic executable missing. Run make."
        )

    result = subprocess.run(
        [
            str(executable),
            "--json",
            interface
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=True
    )

    return json.loads(result.stdout)

def get_connections():
    """Retrieve native TCP connection information."""

    executable = BUILD / "connections"

    if not executable.is_file():
        raise FileNotFoundError(
            "Connections executable missing. Run make."
        )

    result = subprocess.run(
        [str(executable), "--json"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True
    )

    data = json.loads(result.stdout)

    return data["connections"]

def get_snapshot(interface="en0"):
    """Combine native Oculus network information."""

    return {
        "module": "Oculus",
        "interfaces": get_interfaces(),
        "traffic": get_traffic(interface),
        "connections": get_connections()
    }

def main():

    print("=" * 48)
    print("          AEGIS ARCANUM")
    print("          OCULUS - PYTHON BRIDGE")
    print("=" * 48)

    try:
        interfaces = get_interfaces()

        for interface in interfaces:
            print(
                    f"{interface['name']:12} "
                    f"{interface['protocol']:8} "
                    f"{interface['status']:8} "
                    f"{interface['address']}"
            )

        print("\n[OK] Native Communication Successful.")
        print(f"Interface records: {len(interfaces)}")

    except (OSError,
            subprocess.SubprocessError,
            ValueError,
            KeyError) as error:
        print(f"[ERROR] {error}")
        return 1
    return 0



if __name__ == "__main__":
    raise SystemExit(main())


