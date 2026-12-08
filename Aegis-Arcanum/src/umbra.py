
import argparse
import ipaddress
import json
import platform
import re
import shutil
import subprocess


TIMEOUT = 10

DESTINATIONS = {
    4: "1.1.1.1",
    6: "2606:4700:4700::1111"
}

IP_SERVICES = {
    4: "https://api.ipify.org",
    6: "https://api6.ipify.org"
}


def run_command(command):

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=True
    )

    return result.stdout.strip()


def wireguard_available():

    return {
        "wg": shutil.which("wg") is not None,
        "wg_quick": shutil.which("wg-quick") is not None
    }


def classify_interface(interface):

    if not interface:

        return "UNKNOWN"

    if re.fullmatch(
        r"(utun|tun|tap|wg)\d+",
        interface
    ):

        return "TUNNEL_CANDIDATE"

    return "NON_TUNNEL_INTERFACE"


def parse_macos_route(output):

    for line in output.splitlines():

        key, separator, value = line.partition(":")

        if separator and key.strip() == "interface":

            return value.strip() or None

    return None


def inspect_route(version):

    destination = DESTINATIONS[version]

    system = platform.system()

    interface = None

    try:

        if system == "Darwin":

            command = [
                "/sbin/route",
                "-n",
                "get"
            ]

            if version == 6:

                command.append("-inet6")

            command.append(destination)

            output = run_command(command)

            interface = parse_macos_route(output)

        elif system == "Linux":

            output = run_command([
                "ip",
                "-j",
                f"-{version}",
                "route",
                "get",
                destination
            ])

            routes = json.loads(output)

            if routes:

                interface = routes[0].get("dev")

        else:

            return {
                "interface": None,
                "classification": "UNSUPPORTED_OS"
            }

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError
    ):

        return {
            "interface": None,
            "classification": "UNAVAILABLE"
        }

    return {
        "interface": interface,
        "classification": classify_interface(
            interface
        )
    }


def get_public_ip(version):

    """Perform an explicitly authorized IP lookup."""

    try:

        output = run_command([
            "curl",
            "--disable",
            f"-{version}",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time", "8",
            "--proto", "=https",
            IP_SERVICES[version]
        ])

        address = ipaddress.ip_address(output)

        if address.version != version:

            raise ValueError("Unexpected IP version")

        return str(address)

    except (
        OSError,
        subprocess.SubprocessError,
        ValueError
    ):

        return None


def get_vpn_report(check_public_ip=False):

    report = {
        "module": "Umbra",
        "platform": platform.system(),
        "wireguard": wireguard_available(),
        "routes": {
            "ipv4": inspect_route(4),
            "ipv6": inspect_route(6)
        },
        "public_ip_check": check_public_ip,
        "public_ip": {
            "ipv4": None,
            "ipv6": None
        },
        "mode": "read-only",
        "vpn_verified": False,
        "kill_switch": "NOT_IMPLEMENTED"
    }

    if check_public_ip:

        report["public_ip"]["ipv4"] = (
            get_public_ip(4)
        )

        report["public_ip"]["ipv6"] = (
            get_public_ip(6)
        )

    return report


def main():

    parser = argparse.ArgumentParser(
        description="Umbra VPN diagnostics"
    )

    parser.add_argument(
        "--public-ip",
        action="store_true",
        help="Authorize external public IP checks"
    )

    args = parser.parse_args()

    report = get_vpn_report(
        check_public_ip=args.public_ip
    )

    print(json.dumps(report, indent=4))


if __name__ == "__main__":
    main()

