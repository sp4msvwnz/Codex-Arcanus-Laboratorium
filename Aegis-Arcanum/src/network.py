import json
import subprocess
import urllib.request


def get_public_ip(): 
        """Retrieve the public-facing IP using IPify."""

        try:
            url = "https://api64.ipify.org?format=json"

            with urllib.request.urlopen(url, timeout=5) as response:
                data = json.load(response)
                return data["ip"]

        except Exception:
            return "Unavailable"

def get_gateway():
    """Retrieve the system's default network gateway."""

    result = subprocess.run(
            ["route", "-n", "get", "default"],
            capture_output=True,
            text=True
            )

    for line in result.stdout.splitlines():
        if "gateway:" in line:
            return line.split()[-1]

    return "Unavailable"
