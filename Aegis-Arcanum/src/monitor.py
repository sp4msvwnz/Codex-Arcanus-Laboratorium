import subprocess
import time
import re
import sys

from datetime import datetime

SCAN_INTERVAL = 5

def run_command(command):
    """Safely execute a read-only  system command."""

    try:
        result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=5,
                check=True 
        )
        
        return result.stdout

    except (OSError, subprocess.SubprocessError): return None


def get_route():
    """Inspect the default gateway and interface."""

    output = run_command(
            ["/sbin/route", "-n", "get", "default"]
    )
    if output is None:
        return None, None

    gateway = re.search(
            r"^\s*gateway:/s*(/S+)",
            output,
            re.MULTILINE
    )

    interface = re.search(
            r"^\s*interface:\s*(S+)",
            output,
            re.MULTILINE
    )

    return (
            gateway.group(1) if gateway else None,
            interface.group(1) if interface else None
    )

def get_dns_servers():
    """Retrieve configred DNS server addresses."""

    output = run_command(
            ["/usr/sbin/scutil", "--dns"]
    )

    if output is None:
        return None

    servers = re.findall(
            r"^\s*nameserver\[\d+\]\s*:(\S+)",
            output,
            re.MULTILINE
    )

    return tuple(sorted(set(servers)))


def capture_snapshot():
    """Capture the current network configuration."""

    gateway, interface = get_route()

    return {
            "Gateway": gateway,
            "Interface": interface,
            "DNS": get_dns_servers()
            }

def detect_changes(previous, current):
    """Compare two network snapshots."""

    changes = []

    for field in current:
        if previous[field] != current[field]:
            changes.append((field, previous[field], current[field])
            )
    return changes

def timestamp():
    return datetime.now().strftime("%H:%M:%S")


def monitor(interval=SCAN_INTERVAL):
    """START the continous monitoring engine."""

    if sys.platform != "darwin":
        print("[ERROR] Custos currently requires macOS.")
        return
    
    print("=" * 48)
    print("           AEGIS ARCANUM")
    print("           v0.2 CUSTOS")
    print("=" * 48)
    print(f"Scan interval: {interval} seconds")
    print("Mode: Read-Only monitoring")
    print("Press CTRL+C to terminate. \n")

    previous = capture_snapshot()

    print("[BASELINE] Initial network configuration")

    for field, value in previous.items():
        print(f" {field}: {value}")

    print()

    try:
        while True:
             time.sleep(interval)

             current = capture_snapshot()
             changes = detect_changes(previous, current)

             if changes:
                for field, old, new in changes:
                     print(
                        f"[{timestamp()}] [CHANGE] {field}")
                     print(f"   Previous: {old}")
                     print(f"   Current: {new}")

             elif any(v is None for v in current.values()):
                print(
                    f"[{timestamp()}] [UNKNOWN] "
                    "Incomplete network information"
                 )
             else:
                print(
                    f"[{timestamp()}] [STABLE] "
                    "No monitored changes detected"
                 )

             previous = current
    
    except KeyboardInterrupt:
        print("\n[EXIT] Custos monitoring terminated.")


if __name__ == "__main__":
    monitor()
                


