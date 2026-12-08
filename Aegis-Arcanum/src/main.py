import platform
import argparse
from datetime import datetime

from network import get_public_ip, get_gateway
from security import get_firewall_status
from monitor import monitor

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
            "--public-ip",
            action="store_true",
            help="Query an external public IP service"
    )
    parser.add_argument(
            "--watch",
            action="store_true",
            help="Activate Custos network monitoring")

    args = parser.parse_args()

    if args.watch:
        monitor()
        return

    print("=" * 48)
    print("          AEGIS ARCANUM")
    print("          v0.1 Observatorium")
    print("=" * 48)

    print(f"Timestamp: {datetime.now()}")
    print(f"System: {platform.system()}")
    print(f"Gateway: {get_gateway()}")
    print(f"Firewall: {get_firewall_status()}")

    if args.public_ip:
        print(f"Public IP: {get_public_ip()}")

    print("=" * 48)
    print("Mode: Read-Only network inspection")


if __name__ == "__main__":
    main()
