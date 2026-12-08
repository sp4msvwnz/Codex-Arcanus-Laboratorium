import subprocess
import os
import platform



FIREWALL_PATH = ("/usr/libexec/ApplicationFirewall/socketfilterfw")


def get_firewall_status():
    
    if platform.system() != "Darwin":
        return "Unsupported operating system"
    if not os.path.isfile(FIREWALL_PATH): return "Firewall executable not found"

    if not os.access(FIREWALL_PATH, os.X_OK): return "Firewall executable not accessible"

    try:
        result = subprocess.run(
                [ FIREWALL_PATH, "--getglobalstate"],
                capture_output=True,
                text=True,
                timeout=5
        )
        if result.returncode !=0:
            return (result.stderr.strip()
                    or "Firewall status unavailable")
            return (result.stdout.strip() or "Firewall status unknown")
    except subprocess.TimeoutExpired:
        return "Firewall request time out"

    except OSError as error:
        return f"System error: {error}"
