import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


def link_is_up(interface: str) -> bool:
    probe = subprocess.run(
        ["ip", "-j", "link", "show", "dev", interface], capture_output=True, text=True, timeout=5,
    )
    if probe.returncode != 0:
        return False
    try:
        links = json.loads(probe.stdout)
    except (ValueError, TypeError):
        return False
    return (isinstance(links, list) and len(links) == 1 and isinstance(links[0], dict)
            and links[0].get("ifname") == interface and isinstance(links[0].get("flags"), list)
            and "UP" in links[0]["flags"])


def build_report(interface: str, expected_port: int) -> dict:
    probe = subprocess.run(
        ["wg", "show", interface, "listen-port"], capture_output=True, text=True, timeout=5,
    )
    ready = (probe.returncode == 0 and probe.stdout.strip() == str(expected_port)
             and link_is_up(interface)
             and Path("/proc/sys/net/ipv4/ip_forward").read_text(encoding="ascii").strip() == "1")
    capacity = os.cpu_count() or 1
    load = min(100, max(0, round(os.getloadavg()[0] * 100 / capacity)))
    return {"observed_at": int(time.time()), "ready": ready, "load_percent": load}


def send_report(origin: str, node: str, token: str, report: dict) -> None:
    uri = urlsplit(origin)
    if uri.scheme != "https" or not uri.hostname or uri.username is not None or uri.query or uri.fragment:
        raise ValueError("Use the configured HTTPS Backend URL without credentials or a query")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", node):
        raise ValueError("Invalid VPN node ID")
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("Invalid VPN health token")
    data = json.dumps(report).encode()
    request = urllib.request.Request(
        origin.rstrip("/") + f"/v1/vpn/health/{node}",
        data=data, headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(request, timeout=10) as response:
        if response.status != 200:
            raise RuntimeError("VPN health report was not accepted")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main() -> None:
    interface = os.getenv("ARIVPN_INTERFACE", "ari0")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface):
        raise ValueError("Invalid WireGuard interface name")
    port = int(os.getenv("ARIVPN_PORT", "51820"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid WireGuard listen port")
    try:
        report = build_report(interface, port)
    except (OSError, subprocess.TimeoutExpired):
        report = {"observed_at": int(time.time()), "ready": False, "load_percent": 0}
    send_report(os.environ["ARIGRAM_BACKEND_URL"], os.environ["ARIVPN_NODE_ID"], os.environ["ARIVPN_HEALTH_TOKEN"], report)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, RuntimeError) as error:
        raise SystemExit(f"AriVPN health report failed: {error.__class__.__name__}") from None
