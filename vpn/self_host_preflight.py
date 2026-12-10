"""Read-only self-host planning preflight. Never makes network requests or changes services."""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import platform
import sys


def classify_wan(value: str | None) -> str:
    if not value:
        return "UNKNOWN"
    if "%" in value:
        return "INVALID"
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return "INVALID"
    if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
        return "SHARED_CGNAT_RANGE"
    if (address.is_multicast or address.is_loopback or address.is_link_local
            or address.is_unspecified or address.is_reserved):
        return "NON_PUBLIC"
    if not address.is_global:
        return "NON_PUBLIC"
    return "PUBLIC_IPV4_CANDIDATE" if address.version == 4 else "PUBLIC_IPV6_CANDIDATE"


def assess(*, authorized: bool, linux: bool, architecture: str, distro: str,
           version: str, systemd: bool, wan: str | None) -> dict:
    try:
        parts = version.split(".")
        release = tuple(int(part) for part in parts[:2])
        if len(release) == 1:
            release += (0,)
    except (ValueError, AttributeError):
        release = ()
    supported = linux and architecture.lower() in {"x86_64", "amd64"} and systemd and (
        (distro == "debian" and release >= (12, 0))
        or (distro == "ubuntu" and release >= (22, 4))
    )
    wan_kind = classify_wan(wan)
    issues = []
    if not authorized:
        issues.append("HOST_AUTHORIZATION_REQUIRED")
    if not supported:
        issues.append("PLATFORM_NOT_SUPPORTED_BY_CURRENT_ROLE")
    if wan_kind != "PUBLIC_IPV4_CANDIDATE":
        issues.append("DIRECT_PUBLIC_IPV4_NOT_CONFIRMED")
    return {
        "status": "BLOCKED" if issues else "LOCAL_PRECHECK_ONLY",
        "authorized_declared": authorized,
        "platform_supported": supported,
        "wan_address_class": wan_kind,
        "issues": issues,
        "external_reachability_checked": False,
        "carrier_compatibility_checked": False,
        "catalog_eligible": False,
        "rental_cost_confirmed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-host", action="store_true",
                        help="Declare you have permission to operate this machine as a VPN server")
    parser.add_argument("--wan-ip", help="Router or host WAN address, manually supplied; never echoed")
    args = parser.parse_args()
    try:
        os_release = platform.freedesktop_os_release()
    except OSError:
        os_release = {}
    report = assess(authorized=args.authorized_host, linux=platform.system() == "Linux",
                    architecture=platform.machine(), distro=os_release.get("ID", ""),
                    version=os_release.get("VERSION_ID", ""),
                    systemd=Path("/run/systemd/system").is_dir(), wan=args.wan_ip)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "LOCAL_PRECHECK_ONLY" else 1


if __name__ == "__main__":
    sys.exit(main())
