import base64
import ipaddress
import json
import sys


def valid_public_key(value: str) -> bool:
    try:
        key = base64.b64decode(value, validate=True)
        return len(key) == 32 and any(key) and base64.b64encode(key).decode("ascii") == value
    except (ValueError, TypeError):
        return False


def validate(config: dict):
    address = ipaddress.IPv4Interface(config["address"])
    private_pools = [ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if not any(address.network.subnet_of(pool) for pool in private_pools):
        raise ValueError("The tunnel subnet must be private")
    reserved = {address.network.network_address, address.network.broadcast_address}
    if not 16 <= address.network.prefixlen <= 30 or address.ip in reserved:
        raise ValueError("Choose a usable tunnel address with a /16 to /30 prefix")
    port = config["port"]
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("Choose a valid unprivileged UDP port")
    addresses = reserved | {address.ip}
    keys = set()
    for peer in config["peers"]:
        ip = ipaddress.IPv4Address(peer["address"])
        key = peer["public_key"]
        if ip not in address.network or ip in addresses:
            raise ValueError("Peer addresses must be distinct usable addresses in the tunnel subnet")
        if not valid_public_key(key) or key in keys:
            raise ValueError("Peer keys must be distinct canonical WireGuard public keys")
        addresses.add(ip)
        keys.add(key)


if __name__ == "__main__":
    try:
        validate(json.load(sys.stdin))
    except (ValueError, TypeError, KeyError) as error:
        raise SystemExit(f"Invalid AriVPN configuration: {error}") from None
