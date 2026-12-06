import base64
import unittest

from validate_config import validate


class NodeConfigTests(unittest.TestCase):
    def config(self):
        return {
            "address": "10.117.0.1/24",
            "port": 51820,
            "peers": [{
                "address": "10.117.0.2",
                "public_key": base64.b64encode(bytes(range(32))).decode("ascii"),
            }],
        }

    def test_valid(self):
        validate(self.config())

    def test_bad_node_address_and_port(self):
        for config in (
            self.config() | {"address": "10.117.0.0/24"},
            self.config() | {"address": "198.51.100.1/24"},
            self.config() | {"address": "2001:db8::1/64"},
            self.config() | {"port": "51820"},
        ):
            with self.assertRaises(ValueError):
                validate(config)

    def test_duplicate_peer_and_invalid_key(self):
        config = self.config()
        config["peers"].append(config["peers"][0])
        with self.assertRaises(ValueError):
            validate(config)
        config = self.config()
        config["peers"][0]["public_key"] = "this is not a WireGuard key"
        with self.assertRaises(ValueError):
            validate(config)

    def test_peer_addresses(self):
        for address in ("10.117.0.0", "10.117.0.1", "10.117.0.255", "10.118.0.2"):
            config = self.config()
            config["peers"][0]["address"] = address
            with self.assertRaises(ValueError):
                validate(config)


if __name__ == "__main__":
    unittest.main()
