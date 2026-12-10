import json
import unittest

from vpn.self_host_preflight import assess, classify_wan


class SelfHostPreflightTests(unittest.TestCase):
    def baseline(self, **changes):
        args = dict(authorized=True, linux=True, architecture="x86_64",
                    distro="debian", version="12", systemd=True, wan="8.8.8.8")
        args.update(changes)
        return assess(**args)

    def test_public_candidate_is_never_live_or_catalog_eligible(self):
        result = self.baseline()
        self.assertEqual(result["status"], "LOCAL_PRECHECK_ONLY")
        for field in ("external_reachability_checked", "carrier_compatibility_checked",
                      "catalog_eligible", "rental_cost_confirmed"):
            self.assertFalse(result[field])
        self.assertNotIn("8.8.8.8", json.dumps(result))

    def test_non_public_addresses(self):
        for value in ("192.168.1.1", "10.0.0.1", "172.16.0.1", "127.0.0.1",
                      "169.254.1.1", "0.0.0.0", "224.1.1.1", "192.0.2.1",
                      "255.255.255.255", "::1", "fd00::1"):
            with self.subTest(value=value):
                self.assertEqual(classify_wan(value), "NON_PUBLIC")
                self.assertEqual(self.baseline(wan=value)["status"], "BLOCKED")

    def test_cgnat_ipv6_and_unknown_do_not_grant_direct_ipv4_readiness(self):
        for value, expected in (("100.64.0.1", "SHARED_CGNAT_RANGE"),
                                ("100.127.255.254", "SHARED_CGNAT_RANGE"),
                                ("2001:4860:4860::8888", "PUBLIC_IPV6_CANDIDATE"),
                                (None, "UNKNOWN"), ("not-an-ip", "INVALID"),
                                ("fe80::1%eth0", "INVALID")):
            with self.subTest(value=value):
                self.assertEqual(classify_wan(value), expected)
                self.assertEqual(self.baseline(wan=value)["status"], "BLOCKED")

    def test_platform_and_permission_gates(self):
        for changes in ({"authorized": False}, {"linux": False}, {"architecture": "aarch64"},
                        {"systemd": False}, {"distro": "debian", "version": "11"},
                        {"distro": "ubuntu", "version": "20.04"},
                        {"distro": "other"}, {"version": "bad"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.baseline(**changes)["status"], "BLOCKED")
        self.assertEqual(self.baseline(distro="ubuntu", version="22.04")["status"],
                         "LOCAL_PRECHECK_ONLY")
