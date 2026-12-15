# AriVPN 0.2.0 — initial own fleet

Target locations: Frankfurt (DE), Amsterdam (NL), Helsinki (FI), Paris (FR), Stockholm (SE), Skopje (MK), New York (US). The cities are planning labels, not confirmed host locations. Deploy Frankfurt first, then an independent reserve; no claim that any node is live.

The new operator tool prepares one to seven explicitly authorized real hosts. It generates unique enrollment credentials for each and a private Ansible inventory/catalog, with no network calls, no deployment, no subscription token and no provider purchase. DNS aliases may still point to the same physical host: verify independence and actual country separately.

Prepare a 0700 operator directory and a 0600 input JSON with fields:
- backend_origin: actual HTTPS control-plane origin
- nodes: array of objects with country, host, ssh_host, server_name, target, tier (FREE or PREMIUM). Supply actual addresses and verified REALITY target; no private SSH keys in this file.

Run from repository root:

```sh
python -m vpn.xray.prepare_fleet --authorized-hosts --input /private/fleet-input.json --output /private/fleet
python -m unittest discover -s vpn/xray/tests -p test_prepare_fleet.py -v
```

The example paths must be replaced with actual private paths. Do not copy the resulting directory into Git. Review catalog.json and merge only public entries into existing Backend configuration without overwriting existing entries or changing the credential key. Do not replace a running enrollment. Inspect inventory and follow [deployment](../vpn/xray/DEPLOYMENT.md), including authorization, firewall and budget review. The tool does not verify physical location, DNS or ownership. Once a real node acknowledges its lease, create a private link in the authenticated cabinet and perform [acceptance](ARIVPN_FIRST_NODE_ACCEPTANCE.md). Never issue fabricated live URLs or reuse external provider credentials.
