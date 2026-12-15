# First own AriVPN node: subscription acceptance

No new rental, server deployment or production database changes are part of this source commit.

1. Select an explicitly authorized Linux amd64 host (existing VPS or dedicated Linux machine); run the read-only self-host preflight. Confirm public reachability and permission to operate the service.
2. Follow [node deployment](../vpn/xray/DEPLOYMENT.md), preserving the existing Backend database and encryption key. Create a fresh private enrollment; register only the public catalog entry.
3. After successful deployment and current node ACK, open the authenticated AriGram cabinet, create an Android/Windows test profile, and issue its personal subscription. Keep the link private.
4. On an authorized Linux test workstation, fetch the manifest with the new tool:
   
   ```sh
   mkdir -m 700 "$HOME/arivpn-acceptance"
   python -m vpn.xray.check_subscription --output "$HOME/arivpn-acceptance/manifest.json"
   ```

   Enter the link at the hidden interactive prompt. No link in shell history or command arguments. The tool requests version 1 JSON via normal HTTPS, refuses redirects, checks bounded response, expiry, all profile entries and duplicate IDs, then creates a new 0600 file in a 0700 directory. It does not overwrite existing files. Its output contains only status, expiry and count, not credentials. A 503 is not a successful subscription.
5. Use the existing [probe](../vpn/xray/PROBE.md) with that private manifest and an authorized HTTPS target. A validated manifest is not a tunnel test.
6. Import the same personal link on Android and Windows; test connect, traffic, DNS, network transition, disconnect, link rotation and device revoke. Verify expiry and that revoked access cannot reconnect. Remove test files securely after use.

## Source regression commands

```sh
python -m unittest discover -s vpn/xray/tests -p 'test_check_subscription.py' -v
python -m unittest discover -s tests -p 'test_vpn_access.py' -v
```

Tests in the new module use local fixtures and mocked HTTP; they do not prove live TLS, external server reachability or device acceptance. The real tool uses system certificate validation. Do not copy external VPN subscriptions, user tokens or private node keys into Git.
