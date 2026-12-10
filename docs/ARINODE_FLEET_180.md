# AriNode: 180-node target fleet (planning only)

This is the next infrastructure stage of AriVPN, not a deployed service. See `vpn/fleet-plan-180.json` for the deterministic, non-deployable planning slots. The 180 independent owned/managed virtual or dedicated hosts are not 180 protocol aliases, and there are no live addresses or secrets in this plan. No external VPN subscription, peer credentials, or third-party configuration is used. Target geography is conditional on availability, provider permission, and applicable law.

## Design

- 120 Europe, 24 Russia/CIS, 22 North America, 14 Asia; 22 countries/territories. 18 of the 180 slots are planned high-capacity candidates (Ultra); the label is not a measured performance result.
- Roll out 1 -> 2 -> 8 -> 30 -> 80 -> 180 independent nodes, gated on explicit purchase approval, capacity measurements and the previous stage's acceptance. First two target cities are Frankfurt and Helsinki; choose distinct actual providers/failure domains after quotes. Stage targets are not an order. The existing pilot budget remains RUB 5,000/month including overhead; do not extend it to a fleet authorization.
- Ansible inventories remain empty until actual authorized hosts exist. Enroll each via the existing `vpn/xray/enroll.py` and approved private inventory workflow. Generate unique credentials on owned machines and store secrets outside git. Never load the planning JSON as `ARIVPN_VLESS_NODES_JSON` or serve it to clients.
- Separate control plane and user traffic. Preserve the existing Render database before migrating it. Do not restart or upgrade the current pilot until its requested backup is recovered or the owner explicitly decides otherwise.
- Reuse the existing VLESS/REALITY+Vision and WireGuard implementation within its documented limits. Hysteria2, unified metering, and alternative protocols need separate implementation/acceptance; do not advertise them as live.
- Mobile and Wi-Fi are measured route classes, not extra fake nodes: use real t2, MTS, MegaFon, Beeline, Yota, other carriers and Wi-Fi test connections. Record declared carrier/site, probe success, HTTPS latency, jitter/loss, and measured throughput separately. Use existing bounded `vpn/xray/measure_network.py` for HTTPS checks. No carrier label until measured; no all-carrier guarantee.
- AriConnect: rank eligible nodes by fresh success, p95 and current load; label speed only with actual throughput tests. Ultra target is a capacity class; 10 Gbit/s is aggregate verified network target, not a guarantee of 10 Gbit/s to each phone. Benchmark simultaneously across independent nodes/clients, including CPU, port limits, loss and egress cost.
- Public catalog must include only owner-enrolled nodes with current lease/ACK, successful external path validation and accepted user-network tests. Planned slots never enter subscription output. Withdraw failed/stale candidates and check restoration before returning them.

## Production gates (proposals)

1. Persistent control plane, protected DB backups and restoration; one accepted own node. Android and Windows actual tunnel acceptance; payment/issuance/renewal/refund/revocation in test mode.
2. Before scaling beyond the small pilot: solve the existing node-agent restart-on-user-set-change issue, preserving revocation guarantees without disconnecting unrelated users. Load test the entire lease/ACK and subscription pipeline. At 180 ready nodes with a 20-second poll, the nominal floor is about 9 lease + 9 ACK requests/s, excluding retries, clients and database cost. Do not infer sufficient DB throughput from the 512-node schema limit. Test synchronized retries, database contention, failure/expiry, renewal, rollback and restore.
3. Build and independently test a replicated control plane with durable state and rollout/rollback controls before larger expansion; protect user traffic privacy, prevent node credential leakage and isolate operational logs. Distribute providers and independent fault domains.
4. Proposed acceptance SLO: 99.9% monthly service availability, at least 99% connection success per tested carrier/site; measure over time, do not publish SLA until demonstrated. Quarantine unhealthy nodes. Use 24-hour initial acceptance plus a multi-day soak and measured fleet capacity. A single short local test is insufficient.
5. Payment bot and independent web-store share server-side entitlements. Real payments disabled until accepted service, approved prices/terms and compliant provider onboarding. Never invent quota, remaining days, available countries, or bandwidth.

## Budget

The existing pilot envelope remains unchanged. As a sensitivity calculation only, 180 hosts at RUB 500/1000/1500 per host-month cost RUB 90,000/180,000/270,000 per month before extra capacity, paid egress, taxes, backup, monitoring, control-plane, test devices/SIMs, support or staff. These are assumptions, not vendor quotes. Obtain account-specific, month-to-month prices and traffic policies at each stage. The fleet cannot be ordered under the pilot limit.

Related: [existing network design](ARIVPN_OWN_NETWORK.md), [capacity research](ARIVPN_10GBPS_OPTIONS.md), [node setup](../vpn/xray/DEPLOYMENT.md), [carrier test procedure](../vpn/xray/MEASURE_NETWORK.md).

For a no-new-rental pilot on existing authorized hardware, see [self-host preflight](ARIVPN_SELF_HOST.md). A local preflight never enrolls a node or proves operator compatibility.
