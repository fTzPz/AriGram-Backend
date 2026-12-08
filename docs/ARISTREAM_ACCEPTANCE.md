# AriStream and combined European pilot

Owner approved adding AriStream and including North Macedonia alongside the previously planned European locations on 2026-12-08. This is a specification and conditional procurement plan, not implemented client functionality or an accepted live network.

## Combined pilot (planning, not an order)

| Role | Target location | Provider | Plan | Published monthly RUB |
| --- | --- | --- | --- | ---: |
| VPN, AriStream candidate | North Macedonia | XOST.SU | VDS-Z-2 | 990 |
| VPN | Germany | HOSTKEY | vm.v2-nano | 1000 |
| VPN, smaller pilot | Finland | HOSTKEY | vm.nano | 560 |
| VPN | Netherlands | FirstVDS | Start | 899 |
| Independent control plane | Netherlands | HOSTKEY | vm.v2-nano | 1000 |
| Total | Four VPN hosts and one backend | | | 4449 |

Reserve: RUB 551 under the owner's RUB 5000 monthly all-in limit. These are public catalog figures, not confirmed account-specific cart prices; Finland's price is from an older catalog and needs reconfirmation. The smaller Finland plan is proposed for pilot only. If the combined actual recurring cost, one-time charges, traffic, backups, DNS/domain, and taxes do not fit, defer Finland (other four hosts total RUB 3889 before overhead). Do not increase the budget or prepay a long term without authorization. The 180 independent-host target remains unchanged; if accepted, substitute North Macedonia for a future European planning slot rather than silently increasing the count. Planned slots never enter user subscriptions.

Sources checked 2026-12-08:
- [XOST.SU world VPS](https://xost.su/worldvps.php): VDS-Z-2 1 CPU, 2 GB RAM, 20 GB NVMe, shared port advertised at 2 Gbit/s, unlimited traffic advertised, North Macedonia listed. The provider warns of potential unreachability from Russia and no automatic IP replacement. Three-day test is paid, nonrefundable, exact price not established.
- [XOST payment](https://xost.su/payment.php): SBP advertised at zero commission.
- [HOSTKEY Germany](https://hostkey.ru/vps/vps-vds-v-germanii/), [Finland](https://hostkey.ru/vps/vps-vds-v-finlyandii/), [Netherlands](https://hostkey.ru/vps/vps-netherlands/): vm.v2-nano 2 vCPU/4 GB RAM/60 GB NVMe, vm.nano 2 vCPU/2 GB RAM/60 GB SSD, listed 1 Gbit/s port and 3 TB included traffic. [European VPS/payment](https://hostkey.ru/vps/vps-europe/): Russian cards including MIR accepted. Verify egress/overage policies and actual availability.
- [FirstVDS updated tariff notice](https://firstvds.ru/blog/izmenenie-cen-na-virtualnye-servery-i-uslugi-1-dekabrya-2026-i-1-yanvarya-2027-goda): Netherlands Start base 899 RUB from Dec 1. [Payments](https://firstvds.ru/technology/sposoby-oplaty-uslug): SberPay and SBP supported.

Before payment confirm final monthly and setup charges, public IPv4, available Ubuntu 24.04/Debian 12 amd64, IPv6 conditions, commercial multi-user VPN permission, bandwidth/fair-use and egress charges, cancellation/renewal and applicable rules. Prefer authorized short testing of routes before ordering the fleet. Only order after explicit approval and owner payment; no card/OTP/password/private SSH key in chat or git. Do not restart or migrate the existing Render pilot before a verified backup and restore plan; isolated new pilot is allowed only after authorized provisioning. Never copy third-party VPN credentials/configurations.

## AriStream client and catalog

AriStream is a capability/filter of enrolled own nodes in AriVPN Orbit Android and Windows, not a second paid subscription or separate VPS per label. A node may also belong to AriHome or AriMobile. Offer automatic and manual selection using the same account entitlement and verified subscription. If no eligible node exists, show an honest no-verified-nodes state. Never simulate connections or promise ad removal or access to specific restricted titles.

Require fresh node lease/ACK, successful external path validation and actual playback evidence scoped to node, protocol, platform, declared network and coarse site. Test actual Wi-Fi and t2, MTS, MegaFon, Beeline and other carriers separately. Retain operational metrics only, not account identifiers, browsing histories, viewed titles, precise locations, hardware identifiers or secrets. Use permitted public test content and respect platform and provider terms.

## Proposed acceptance policy

Use [YouTube's playback guidance](https://support.google.com/youtube/answer/78358) (5 Mbit/s for 1080p and 20 Mbit/s for 4K) as baseline, not a guarantee. For internal qualification propose at least 10 Mbit/s sustained through the tunnel for 1080p and 30 Mbit/s for 4K, at least 30 minutes actual playback at the claimed resolution with no post-start rebuffer events, successful DNS/TLS and verified VPN route. Measure actual playback, startup delay, buffering and throughput; repeat during peak hours, Android and Windows, on Wi-Fi and real mobile carriers. Do not infer all-carrier coverage from one measurement. Revoke stale or failed capability and retest after changes. These thresholds are proposed product decisions, not measurements.

No VPS purchased, no live IPs enrolled, no payment or CI run authorized, no live data modified. Existing AriGram functionality remains in scope. This document does not implement a streaming mode or change the runtime catalog.
