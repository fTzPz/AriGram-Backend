# AriVPN Mobile / Gaming — field acceptance

These are separate acceptance scenarios, not new proven transports or a live server deployment.

## Own network
Start with the existing Frankfurt plan, then an independent European reserve in Amsterdam or Helsinki; compare Paris, Stockholm, Skopje and New York only when actually enrolled. Country and public IP reputation must be verified. No copied subscription or fabricated server address. The existing private enrollment tool and deployment role remain the only provisioning path.

## Mobile carriers
Test actual t2, MTS, Beeline, MegaFon, Yota, other mobile operators and Wi-Fi independently. Record coarse site, carrier, time, node configuration revision, and declared network condition (normal, restricted, allowlist_observed, unknown). An ordinary connection cannot qualify a restricted condition. Test DNS, IPv4/IPv6, HTTPS, reconnect, network change and disconnect without unintended direct fallback. A strict allowlist may make an external node completely unreachable. No universal availability claim; official allowed services should remain available through their normal supported connection.

## Gaming and Microsoft
Use the existing secure connection and split application settings, explicitly including the game and its authentication browser where appropriate. Do not intercept credentials, disable TLS validation, automate account registration, bypass security checks or select a false region. Maintain the same tested exit during sign-in and gameplay when possible. A dedicated stable public exit can be evaluated; it does not guarantee account registration.

Verify separately with authorized personal test accounts:
- Microsoft official account creation, sign-in and verification; Xbox sign-in and multiplayer permissions, age/consent checks.
- Minecraft Java Edition: launcher sign-in, licensed session, join an authorized game server using TCP (default server port 25565); 30-minute play test.
- Minecraft Bedrock on Android/Windows: Microsoft/Xbox sign-in, join an authorized server using UDP (default 19132 IPv4 / 19133 IPv6); 30-minute play test.
- Measure game RTT, jitter and packet loss using game/client diagnostics; record drops and reconnects. Compare with the same network without VPN where possible. Initial engineering targets for a nearby game region: median RTT <= 100 ms, p95 <= 150 ms, loss <= 1%, jitter <= 30 ms, no unexpected disconnect in the 30-minute test. Targets are not measured results.
- HTTPS probe timing is not gameplay RTT; an open TCP port is not a successful game session. Windows default SOCKS5 is not sufficient proof of systemwide game/UDP support. Validate the gated system tunnel separately. Android VLESS and WireGuard datapaths require real device tests.
- Microsoft account creation is a separate manual pass/fail, not inferred from login page reachability. If verification fails, use official recovery/support and legitimate registration options.

Only current genuine field measurements may become a generic existing Orbit gaming label. Do not publish a label implying allowlist availability or Microsoft account registration. Keep detailed condition-specific logs private; existing v2 catalog schema stays compatible with old clients. Do not collect account credentials, exact locations, device identifiers or private subscription tokens.

Official references:
https://help.minecraft.net/hc/en-us/articles/35930809028749-Minecraft-Requirements-to-Play-Minecraft-Multiplayer-Games
https://help.minecraft.net/hc/en-us/articles/31514831369869
https://support.microsoft.com/en-us/accounts-billing/manage/how-to-create-a-new-microsoft-account

No live nodes, gameplay, Microsoft registration, carrier measurements, builds or source tests are claimed by this change.
