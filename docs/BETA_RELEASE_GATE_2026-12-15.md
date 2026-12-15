# AriGram: beta release gates — 15 December 2026

This checklist defines the scope of the next beta. It does not assert that the gates have passed.

## AriVPN interoperability

Reference: Quattro 0.34.1 public release announcement, https://t.me/s/QuattroVPN_NEWS. Independent implementation only; no third-party binaries, designs, account credentials or server lists are incorporated.

Android and Windows candidate branches: work/arivpn-beta-import-20261215.
- One-time import of an explicitly approved external HTTPS list; show host only, reject redirects, use platform TLS verification, bound response size.
- Accept only validated VLESS/REALITY/Vision profiles in plain text or canonical standard/URL-safe Base64. External lists do not set AriGram account tier, expiry, node qualification or network ownership.
- External URL is not persisted or sent to AriGram Backend; imported credentials remain in platform-protected local storage where supported. No automatic external refresh. Keep managed AriGram source policy distinct.
- Local maximum: 1024 distinct profiles; managed manifest limit stays 512.
- Android catalogue search and 40-row pagination. Windows list/search remains native.
- Required next: execute parser and real loopback TLS regressions, test on Android and Windows, validate actual supported external formats using authorized test fixtures. Unsupported protocols, mixed lists, third-party subscription metadata and actual vendor compatibility are not certified.

## Beta acceptance

| Gate | Required evidence |
| --- | --- |
| Source integration | Reconcile Android/Windows candidates with main; preserve upstream licenses, run diff and regression checks |
| Android APK | Reproducible signed universal APK, four ABI checks, native libraries and localization, APK signature verification and installation on Realme device |
| Windows EXE | Reproducible x64 package, install/uninstall and launch on Windows 10/11; x86/ARM64 are separate unverified targets |
| Telegram | Sign in with registered project credentials, messages/media, calls, notifications, session revoke |
| Safety tools | AriGuard, AriModeration, AriShield, AriPrivacy, recovery-code regressions on both clients |
| Backend | Tests, migrations, backup and restore, HTTPS readiness, real OIDC callback, account/Cloud isolation |
| VPN | Own enrolled node, actual DNS/HTTPS through tunnel, IPv4/IPv6/UDP tests, Wi-Fi/mobile change, OFF, revoke and failure recovery; no unverified direct fallback |
| Distribution | Version, artifact hashes, signature status, notices, actual device matrix and documented limitations |

Quattro 0.34.1 also describes Xray lifecycle optimization and an active automatic-server indicator. These are product requirements for later work, not implemented or measured by the import changes. Hysteria2, arbitrary transport support and automatic switching must remain gated until platform acceptance.

No paid jobs, infrastructure purchases, external account calls or production changes are authorized by this document. Use existing free/self-hosted build capacity. Keep secret subscription URLs, keys and user credentials outside Git. Test payments must remain separate from real commercial payments. Do not equate passed source tests with a signed binary or field validation.
