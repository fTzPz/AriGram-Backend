# AriShield Security — Threat Register and Acceptance Specification

- Version: 1.0
- Date: 2026-12-10
- Status: implementation baseline; planned controls are explicitly marked
- Owner: AriGram / AriShield
- Scope: AriGram Android, AriGram Windows, AriGram Backend, and the future AriCord Companion

## 1. Purpose

This document turns the supplied 2026 Telegram and Discord threat list into a testable product specification. It extends the existing AriGuard and AriShield work rather than creating duplicate security products.

AriShield is a layered defensive system, not a claim that AriGram or AriCord is a full antivirus, EDR, identity provider, or replacement for Telegram/Discord security controls.

## 2. Status vocabulary

- **Implemented** — code exists in the named branch/source and has a corresponding test.
- **Partial** — some detection or UI exists, but coverage is incomplete or platform-limited.
- **Planned** — acceptance criteria are defined; implementation is not yet present.
- **Platform-controlled** — only the official platform, OS, carrier, or infrastructure provider can perform the action.
- **Not supported** — deliberately excluded because it would bypass platform rules, invade privacy, or enable abuse.

A feature is not considered released because a patch or README describes it. Release status requires CI success and platform acceptance testing.

## 3. Security principles

1. Local-first inspection: message text, image OCR, QR decoding, and file metadata are processed on-device wherever practical.
2. Explicit consent: no background inspection of private conversations and no upload of message contents without a clear, per-action choice.
3. No secrets collection: never ask for Telegram/Discord passwords, login codes, session strings, cookies, recovery codes, wallet seed phrases, or card security codes.
4. No secret logging: tokens, message bodies, URLs with query strings, and personal identifiers must not enter logs, analytics, crash reports, or test artifacts.
5. Explain uncertainty: heuristic results are signals, not proof of maliciousness or safety.
6. Human confirmation: no automatic account bans, mass reports, message deletion, wallet transactions, or account changes.
7. Least privilege: OAuth scopes, bot permissions, Android permissions, and backend service permissions are limited to what a feature needs.
8. Fail safely: unavailable reputation services or scanners must show “not checked”, never “safe”.
9. Separate trust domains: Telegram sessions, AriGram web sessions, Discord OAuth grants, Discord bot credentials, and AriVPN node credentials are different credentials and must never be conflated.
10. No offensive features: no botnets, credential harvesting, session theft, self-bots, raid tooling, mass-reporting, or evasion of platform security.

## 4. Existing AriGram implementation map

### 4.1 Android

The Android repository stores upstream modifications as reviewed patch files applied by `checkout-upstream.sh`; the patch files are the source-of-truth for these modifications until an upstream working tree is materialized.

- `patches/arigram.patch`: introduces `AriGuardActivity`, `AriGuardLink`, `AriGuardMessage`, and `AriPrivacyActivity`.
- `patches/chat-guard.patch`: adds an opt-in “Проверить сообщение” action for ordinary, non-protected text messages; secret, ephemeral, paid/protected, and no-forward messages are excluded.
- `patches/local-safety.patch`: extends credential checks to card security codes, adds remote-access request detection and explicit-negation handling, and adjusts Telegram invite-link handling.
- `tests/AriGuardMessageTest.java` and `tests/AriGuardLinkTest.java`: regression tests for local message and URL-structure heuristics.
- `AriPrivacyActivity` links to Telegram's own privacy and session screens. It does not claim to control Telegram server sessions through AriGram Backend.

Current boundary: link inspection identifies structural warning signs such as HTTP, user-info, IP literals, IDN, single-label hosts, unusual ports, and URL shorteners. It does not provide live domain reputation or prove that a destination is safe.

### 4.2 Windows

- `patches/message-guard.patch`: adds `AriGuard::DescribeMessage` and a user-triggered check of copied clipboard text.
- `patches/local-safety.patch`: adds card-code and remote-access request checks and negative test cases.
- `tests/ariguard_message_test.cpp`: regression tests for the Windows text heuristic.

Current boundary: this is an opt-in clipboard text heuristic. It is not a process scanner, browser-cookie scanner, link reputation service, or antivirus.

### 4.3 Backend / AriShield

- `arigram/guard.py` and `tests/test_guard.py`: server-side text heuristics.
- `POST /v1/guard/message`: requires an AriGram cabinet session; body is bounded to 64 KiB and message text to 4,000 characters; response contains risk signals only. The guard module itself does not persist the submitted message.
- `GET /v1/privacy/sessions`: reports sessions belonging to the AriGram web cabinet.
- `DELETE /v1/privacy/sessions/others`: revokes other AriGram web-cabinet sessions while preserving the current cabinet session.
- `arigram/control.py`: MFA elevation for owner Control actions; five failed attempts per five-minute window, one-use TOTP step, and a ten-minute elevated session.

Critical limitation: AriShield's Backend session controls affect AriGram cabinet sessions only. They do not revoke Telegram sessions, Discord sessions, browser cookies, or operating-system sessions. Telegram session management remains in Telegram's native Devices/Sessions screen. Discord authorization revocation remains in Discord's official account/app settings.

## 5. Threat register

| ID | Threat from the supplied 2026 list | Required AriShield control | Current status |
|---|---|---|---|
| TG-01 | Telegram Mini App asks for a five-digit login code under “vote”, “move chat”, “proxy”, or anti-bot pretext | Detect requests for login/OTP codes; warn that a code from Telegram is an account credential; never provide an in-app field to submit it | Partial: text heuristics; no Mini App runtime inspection |
| TG-02 | Proxy bot asks for phone number and a code that actually comes from Telegram | Credential-request detection; clear warning; link to official Telegram security guidance | Partial |
| TG-03 | Fake Telegram APK / Mamont banker disguised as a working client | Verify package signature and provenance; show install-source warning; use Play Integrity only as an app/device integrity signal; direct user to Play Protect / OS scanner | Planned |
| TG-04 | Fake Telegram support, seasonal Santa/wishlist pages, fake analytics sites, impersonation | Domain-structure analysis, reputation lookup with consent, sender impersonation cues, payment/credential warning | Partial: URL structure and text heuristics only |
| TG-05 | Compromised account creates chats and asks contacts to vote or open a link | Detect scam language and suspicious links; provide account-session checklist and incident workflow | Partial: text/link checks; no reliable account-behaviour telemetry |
| TG-06 | Fake token giveaways, exchange sites, deposit/KYC traps, pig-butchering, wallet approval phishing | Detect financial-pressure language and suspicious domains; show wallet approval warning guidance; no wallet signing or seed-phrase collection | Partial: giveaway/payment language only |
| TG-07 | QR login theft | Decode QR locally and inspect destination; warn before any authentication handoff; never auto-authorize | Planned: current text detector only recognises QR-login wording |
| DC-01 | Fake Nitro / celebrity giveaway and lookalike domains | Giveaway/credential detection; IDN and lookalike-domain analysis; reputation checks; no automatic domain blocking without evidence | Partial |
| DC-02 | Scam text embedded in PNG/JPG screenshots | Local OCR; extract visible URLs; show highlighted evidence; do not upload image by default | Planned |
| DC-03 | “I reported you by mistake” and fake Discord Support | Detect report-bait/support impersonation patterns; instruct users to use official support only | Planned |
| DC-04 | “Test my game” archives and malicious EXE/PY/JS payloads | Inspect file type by content, not extension; size/recursion limits; signature/hash metadata; OS scanner integration; never execute | Planned |
| DC-05 | Discord token stealer / injected client / browser credential theft | Secure AriCord's own OAuth token storage; warn on suspicious downloads; recommend OS-level scan; never inspect or extract Discord's private token store | Planned |
| COM-01 | Raid, spam, mass mentions, malicious webhooks and permission escalation in communities | AriCord bot moderation for servers where installed with explicit admin permission; rate limits, audit log, reversible actions | Planned |
| AI-01 | Voice/video deepfake, cloned voice, AI-generated scam conversation | User education and out-of-band verification; do not claim reliable deepfake detection | Advisory only |
| SIM-01 | SIM swap / SMS interception | Explain carrier PIN/port-out controls and account recovery; app cannot independently verify carrier events | Platform-controlled |
| NET-01 | DDoS, API abuse, credential stuffing against Ari services | Provider DDoS mitigation, WAF, per-route rate limits, MFA/RBAC, audit, backup/restore drills | Planned infrastructure gate |
| SUP-01 | Dependency compromise, malicious update, tampered installer | Pinned dependencies, SBOM, dependency scanning, reproducible provenance where practical, signed releases, hash verification | Partial: release hash/provenance checks exist; full SBOM and supply-chain gate planned |

The threat list supplied by the user is a threat-intelligence input, not a guarantee that every reported statistic or campaign detail has been independently confirmed. Do not publish unverified daily attack counts as facts.

## 6. Shared signal contract for text heuristics

The current cross-platform signal names are:

- `CREDENTIAL_REQUEST`
- `GIVEAWAY_CLAIM`
- `PAYMENT_REQUEST`
- `URGENCY`
- `EXECUTABLE_REQUEST`
- `QR_LOGIN`
- `REMOTE_ACCESS_REQUEST`

Result levels:

- `INVALID`: empty, wrong type, or exceeds the input limit.
- `NO_SIGNAL`: no known heuristic matched; this does not mean safe.
- `CAUTION`: one or more non-critical risk indicators.
- `HIGH`: credential request, executable request, QR login, or multiple combined indicators.

All platforms must return equivalent signal names and equivalent classifications for the shared vectors in `ARISHIELD_TEST_VECTORS.json`. Platform-specific UI text may differ. The current backend is being aligned with Android/Windows for remote-access and forwarded-code patterns.

## 7. Testable acceptance requirements

### A. Message inspection

- [ ] Accept only 1–4,000 characters; reject empty, non-string, and oversized input.
- [ ] Normalize Unicode and remove invisible format characters before matching.
- [ ] Detect the shared signal contract in Russian and English.
- [ ] Handle explicit negative warnings without suppressing a separate malicious request in the same message.
- [ ] Return only level, signal identifiers, method, and `conclusive=false`; never echo the message.
- [ ] Android inspection remains local and opt-in; protected/secret/disappearing content remains excluded.
- [ ] Windows inspection remains user-triggered and clipboard-based until a separately reviewed integration is added.
- [ ] Backend endpoint requires an authenticated AriGram cabinet session, enforces request-size limits, and does not persist message text.
- [ ] Run the shared JSON vectors in Backend CI; mirror the same cases in Java and C++ tests.

### B. URL inspection

- [ ] Test HTTP, embedded user-info, IP-literal hosts, IDN/punycode, single-label hosts, unusual ports, shortened URLs, malformed input, and benign control cases.
- [ ] Never label a URL “safe” based only on syntax.
- [ ] Do not automatically follow, open, or expand links during inspection.
- [ ] Reputation lookup, if added, must be opt-in, disclose the external provider, strip URL query/fragment data where possible, and show “unknown” when unavailable.
- [ ] Desktop URL parity is a planned gap.

### C. Image and QR inspection

- [ ] OCR and QR decoding run locally by default.
- [ ] Tests include fake Nitro, MrBeast giveaway, fake support warning, Telegram login-code lure, and benign screenshot.
- [ ] Extracted links are inspected but never opened automatically.
- [ ] No image or extracted text is uploaded unless the user explicitly chooses a remote check.
- [ ] Show OCR uncertainty and allow the user to clear extracted text.

### D. File inspection

- [ ] Determine file type from magic/content as well as extension.
- [ ] Enforce file-size, archive-depth, decompression-size, and path-traversal limits.
- [ ] Check signature, SHA-256, publisher, and source provenance where available.
- [ ] Windows: offer a user-confirmed Microsoft Defender scan where Defender is available; never disable it or create exclusions.
- [ ] Android: verify APK signer/package metadata and show install-source warnings; do not claim the app can scan arbitrary private data of other apps.
- [ ] Never execute, install, or unpack a file outside a bounded safe inspection process.
- [ ] A clean result from one scanner is not proof of safety.

### E. Account and session protection

- [ ] AriGram cabinet sessions are isolated from Telegram account sessions.
- [ ] Session list identifies only AriGram cabinet sessions.
- [ ] Revoking “other sessions” preserves the current cabinet session and affects only the authenticated user's records.
- [ ] Telegram session review opens Telegram's native Devices/Sessions controls.
- [ ] AriCord uses OAuth2 consent and official revocation/settings; no self-bot or user-token extraction.
- [ ] All destructive actions require explicit confirmation and are audit-recorded without secrets.

### F. Network and backend protection

- [ ] MFA for administrative actions; enforce role-based access and least privilege.
- [ ] Rate limits on login, guard, support, payment, webhook, and bot endpoints; return a consistent 429 response.
- [ ] WAF/provider DDoS controls and alerting are configured before public launch.
- [ ] Backups are encrypted, restore-tested, and separated from production credentials.
- [ ] Dependency scan, secret scan, SBOM, release signing, and artifact SHA-256 verification are part of the release gate.
- [ ] Security events contain threat ID, severity, timestamp, platform, and action only; no message body, token, cookie, password, phone, or raw URL query.

### G. Discord / AriCord

- [ ] OAuth2 requests only scopes needed by the selected feature and shows the permission purpose before redirect.
- [ ] Automation uses a Discord bot account and documented APIs only.
- [ ] No automation of normal user accounts, self-bots, scraping of inaccessible content, or attempts to bypass Discord privacy controls.
- [ ] Privileged Gateway intents are requested only if needed and only after checking current Discord review/approval requirements.
- [ ] Bot moderation actions require server-owner/admin authorization, least-privilege permissions, audit logs, rate limits, and reversible defaults.
- [ ] Message-content-dependent checks degrade gracefully when Discord does not grant Message Content access.

## 8. Release gates

1. **G0 — specification and test vectors:** this document reviewed; Backend vector tests pass.
2. **G1 — existing AriGuard parity:** Android, Windows, and Backend agree on the shared signal vectors; CI passes.
3. **G2 — AriShield account security:** session ownership, revocation, MFA, audit, and recovery tests pass.
4. **G3 — media/file checks:** OCR, QR, APK/EXE metadata, archive limits, and scanner failure cases pass.
5. **G4 — infrastructure:** WAF/rate limits, backups, restore drill, secrets scan, dependency scan, and signed artifacts verified.
6. **G5 — AriCord port:** OAuth2/bot permission review, platform-specific integration tests, and policy checks pass.

No stage is complete solely because its documentation exists.

## 9. Current gaps and non-claims

- AriGuard is a heuristic anti-scam helper, not a malware scanner or proof of trust.
- The current Android link parser checks URL structure, not live reputation.
- Image OCR, QR decoding, comprehensive file scanning, and a dedicated endpoint protection agent are not implemented.
- Backend AriShield revokes AriGram cabinet sessions only; it cannot revoke Telegram or Discord account sessions.
- Client software cannot stop carrier-level SIM swaps or guarantee protection against a compromised operating system.
- DDoS protection must be provided at the hosting/network edge; a mobile client cannot provide it.
- Discord access to message content, presence, and guild member data is permission- and review-controlled.

## 10. References

### User-supplied threat-intelligence leads (verify claims before external publication)

- Kaspersky, Telegram banker Mamont and Mini App account theft: https://www.kaspersky.ru/blog/telegram-banker-trojan-mamont-and-mini-app-account-hack/41333/
- SecurityLab, proxy-bot account theft: https://www.securitylab.ru/blog/personal/Techno_Obzor/361719.php
- Izvestia, fake seasonal scheme through compromised Telegram accounts: https://iz.ru/2215242/2026-12-08/v-mvd-raskryli-novuiu-skhemu-obmana-cherez-vzlomannye-akkaunty-telegram
- Kaspersky, Telegram phishing and scams: https://www.kaspersky.ru/blog/phishing-and-scam-in-telegram-2025/40282/
- Kaspersky, Discord scams: https://www.kaspersky.ru/resource-center/threats/discord-scams
- SecurityLab, VVS Stealer: https://www.securitylab.ru/news/567781.php
- Moonlock, Discord scams: https://moonlock.com/discord-scams

### Platform and security references

- Telegram Mini Apps: https://core.telegram.org/bots/webapps
- Discord self-bot policy: https://support.discord.com/hc/en-us/articles/115002192352-Automated-User-Accounts-Self-Bots
- Discord Developer Policy: https://support-dev.discord.com/hc/en-us/articles/8563934450327-Discord-Developer-Policy
- Discord privileged intents: https://support-dev.discord.com/hc/en-us/articles/6207308062871-What-are-Privileged-Intents
- Android Play Integrity: https://developer.android.com/google/play/integrity/overview
- Microsoft Defender on-demand scans: https://learn.microsoft.com/en-us/defender-endpoint/run-scan-microsoft-defender-antivirus
- CISA phishing guidance: https://www.cisa.gov/resources-tools/resources/avoiding-social-engineering-and-phishing-attacks
