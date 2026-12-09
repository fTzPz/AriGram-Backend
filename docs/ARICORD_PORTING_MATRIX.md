# AriCord Security Porting Matrix

- Version: 1.0
- Date: 2026-12-10
- Parent specification: [AriShield Security Threat Register](ARISHIELD_SECURITY_SPEC.md)
- Status: design contract; AriCord repository and application source are not yet present

## 1. Goal

Port reusable defensive logic from AriGram into AriCord without copying Telegram-specific code, violating Discord policies, or building a modified Discord client. AriCord is an independent companion application using Discord OAuth2 and an explicitly authorized Discord bot.

## 2. Reuse matrix

| AriGram mechanism | Reuse in AriCord | Required adaptation |
|---|---|---|
| Text normalization and shared signal names | Yes | Keep the cross-platform vector contract; add Discord-specific scam phrases only with tests |
| Credential / OTP / token-request heuristics | Yes | Include Discord token, fake support, false-report, Nitro and QR-login lures |
| Giveaway / payment / urgency heuristics | Yes | Add Nitro, gift, crypto, game test, and impersonation contexts; avoid treating brand mentions alone as malicious |
| URL structural parser | Yes | Add Discord lookalike domains, IDN, redirects and shorteners; no “safe” verdict from syntax alone |
| OCR and image text extraction (planned) | Yes | Same local-first pipeline; Discord-specific image lure test corpus |
| QR decode and login-link inspection (planned) | Yes | Detect login/authentication destinations; never perform login or approve OAuth on behalf of the user |
| File metadata/signature/archive inspection (planned) | Yes | Scan user-selected downloads; no execution and no extraction of Discord client tokens |
| Severity and incident-event schema | Yes | Keep common threat IDs; platform field = DISCORD |
| AriGuard Android Java UI | No | Rebuild in AriCord UI; do not transplant Telegram upstream patches |
| Telegram Mini App initData validation | No | Discord OAuth2 authorization-code flow and state/PKCE where supported |
| Telegram user IDs / native SessionsActivity | No | Discord identity from official OAuth2 response; account session management stays in Discord settings |
| AriGram cabinet session revocation | Partial | Can revoke AriCord's own companion sessions; cannot revoke Discord account sessions |
| AriGram Founder/Premium entitlement | Partial | Use shared subscription entitlement only after separate identity linking and consent; never assume Telegram ID equals Discord ID |
| Telegram chat history access | No | Only Discord data returned under granted OAuth scopes and bot permissions/intents |

## 3. AriCord security architecture

1. **AriCord client (Android/Windows):** UI, local text/URL/image/file checks, encrypted storage for its own OAuth tokens, consent screens, security dashboard.
2. **AriCord Backend:** OAuth callback, state/PKCE validation, account-linking consent, token encryption/rotation, session management, audit, rate limits.
3. **AriBot:** a separate Discord bot account, installed by a server owner/admin with minimum required permissions.
4. **Shared AriShield contract:** threat IDs, severity levels, signal identifiers, test vectors, incident response guidance.
5. **AriVPN:** separate product; launch it through a supported handoff and never place credentials in deep-link arguments.

## 4. Discord policy boundaries

- Never automate a normal Discord user account as a self-bot.
- Never ask for or accept a user's Discord password, user token, browser cookie, or local Discord token file.
- Never bypass Discord privacy controls or access content not granted by OAuth scopes, bot permissions, or approved intents.
- Do not request Message Content, Guild Members, or Presence intents unless a feature truly needs them; check current review/approval requirements before launch.
- Clearly disclose each OAuth scope and bot permission and obtain explicit consent.
- Provide disconnect/revoke guidance and delete AriCord's stored tokens when the user disconnects, subject to legally required audit retention.
- Moderation actions operate only in servers where the bot was installed and only within granted permissions. Default to reversible actions and human confirmation.

## 5. Porting sequence

- [ ] Create a private AriCord repository and define Android/Windows build pipelines.
- [ ] Import the shared threat IDs, signal contract, and JSON regression vectors.
- [ ] Implement the shared URL/text core with parity tests.
- [ ] Add Discord OAuth2 login with state, PKCE where supported, exact redirect validation, and minimal scopes.
- [ ] Add the bot installation flow with permission preview and admin consent.
- [ ] Implement AriGuard alerts and AriShield session/security dashboard.
- [ ] Add local OCR/QR and file checks only after their separate acceptance tests pass.
- [ ] Add bot moderation with audit, rate limits, and reversible defaults.
- [ ] Verify policy compliance and real-account integration in a test server before release.

## 6. AriCord acceptance

- OAuth state mismatch, expired authorization, redirect mismatch, revoked consent, and missing scopes are handled safely.
- Tokens are encrypted at rest, never logged, never exposed to the client after server-side exchange unless the architecture explicitly requires a user-scoped token.
- A user can disconnect AriCord and see what companion data will be deleted.
- Bot permissions are displayed before installation and are the minimum necessary.
- The bot cannot access or moderate servers where it is not installed.
- Missing privileged intents produce a clear “feature unavailable” state, not a workaround.
- The shared JSON vectors pass unchanged in the AriCord core.
- No self-bot, token extraction, mass-reporting, raid, spam, or security-control bypass is present.

## 7. Current state

The GitHub connection currently exposes the existing private AriGram repositories but does not expose a repository-creation operation. This document defines the transfer contract; it does not claim that an AriCord repository or executable has already been created.
