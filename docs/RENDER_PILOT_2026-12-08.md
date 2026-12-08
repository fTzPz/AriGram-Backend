# Existing Render pilot: verified deployment boundary

Inspection: 8 December 2026, 14:56 Moscow time. The existing GitHub sign-in
successfully opened the owner's Render workspace. This was read-only inspection;
no service setting, secret, compute plan, or deployment was changed.

## Observed service

| Field | Verified value |
| --- | --- |
| Service | `arigram-pilot`, `srv-dcarrke7bikc73di6akg` |
| Region | Frankfurt (EU Central) |
| Origin | `https://arigram-pilot.onrender.com` |
| Source | `fTzPz/AriGram-Backend`, `deploy/pilot` |
| Last successful commit | `ec1fec2fd8aec4d53ad62aec54c6ef435121352c` |
| Compute | Free, 0.1 CPU, 512 MB RAM |
| Disk / shell / one-off jobs | Not supported on the selected Free compute plan |
| Dockerfile / context | `./Dockerfile` / repository root; no command override |
| Health check | `/health` |
| Configured environment names | `ARIGRAM_PUBLIC_ORIGIN`, `ARIGRAM_TELEGRAM_CLIENT_ID`, `PORT` |
| Secret files / linked groups | None shown |

Only variable names and their presence were read. Values stayed masked. The
deployed Dockerfile uses `/data/arigram.sqlite3`; there is no persistent disk
backing that path. The bot, Founder control, managed VPN, and Cloud candidate
have not been deployed by this inspection.

The service's [verified dashboard page](https://dashboard.render.com/web/srv-dcarrke7bikc73di6akg/compute)
shows a minimum paid compute choice of **$7/month**, 0.5 CPU and 512 MB RAM.
[Published disk pricing](https://render.com/pricing) is **$0.25/GB/month**.
A 1 GB disk plus that instance would therefore be a **$7.25/month base** before
any tax, currency conversion, excess bandwidth, or build charges. It is an
estimate for review, not an accepted order or a complete operating budget.
The existing 5,000 RUB/month ceiling is not authorization to create a subscription.

## Why an immediate redeploy is unsafe

The owner explicitly confirmed in this session that **the current pilot data
must be preserved**. A new empty database is therefore not an authorized route.

[Render's documented Free behavior](https://render.com/docs/free) discards local
filesystem changes on redeploy, restart, or idle spin-down. It also provides no
shell, SSH, or one-off job access on this plan. A paid instance alone does not
make `/data` persistent: [a disk must be attached at that path](https://render.com/docs/disks).
Attaching the disk triggers a new deployment. Upgrading first is therefore not
a method of rescuing the current ephemeral database.

The current SQL source and a local test fixture cannot establish which live
rows still exist, whether the instance has already slept, or whether the owner
considers those rows disposable. No live database backup has been obtained.
Do not silently treat an empty-looking public cabinet as permission to erase
accounts, notes, support tickets, or any other private state.

Before a service mutation, choose one concrete route:

1. If all existing pilot data is explicitly disposable, document that scope and
   the owner's decision, then provision the approved persistent storage and
   deploy the reviewed commit with a new empty database.
2. If any existing state must survive, first obtain a supported live export or
   backup from the running instance through an authorized operator/provider
   facility. Do not deploy a new export endpoint to that same ephemeral
   service expecting the old database to survive the deployment.
3. If an existing persistent VPS is supplied, use the reviewed Compose runbook
   there. Preserve the current Render instance while data migration and public
   origin/callback changes are separately resolved.

No backup is proven merely by exporting the service's environment variables.
No application secret should be copied to chat, Git, an approval prompt, or a
build log.

Source inspection of the deployed `arigram/main.py` (Git blob
`d62a39c82b178510cad2da7838eb30cea806be9b`) found one existing export route:
`GET /v1/privacy/export`. It requires the authenticated user's session and exports
only that user's visible records. It omits other accounts and database-level
ledger identities, refund records, promotion definitions, session/control state,
and SQLite schema. It can preserve a useful personal copy, but cannot be treated
as a restorable whole-database backup. No admin snapshot/download endpoint exists
in that deployed source; adding one requires the redeploy that would discard
the ephemeral database. A newly launched shell or one-off instance would also
contain a different filesystem, not the live instance's SQLite.

The remaining route for complete preservation is a supported export from the
running instance by the provider/operator, or a separately held valid SQLite
backup. The owner explicitly authorized the prepared preservation request, which
was sent through the signed-in Render support conversation. The request names
the service, database path, and observed wake-up at approximately 12:02 UTC;
it contains no credentials or database contents. Support's automated agent
confirmed that the request was escalated to the team. A human response is still
pending; no ticket identifier was visible.

The automated reply described the published ephemeral-storage limitations. It
did not establish whether this particular database still exists or can be
exported. The follow-up asks a human to confirm those facts through read-only
checks, explicitly forbidding restart, redeploy, reset, upgrade, and charges.
No recovery or export is promised, and the existing service remains unchanged.

## Real legacy-schema rehearsal

`tests/fixtures/pilot_ec1fec2_schema.sql` is the exact deployed SQL blob
`978e9d743aaf95ec446aefe7ebdf3f1c9678b24d`, 4,931 UTF-8 bytes. Its provenance is
recorded alongside it. `tests/test_pilot_upgrade.py` uses synthetic rows in all
15 legacy tables and checks:

- every existing payment, refund, subscription order, note, support ticket,
  promotion, user, and audit row survives the ordinary additive upgrade;
- a repeated startup is idempotent and creates no invented native/Cloud grants;
- a live SQLite Backup API snapshot includes committed data still in WAL;
- isolated restoration preserves owned records and AUTOINCREMENT sequence,
  while clearing old sessions, login challenges, and node health;
- an incompatible legacy column rolls back new DDL and identity/version markers.

Run against the complete candidate after integrating bot and Cloud changes:

```bash
python -m unittest discover -s tests -p test_pilot_upgrade.py -v
python -m unittest discover -s tests -v
```

These are migration compatibility checks. They do not replace backup of actual
pilot data or native acceptance on Android and Windows.

## Target configuration after the storage decision

Use the existing service and existing bot `@AriGramPilotBot`. Keep the registered
Telegram login origin and callback matched to the chosen public origin. Obtain
the numeric Founder ID from the owner's authenticated account; a username is not
an authorization identifier.

Configure the reviewed candidate with `ARIGRAM_DEPLOYMENT_MODE=pilot`, an absolute
database path on the persistent mount, and the separate control TOTP secret.
Run `python -m arigram.deployment --configuration-only` before accepting traffic.
Add the existing **test-environment** bot token, its independent webhook secret,
and only the explicitly agreed server-side tariff catalog. The current bot code
uses Telegram's test environment; a production token must not be substituted as
a way to turn testing into real sales.

Managed VPN additionally requires the preserved credential-encryption key,
one configured own node, its own node token, and a fresh applied lease/ACK.
Until those checks pass, the bot must not sell VPN access or display the network
as ready. A successful HTTPS probe is connectivity evidence, not proof of exit
IP, DNS safety, speed, or acceptance of a real client's full tunnel.

For detailed backup, recovery, proxy trust, and startup commands, use
[PILOT_RUNBOOK.md](PILOT_RUNBOOK.md). For own-node enrolment and acceptance use
[ARIVPN_OWN_NETWORK.md](ARIVPN_OWN_NETWORK.md).
