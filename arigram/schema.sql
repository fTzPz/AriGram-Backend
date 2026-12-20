PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS login_challenges (
    digest TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_challenge_expiry ON login_challenges (expires_at);

CREATE TABLE IF NOT EXISTS oidc_challenges (
    state_digest TEXT PRIMARY KEY,
    browser_digest TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    previous_session_digest TEXT,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS oidc_challenge_expiry ON oidc_challenges (expires_at);

CREATE TABLE IF NOT EXISTS users (
    telegram_id INTEGER PRIMARY KEY,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    digest TEXT PRIMARY KEY,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    elevated_until INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS session_expiry ON sessions (expires_at);

CREATE TABLE IF NOT EXISTS premium_trials (
    telegram_id INTEGER PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
    started_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > started_at)
);

CREATE TABLE IF NOT EXISTS control_mfa (
    telegram_id INTEGER PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
    window INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_used_step INTEGER NOT NULL DEFAULT -1
);

CREATE TABLE IF NOT EXISTS control_audit (
    id INTEGER PRIMARY KEY,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    occurred_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
    payload TEXT PRIMARY KEY,
    telegram_id INTEGER NOT NULL,
    price_xtr INTEGER NOT NULL CHECK (price_xtr > 0),
    duration_days INTEGER NOT NULL CHECK (duration_days > 0),
    expires_at INTEGER NOT NULL,
    checkout_query TEXT UNIQUE,
    checkout_at INTEGER
);

CREATE TABLE IF NOT EXISTS payments (
    charge_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL UNIQUE REFERENCES orders(payload),
    occurred_at INTEGER NOT NULL,
    refunded_at INTEGER
);
CREATE INDEX IF NOT EXISTS orders_owner ON orders (telegram_id);

CREATE TABLE IF NOT EXISTS rub_orders (
    id TEXT PRIMARY KEY,
    shop_id TEXT NOT NULL,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id),
    price_kopecks INTEGER NOT NULL CHECK (price_kopecks > 0),
    duration_days INTEGER NOT NULL CHECK (duration_days > 0),
    created_at INTEGER NOT NULL,
    return_url TEXT NOT NULL,
    provider_id TEXT,
    status TEXT NOT NULL DEFAULT 'creating'
        CHECK (status IN ('creating', 'pending', 'succeeded', 'canceled', 'expired')),
    paid_at INTEGER,
    refunded_kopecks INTEGER NOT NULL DEFAULT 0 CHECK (refunded_kopecks BETWEEN 0 AND price_kopecks),
    UNIQUE (shop_id, provider_id)
);
CREATE INDEX IF NOT EXISTS rub_orders_owner ON rub_orders (telegram_id, shop_id);
CREATE UNIQUE INDEX IF NOT EXISTS rub_open_order ON rub_orders (telegram_id, shop_id)
    WHERE status IN ('creating', 'pending');

CREATE TABLE IF NOT EXISTS rub_refunds (
    id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES rub_orders(id),
    amount_kopecks INTEGER NOT NULL CHECK (amount_kopecks > 0)
);
CREATE INDEX IF NOT EXISTS rub_refunds_order ON rub_refunds (order_id);

CREATE TABLE IF NOT EXISTS promotions (
    digest TEXT PRIMARY KEY,
    duration_days INTEGER NOT NULL CHECK (duration_days BETWEEN 1 AND 365),
    max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS redemptions (
    promotion_digest TEXT NOT NULL REFERENCES promotions(digest),
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    occurred_at INTEGER NOT NULL,
    PRIMARY KEY (promotion_digest, telegram_id)
);
CREATE INDEX IF NOT EXISTS redemptions_owner ON redemptions (telegram_id);

CREATE TABLE IF NOT EXISTS support_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    category TEXT NOT NULL CHECK (category IN ('VPN', 'SUBSCRIPTION', 'PAYMENT', 'REFUND', 'BUG', 'SECURITY', 'OTHER')),
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ANSWERED', 'CLOSED')),
    reply TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS support_owner ON support_tickets (telegram_id, created_at);
CREATE INDEX IF NOT EXISTS support_queue ON support_tickets (status, created_at);

CREATE TABLE IF NOT EXISTS vpn_health (
    node_id TEXT PRIMARY KEY,
    generation TEXT NOT NULL,
    observed_at INTEGER NOT NULL,
    ready INTEGER NOT NULL CHECK (ready IN (0, 1)),
    load_percent INTEGER NOT NULL CHECK (load_percent BETWEEN 0 AND 100)
);

CREATE TABLE IF NOT EXISTS personal_notes (
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_at INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    PRIMARY KEY (telegram_id, id)
);

CREATE TABLE IF NOT EXISTS ai_usage (
    day INTEGER NOT NULL,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    calls INTEGER NOT NULL CHECK (calls > 0),
    PRIMARY KEY (day, telegram_id)
);

CREATE TABLE IF NOT EXISTS cloud_preferences (
    telegram_id INTEGER PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    document TEXT,
    updated_at INTEGER NOT NULL,
    CHECK (enabled = 0 OR document IS NOT NULL)
);

-- Managed VLESS access is separate from the existing WireGuard catalog.
CREATE TABLE IF NOT EXISTS vpn_access_devices (
    id TEXT PRIMARY KEY,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('android', 'windows', 'other')),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS vpn_access_devices_owner ON vpn_access_devices (telegram_id, created_at, id);

CREATE TABLE IF NOT EXISTS vpn_access_subscriptions (
    device_id TEXT PRIMARY KEY REFERENCES vpn_access_devices(id) ON DELETE CASCADE,
    token_digest TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vpn_native_subscriptions (
    device_id TEXT PRIMARY KEY REFERENCES vpn_access_subscriptions(device_id) ON DELETE CASCADE,
    token_digest TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    has_subscription_link INTEGER NOT NULL DEFAULT 0 CHECK (has_subscription_link IN (0, 1))
);

CREATE TABLE IF NOT EXISTS vpn_pairings (
    proof_digest TEXT PRIMARY KEY,
    code_digest TEXT NOT NULL UNIQUE,
    token_digest TEXT NOT NULL UNIQUE,
    peer_digest TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('android', 'windows')),
    device_name TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    session_digest TEXT REFERENCES sessions(digest) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS vpn_pairing_expiry ON vpn_pairings (expires_at);
CREATE INDEX IF NOT EXISTS vpn_pairing_peer ON vpn_pairings (peer_digest);

-- Short-lived receipts let cancellation win even when an exchange response is lost.
-- Unknown-proof tombstones also stop an in-flight start from arriving after cancel.
CREATE TABLE IF NOT EXISTS vpn_pairing_outcomes (
    proof_digest TEXT PRIMARY KEY,
    peer_digest TEXT NOT NULL,
    device_id TEXT REFERENCES vpn_access_devices(id) ON DELETE SET NULL,
    canceled INTEGER NOT NULL CHECK (canceled IN (0, 1)),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS vpn_pairing_outcome_expiry ON vpn_pairing_outcomes (expires_at);
CREATE INDEX IF NOT EXISTS vpn_pairing_outcome_peer ON vpn_pairing_outcomes (peer_digest);

CREATE TABLE IF NOT EXISTS vpn_access_credentials (
    device_id TEXT NOT NULL REFERENCES vpn_access_devices(id) ON DELETE CASCADE,
    node_id TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    last_lease_expires_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, node_id)
);

-- A separate native Cloud capability, explicitly approved in the owner's browser.
-- Canceled requests are short-lived tombstones; no plaintext bearer or code is stored.
CREATE TABLE IF NOT EXISTS cloud_native_access (
    id TEXT PRIMARY KEY,
    token_digest TEXT NOT NULL UNIQUE,
    device_id TEXT REFERENCES vpn_access_devices(id) ON DELETE CASCADE,
    native_token_digest TEXT,
    code_digest TEXT UNIQUE,
    peer_digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'canceled')),
    created_at INTEGER NOT NULL,
    approved_at INTEGER,
    expires_at INTEGER NOT NULL,
    CHECK (state = 'canceled' OR (device_id IS NOT NULL AND native_token_digest IS NOT NULL)),
    CHECK (state != 'pending' OR code_digest IS NOT NULL),
    CHECK (state != 'active' OR approved_at IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS cloud_native_one_active ON cloud_native_access(device_id) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS cloud_native_expiry ON cloud_native_access(expires_at);
CREATE INDEX IF NOT EXISTS cloud_native_peer ON cloud_native_access(peer_digest);

CREATE TABLE IF NOT EXISTS vpn_access_leases (
    node_id TEXT PRIMARY KEY,
    lease_id TEXT NOT NULL,
    revision TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    ack_revision TEXT,
    ack_at INTEGER,
    ack_expires_at INTEGER,
    ack_ready INTEGER NOT NULL DEFAULT 0 CHECK (ack_ready IN (0, 1))
);

-- Separate test Stars product: buying VPN never grants AriGram Premium.
CREATE TABLE IF NOT EXISTS vpn_purchase_orders (
    payload TEXT PRIMARY KEY,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    offer_id TEXT NOT NULL,
    title TEXT NOT NULL,
    price_xtr INTEGER NOT NULL CHECK (price_xtr BETWEEN 1 AND 10000),
    duration_days INTEGER NOT NULL CHECK (duration_days BETWEEN 1 AND 365),
    profile_limit INTEGER NOT NULL CHECK (profile_limit BETWEEN 1 AND 32),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    checkout_query TEXT UNIQUE,
    checkout_at INTEGER
);
CREATE INDEX IF NOT EXISTS vpn_purchase_owner ON vpn_purchase_orders (telegram_id, created_at);

CREATE TABLE IF NOT EXISTS vpn_purchase_payments (
    charge_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL UNIQUE REFERENCES vpn_purchase_orders(payload),
    occurred_at INTEGER NOT NULL,
    refunded_at INTEGER,
    starts_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > starts_at)
);

-- Webhook local effects and responses are durable before calling Telegram.
-- No subscription credentials, bearer tokens or private keys belong here.
CREATE TABLE IF NOT EXISTS bot_updates (
    bot_id TEXT NOT NULL,
    update_id INTEGER NOT NULL,
    event_digest TEXT NOT NULL,
    telegram_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    responses TEXT NOT NULL,
    sent_count INTEGER NOT NULL DEFAULT 0,
    delivery_token TEXT,
    delivery_until INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bot_id, update_id)
);
CREATE INDEX IF NOT EXISTS bot_updates_expiry ON bot_updates (created_at);

CREATE TABLE IF NOT EXISTS bot_actions (
    digest TEXT PRIMARY KEY,
    bot_id TEXT NOT NULL,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    arguments TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    result TEXT
);
CREATE INDEX IF NOT EXISTS bot_action_expiry ON bot_actions (expires_at);

CREATE TABLE IF NOT EXISTS bot_conversations (
    bot_id TEXT NOT NULL,
    telegram_id INTEGER NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (bot_id, telegram_id)
);

CREATE TABLE IF NOT EXISTS messenger_links (
    token_digest TEXT PRIMARY KEY,
    code_digest TEXT UNIQUE,
    expected_id INTEGER NOT NULL,
    platform TEXT NOT NULL CHECK(platform IN ('android','windows')),
    peer_digest TEXT NOT NULL,
    session_digest TEXT REFERENCES sessions(digest) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    CHECK ((session_digest IS NULL) != (code_digest IS NULL))
);
CREATE INDEX IF NOT EXISTS messenger_link_expiry ON messenger_links(expires_at);
CREATE INDEX IF NOT EXISTS messenger_link_parent ON messenger_links(session_digest);
