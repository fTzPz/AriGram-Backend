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
