from arigram.store import Store

DAY = 86400
MAX_NEW_TICKETS_PER_DAY = 5


def create(store: Store, telegram_id: int, category: str, description: str, now: int) -> int | None:
    with store.transaction(write=True) as db:
        return create_in_transaction(db, telegram_id, category, description, now)


def create_in_transaction(db, telegram_id: int, category: str, description: str, now: int) -> int | None:
    recent = db.execute(
        "SELECT count(*) FROM support_tickets WHERE telegram_id = ? AND created_at > ?",
        (telegram_id, now - DAY),
    ).fetchone()[0]
    if recent >= MAX_NEW_TICKETS_PER_DAY:
        return None
    ticket = db.execute(
        """INSERT INTO support_tickets (telegram_id, category, description, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?)""",
        (telegram_id, category, description, now, now),
    )
    return ticket.lastrowid


def list_owned(db, telegram_id: int):
    rows = db.execute(
        """SELECT id, category, description, status, reply, created_at, updated_at
           FROM support_tickets WHERE telegram_id = ? ORDER BY created_at DESC, id DESC""",
        (telegram_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def queue(store: Store):
    with store.transaction() as db:
        rows = db.execute(
            """SELECT id, category, description, status, reply, created_at, updated_at
               FROM support_tickets WHERE status = 'OPEN' ORDER BY created_at, id LIMIT 100"""
        ).fetchall()
        return [dict(row) for row in rows]


def reply(store: Store, session, ticket_id: int, message: str, now: int) -> bool:
    with store.transaction(write=True) as db:
        updated = db.execute(
            """UPDATE support_tickets SET reply = ?, status = 'ANSWERED', updated_at = ?
               WHERE id = ? AND status = 'OPEN'
                 AND EXISTS (SELECT 1 FROM sessions WHERE digest = ? AND telegram_id = ?
                             AND elevated_until > ? AND expires_at > ?)""",
            (message, now, ticket_id, session["digest"], session["telegram_id"], now, now),
        )
        if not updated.rowcount:
            return False
        db.execute(
            "INSERT INTO control_audit (telegram_id, action, occurred_at) VALUES (?, ?, ?)",
            (session["telegram_id"], f"support_reply:{ticket_id}", now),
        )
        return True


def close(store: Store, telegram_id: int, ticket_id: int, now: int) -> bool:
    with store.transaction(write=True) as db:
        found = db.execute(
            """UPDATE support_tickets SET status = 'CLOSED',
               updated_at = CASE WHEN status = 'CLOSED' THEN updated_at ELSE ? END
               WHERE id = ? AND telegram_id = ?""",
            (now, ticket_id, telegram_id),
        )
        return bool(found.rowcount)
