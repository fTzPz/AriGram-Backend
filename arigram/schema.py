"""Atomic, checked upgrades from the original additive AriGram schema."""

from functools import lru_cache
from pathlib import Path
import sqlite3

APPLICATION_ID = 0x41524947  # ARIG; excludes an unrelated SQLite file.
SCHEMA_VERSION = 1
SCHEMA_PATH = Path(__file__).with_name("schema.sql")
LEGACY_TABLES = {"users", "sessions", "orders", "payments"}


def _structure(db: sqlite3.Connection) -> dict:
    result = {}
    for kind, name in db.execute(
        "SELECT type, name FROM sqlite_master WHERE type IN ('table', 'index') "
        "AND name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ):
        # Names originate from our own schema, but still quote SQL identifiers.
        quoted = '"' + name.replace('"', '""') + '"'
        if kind == "table":
            result[(kind, name)] = (
                tuple(tuple(row)[1:] for row in db.execute(f"PRAGMA table_info({quoted})")),
                tuple(tuple(row) for row in db.execute(f"PRAGMA foreign_key_list({quoted})")),
                tuple(sorted(tuple(row)[1:] for row in db.execute(f"PRAGMA index_list({quoted})"))),
            )
        else:
            result[(kind, name)] = tuple(tuple(row) for row in db.execute(f"PRAGMA index_xinfo({quoted})"))
    return result


@lru_cache(maxsize=1)
def expected_structure() -> dict:
    db = sqlite3.connect(":memory:")
    try:
        db.executescript(SCHEMA_PATH.read_text())
        return _structure(db)
    finally:
        db.close()


def verify_schema(db: sqlite3.Connection) -> None:
    if db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID:
        raise ValueError("AriGram database identity is missing or incompatible")
    if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
        raise ValueError("AriGram database schema version is incompatible")
    actual = _structure(db)
    if any(actual.get(key) != shape for key, shape in expected_structure().items()):
        raise ValueError("AriGram database schema is incomplete or incompatible")


def initialize(db: sqlite3.Connection) -> None:
    application_id = db.execute("PRAGMA application_id").fetchone()[0]
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if application_id not in (0, APPLICATION_ID) or version not in (0, SCHEMA_VERSION):
        raise ValueError("Refusing an unrelated or newer database")
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if tables and not LEGACY_TABLES.issubset(tables):
        raise ValueError("Refusing an unrelated database")
    # journal_mode cannot be changed inside a transaction. The schema itself is
    # executed as one explicit transaction; executescript would otherwise commit
    # a preceding BEGIN and leave a partially applied upgrade after an error.
    db.execute("PRAGMA journal_mode=WAL")
    script = SCHEMA_PATH.read_text().replace("PRAGMA journal_mode = WAL;", "", 1)
    try:
        db.executescript("BEGIN IMMEDIATE;\n" + script)
        db.execute(f"PRAGMA application_id={APPLICATION_ID}")
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        verify_schema(db)
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("AriGram database has broken foreign keys")
        db.commit()
    except BaseException:
        db.rollback()
        raise
