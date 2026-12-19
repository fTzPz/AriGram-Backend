"""Offline inspection of an operator-created SQLite backup. No outbound traffic."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
import time

from arigram.catalog import Catalog
from arigram.vpn_access import ManagedVPN, Unavailable

TARGETS = ("fr-001", "mk-001")


class Snapshot:
    def __init__(self, path, db):
        if not path.is_file() or path.is_symlink() or any(
                Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal")):
            raise ValueError("Expected standalone SQLite backup")
        with closing(sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1",
                                     uri=True)) as source:
            source.backup(db)
        self.db = db
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema = OFF")
        db.execute("PRAGMA temp_store = MEMORY")

    @contextmanager
    def transaction(self, *, write=False):
        # The lease projection can create temporary credentials only in RAM.
        try:
            self.db.execute("BEGIN")
            yield self.db
        finally:
            self.db.rollback()


def inspect(path, env, now):
    with closing(sqlite3.connect(":memory:")) as db:
        store = Snapshot(path, db)
        catalog = Catalog(env.get("ARIGRAM_VPN_CATALOG"))
        founder = env.get("ARIGRAM_FOUNDER_TELEGRAM_ID")
        access = ManagedVPN(store, env.get("ARIGRAM_VPN_ACCESS_NODES"),
                            env.get("ARIGRAM_VPN_CREDENTIAL_KEY"), env.get("ARIGRAM_PUBLIC_ORIGIN"),
                            int(founder) if founder else None)
        reports = {r["id"]: r["state"] if (r["observed_at"] or 0) <= now + 10 else "UNKNOWN"
                   for r in catalog.list(store, now, control=True)}
        managed = {r["id"]: r["phase"] for r in access.node_status(now)}
        return {key.upper(): {"catalog": reports.get(key, "UNCONFIGURED"),
                              "lease": managed.get(key, "unconfigured"),
                              "tunnel": "NOT_RUN"} for key in TARGETS}


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    try:
        report = inspect(parser.parse_args().backup, os.environ, int(time.time()))
    except (OSError, sqlite3.Error, ValueError, Unavailable, OverflowError):
        print('{"status":"BLOCKED","reason":"Check standalone backup, schema and protected environment"}')
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
