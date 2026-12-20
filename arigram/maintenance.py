"""Create and verify AriGram SQLite snapshots."""

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile

from arigram.schema import APPLICATION_ID, SCHEMA_VERSION, verify_schema


def verify(db: sqlite3.Connection) -> None:
    if tuple(db.execute("PRAGMA integrity_check(1)").fetchone()) != ("ok",):
        raise ValueError("The SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("The SQLite foreign key check failed")
    if (db.execute("PRAGMA application_id").fetchone()[0] not in (0, APPLICATION_ID)
            or db.execute("PRAGMA user_version").fetchone()[0] not in (0, SCHEMA_VERSION)):
        raise ValueError("The SQLite identity or version is incompatible")
    tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if not {"users", "sessions", "orders", "payments"}.issubset(tables):
        raise ValueError("The file does not contain an AriGram database")


def open_read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True, timeout=5)


def snapshot(source: Path, destination: Path) -> None:
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("The snapshot destination already exists")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".arigram-backup-", dir=destination.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        with closing(open_read_only(source)) as src, closing(sqlite3.connect(temporary)) as target:
            # SQLite copies a consistent snapshot while the service is running.
            src.backup(target)
            verify(target)
        with temporary.open("rb") as file:
            os.fsync(file.fileno())
        # Publish only a verified copy, without replacing an existing backup.
        os.link(temporary, destination)
        folder = os.open(destination.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    finally:
        temporary.unlink(missing_ok=True)


def restore_candidate(source: Path, destination: Path) -> None:
    """Prepare a private upgraded copy; never overwrite or activate a database."""
    from arigram.store import Store

    if destination.exists() or destination.is_symlink():
        raise FileExistsError("The restore destination already exists")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".arigram-restore-", dir=destination.parent) as work:
        candidate = Path(work) / "candidate.sqlite3"
        snapshot(source, candidate)
        store = Store(candidate)
        with store.transaction(write=True) as db:
            # A restored copy is not allowed to revive old web authentication,
            # in-flight approvals or a node ACK from the time of the snapshot.
            for table in ("messenger_links", "sessions", "login_challenges", "oidc_challenges", "vpn_pairings",
                          "vpn_pairing_outcomes", "vpn_access_leases", "vpn_health",
                          "cloud_native_access", "bot_actions", "bot_conversations"):
                db.execute(f"DELETE FROM {table}")
            # Keep consumed webhook IDs so restoring a recent command cannot
            # create another invoice/ticket. Drop stale outgoing replies and leases.
            db.execute("UPDATE bot_updates SET responses='[]', sent_count=0, delivery_token=NULL, delivery_until=0")
            # A backup cannot prove that the owner still consents to syncing it.
            # Keep their recoverable document, require consent again, and reject
            # writes that were prepared against the snapshot's old revision.
            db.execute("UPDATE cloud_preferences SET enabled = 0, revision = revision + 1")
            verify_schema(db)
            verify(db)
        snapshot(candidate, destination)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    backup = commands.add_parser("snapshot", help="Copy an AriGram database to a new file")
    backup.add_argument("destination", type=Path)
    backup.add_argument("--source", type=Path, default=Path(os.environ.get("ARIGRAM_DB", "data/arigram.sqlite3")))
    check = commands.add_parser("verify", help="Check an existing AriGram database copy")
    check.add_argument("source", type=Path)
    restore = commands.add_parser("restore-candidate", help="Upgrade an isolated copy and reset temporary access state")
    restore.add_argument("source", type=Path)
    restore.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "snapshot":
            snapshot(args.source, args.destination)
        elif args.command == "restore-candidate":
            restore_candidate(args.source, args.destination)
        else:
            with closing(open_read_only(args.source)) as db:
                verify(db)
    except (OSError, sqlite3.Error, ValueError) as error:
        parser.exit(1, f"SQLite check failed. {error}\n")
    print("AriGram database verification passed.")


if __name__ == "__main__":
    main()
