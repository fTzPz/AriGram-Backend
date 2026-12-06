"""Create and verify AriGram SQLite snapshots."""

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import tempfile


def verify(db: sqlite3.Connection) -> None:
    if db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
        raise ValueError("The SQLite integrity check failed")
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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    backup = commands.add_parser("snapshot", help="Copy an AriGram database to a new file")
    backup.add_argument("destination", type=Path)
    backup.add_argument("--source", type=Path, default=Path(os.environ.get("ARIGRAM_DB", "data/arigram.sqlite3")))
    check = commands.add_parser("verify", help="Check an existing AriGram database copy")
    check.add_argument("source", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "snapshot":
            snapshot(args.source, args.destination)
        else:
            with closing(open_read_only(args.source)) as db:
                verify(db)
    except (OSError, sqlite3.Error, ValueError) as error:
        parser.exit(1, f"SQLite check failed. {error}\n")
    print("AriGram database verification passed.")


if __name__ == "__main__":
    main()
