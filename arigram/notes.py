from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints

from arigram.store import Store

NoteId = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]
Revision = Annotated[StrictInt, Field(ge=0, le=2**53 - 2)]
MAX_NOTES = 100


class NoteInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    body: Annotated[str, StringConstraints(max_length=4000)]
    revision: Revision


class Conflict(Exception):
    pass


class LimitReached(Exception):
    pass


class NotFound(Exception):
    pass


def list_owned(db, user_id: int) -> list[dict]:
    rows = db.execute(
        """SELECT id, title, body, revision, updated_at FROM personal_notes
           WHERE telegram_id = ? AND deleted = 0 ORDER BY updated_at DESC, id""",
        (user_id,),
    )
    return [dict(row) for row in rows]


def save(store: Store, user_id: int, note_id: str, note: NoteInput, now: int) -> dict:
    key = (user_id, note_id)
    with store.transaction(write=True) as db:
        row = db.execute(
            """SELECT id, title, body, revision, updated_at, deleted FROM personal_notes
               WHERE telegram_id = ? AND id = ?""",
            key,
        ).fetchone()
        if row is not None:
            if row["deleted"]:
                raise NotFound
            if row["title"] == note.title and row["body"] == note.body and (
                note.revision == row["revision"] or note.revision + 1 == row["revision"]
            ):
                return {name: row[name] for name in ("id", "title", "body", "revision", "updated_at")}
            if note.revision != row["revision"]:
                raise Conflict
            revision = note.revision + 1
            db.execute(
                """UPDATE personal_notes SET title = ?, body = ?, revision = ?, updated_at = ?
                   WHERE telegram_id = ? AND id = ?""",
                (note.title, note.body, revision, now, *key),
            )
        else:
            if note.revision != 0:
                raise NotFound
            count = db.execute(
                "SELECT COUNT(*) FROM personal_notes WHERE telegram_id = ? AND deleted = 0", (user_id,),
            ).fetchone()[0]
            if count >= MAX_NOTES:
                raise LimitReached
            revision = 1
            db.execute(
                """INSERT INTO personal_notes
                   (telegram_id, id, title, body, revision, updated_at) VALUES (?, ?, ?, ?, ?, ?)""",
                (*key, note.title, note.body, revision, now),
            )
        return {"id": note_id, "title": note.title, "body": note.body, "revision": revision, "updated_at": now}


def delete(store: Store, user_id: int, note_id: str, revision: int) -> None:
    with store.transaction(write=True) as db:
        removed = db.execute(
            """UPDATE personal_notes SET deleted = 1, title = '', body = ''
               WHERE telegram_id = ? AND id = ? AND revision = ? AND deleted = 0""",
            (user_id, note_id, revision),
        )
        if removed.rowcount:
            return
        if db.execute(
            "SELECT 1 FROM personal_notes WHERE telegram_id = ? AND id = ? AND deleted = 0", (user_id, note_id),
        ).fetchone():
            raise Conflict
