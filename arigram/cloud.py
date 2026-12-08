"""Opt-in AriGram preferences. No credentials, entitlements or arbitrary blobs."""

import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator

from arigram.catalog import NodeId
from arigram.store import Store

Revision = Annotated[StrictInt, Field(ge=0, le=2**53 - 2)]


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid")

    theme: Literal["system", "light", "dark", "amoled"] = "dark"
    accent: Literal["violet", "blue", "teal", "rose"] = "violet"
    text_size: Literal["normal", "large", "larger"] = "normal"
    compact: StrictBool = False
    reduce_motion: StrictBool = False
    favorite_node_ids: Annotated[list[NodeId], Field(max_length=100)] = Field(default_factory=list)

    @field_validator("favorite_node_ids")
    @classmethod
    def unique_nodes(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("Duplicate favorite node")
        return sorted(value)


class Save(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: Revision
    consent: StrictBool
    preferences: Preferences


class Pause(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: Revision


class Conflict(Exception):
    pass


class ConsentRequired(Exception):
    pass


def _view(row) -> dict:
    if row is None:
        return {"schema_version": 1, "revision": 0, "enabled": False,
                "preferences": None, "updated_at": None}
    return {"schema_version": 1, "revision": row["revision"], "enabled": bool(row["enabled"]),
            "preferences": json.loads(row["document"]) if row["document"] is not None else None,
            "updated_at": row["updated_at"]}


def read(db, user_id: int) -> dict:
    return _view(db.execute("SELECT * FROM cloud_preferences WHERE telegram_id = ?", (user_id,)).fetchone())


def _write(db, user_id: int, revision: int, enabled: bool, document: str | None, now: int) -> dict:
    db.execute(
        """INSERT INTO cloud_preferences (telegram_id, revision, enabled, document, updated_at)
           VALUES (?, ?, ?, ?, ?) ON CONFLICT(telegram_id) DO UPDATE SET
           revision = excluded.revision, enabled = excluded.enabled,
           document = excluded.document, updated_at = excluded.updated_at""",
        (user_id, revision, int(enabled), document, now),
    )
    return read(db, user_id)


def save(store: Store, user_id: int, body: Save, now: int) -> dict:
    with store.transaction(write=True) as db:
        return save_in(db, user_id, body, now)


def save_in(db, user_id: int, body: Save, now: int) -> dict:
    """Use an existing write transaction, including native authorization."""
    if not body.consent:
        raise ConsentRequired
    document = body.preferences.model_dump()
    current = read(db, user_id)
    # A lost successful response can be retried, but cannot undo a pause or delete.
    if current["enabled"] and current["preferences"] == document and body.revision in (
        current["revision"], current["revision"] - 1,
    ):
        return current
    if body.revision != current["revision"]:
        raise Conflict
    return _write(db, user_id, body.revision + 1, True,
                  json.dumps(document, sort_keys=True, separators=(",", ":")), now)


def pause(store: Store, user_id: int, revision: int, now: int) -> dict:
    with store.transaction(write=True) as db:
        current = read(db, user_id)
        if not current["enabled"] and revision == current["revision"] - 1:
            return current
        if revision != current["revision"]:
            raise Conflict
        document = (json.dumps(current["preferences"], sort_keys=True, separators=(",", ":"))
                    if current["preferences"] is not None else None)
        return _write(db, user_id, revision + 1, False, document, now)


def delete(store: Store, user_id: int, revision: int, now: int) -> dict:
    with store.transaction(write=True) as db:
        current = read(db, user_id)
        if current["preferences"] is None and revision == current["revision"] - 1:
            return current
        if revision != current["revision"]:
            raise Conflict
        # Keep only a version tombstone. An offline device must fetch it and obtain
        # new consent instead of recreating deleted preferences with an old write.
        return _write(db, user_id, revision + 1, False, None, now)
