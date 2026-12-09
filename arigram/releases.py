from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, field_validator

Platform = Literal["android", "windows"]


class Release(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: Platform
    version: Annotated[str, StringConstraints(pattern=r"^[0-9][A-Za-z0-9.+-]{0,40}$")]
    url: Annotated[str, StringConstraints(min_length=12, max_length=2048)]
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        if not value.isascii() or any(char.isspace() or ord(char) < 32 for char in value) or "\\" in value:
            raise ValueError("Invalid release URL")
        url = urlsplit(value)
        if url.scheme != "https" or not url.hostname or url.username is not None or not url.path:
            raise ValueError("Release requires an HTTPS URL without user info")
        if url.fragment or url.port not in (443, None):
            raise ValueError("Release must use standard HTTPS")
        return value


def load(value: str | None) -> list[Release]:
    if not value:
        return []
    if len(value.encode("utf-8")) > 16384:
        raise ValueError("Release manifest is too large")
    entries = TypeAdapter(Annotated[list[Release], Field(max_length=2)]).validate_json(value)
    if len({release.platform for release in entries}) != len(entries):
        raise ValueError("Release platforms must be unique")
    return entries
