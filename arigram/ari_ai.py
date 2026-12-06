from typing import Annotated, Literal

import httpx
from pydantic import BaseModel, ConfigDict, StrictBool, StringConstraints

from arigram.store import Store

DAY = 86400
INSTRUCTIONS = {
    "draft": "Помоги развить идею пользователя в законченный черновик. Отвечай на языке ввода.",
    "rewrite": "Отредактируй собственный текст пользователя, сохраняя смысл и язык оригинала.",
    "summarize": "Кратко изложи основные мысли собственного текста пользователя на языке оригинала.",
}


class AssistantInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task: Literal["draft", "rewrite", "summarize"]
    text: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
    own_text: StrictBool


class Unavailable(Exception):
    pass


def reserve(store: Store, user_id: int, now: int, user_limit: int, global_limit: int) -> bool:
    day = now // DAY
    with store.transaction(write=True) as db:
        db.execute("DELETE FROM ai_usage WHERE day < ?", (day,))
        user_requests, total_requests = db.execute(
            """SELECT COALESCE(SUM(CASE WHEN telegram_id = ? THEN calls ELSE 0 END), 0),
                      COALESCE(SUM(calls), 0)
               FROM ai_usage WHERE day = ?""",
            (user_id, day),
        ).fetchone()
        if user_requests >= user_limit or total_requests >= global_limit:
            return False
        db.execute(
            """INSERT INTO ai_usage (day, telegram_id, calls) VALUES (?, ?, 1)
               ON CONFLICT(day, telegram_id) DO UPDATE SET calls = calls + 1""",
            (day, user_id),
        )
        return True


def generate(api_key: str, model: str, prompt: AssistantInput) -> str:
    try:
        response = httpx.post(
            "https://api.openai.com/v1/responses",
            headers={"Authorization": f"Bearer {api_key}"},
            json={
                "model": model,
                "instructions": INSTRUCTIONS[prompt.task],
                "input": prompt.text,
                "max_output_tokens": 700,
                "store": False,
            },
            timeout=25,
        )
        response.raise_for_status()
        result = response.json()
        if result.get("status") != "completed":
            raise Unavailable
        texts = [
            part["text"] for item in result["output"] if item.get("type") == "message"
            for part in item["content"] if part.get("type") == "output_text"
        ]
        output = "\n".join(texts).strip()
    except (httpx.HTTPError, AttributeError, KeyError, ValueError, TypeError):
        raise Unavailable from None
    if not output:
        raise Unavailable
    return output
