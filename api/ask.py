"""ИИ-консультант по кибербезопасности (Groq-агент) для сайта.

POST /api/ask  {"question": "Я ввёл данные карты на сайте, что делать?"}
Ответ: {"answer": "..."}
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishguard import agent  # noqa: E402

MAX_BODY = 20_000


async def _respond(send, status: int, obj: dict) -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"),
                            (b"access-control-allow-origin", b"*")]})
    await send({"type": "http.response.body", "body": json.dumps(obj, ensure_ascii=False).encode("utf-8")})


async def app(scope, receive, send):  # ASGI
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    if scope["type"] != "http":
        return
    if scope["method"] == "GET":
        await _respond(send, 200, {"enabled": agent.is_enabled(), "backend": agent.backend_name() or None})
        return
    if scope["method"] != "POST":
        await _respond(send, 405, {"error": "используйте POST"})
        return

    body = b""
    while True:
        msg = await receive()
        body += msg.get("body", b"")
        if len(body) > MAX_BODY:
            await _respond(send, 413, {"error": "слишком длинный вопрос"})
            return
        if not msg.get("more_body"):
            break
    try:
        question = str(json.loads(body or b"{}").get("question", "")).strip()
    except (json.JSONDecodeError, AttributeError):
        question = ""
    if not question:
        await _respond(send, 400, {"error": "пустой вопрос"})
        return
    if not agent.is_enabled():
        await _respond(send, 503, {"error": "ИИ-консультант не настроен (нет GROQ_API_KEY)"})
        return
    answer = await agent.agent_chat(question[:4000])
    if not answer:
        await _respond(send, 502, {"error": "ИИ-консультант не ответил, попробуйте ещё раз"})
        return
    await _respond(send, 200, {"answer": answer})
