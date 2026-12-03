"""REST API проверок — «инструмент» для ИИ-агента и других сервисов.

POST /api/check
    {"type": "url",  "value": "https://kaspl.kz/login"}
    {"type": "text", "value": "Ваша карта заблокирована..."}
    {"type": "file", "filename": "invoice.pdf.exe", "data_base64": "..."}
    {"type": "image" | "video", "filename": "...", "data_base64": "..."}
    необязательно: "online": false — без сетевых проверок (быстрее)
                   "agent": true — добавить «второе мнение» ИИ-агента (Groq), если он настроен
Ответ: Verdict.to_dict() — {"level", "score", "reasons", "details", "children", ...}

GET /api/check — описание API.
Если задана переменная CHECK_API_KEY, нужен заголовок Authorization: Bearer <ключ>.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hmac
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishguard import agent  # noqa: E402
from phishguard.file_analyzer import analyze_file  # noqa: E402
from phishguard.media_analyzer import analyze_image, analyze_video, frames_for_llm  # noqa: E402
from phishguard.text_analyzer import analyze_text  # noqa: E402
from phishguard.url_analyzer import analyze_url  # noqa: E402

MAX_BODY = 6 * 1024 * 1024  # base64 до ~4,5 МБ файла (лимит тела запроса Vercel)

SPEC = {
    "service": "Anti_Stiller BOT / PhishGuard KZ — API проверки на фишинг",
    "endpoint": "POST /api/check",
    "types": ["url", "text", "file", "image", "video"],
    "request_examples": [
        {"type": "url", "value": "http://kaspl.kz/login"},
        {"type": "text", "value": "Kaspi: карта заблокирована, перейдите https://kaspi-unlock.top"},
        {"type": "file", "filename": "invoice.pdf.exe", "data_base64": "<base64>"},
    ],
    "response": {"level": "safe|suspicious|danger", "score": "0..1", "reasons": ["..."],
                 "details": {}, "children": ["вложенные проверки"]},
    "auth": "Authorization: Bearer <CHECK_API_KEY>, если ключ задан на сервере",
}


def run_check(req: dict):
    """Выполнить проверку. Возвращает (Verdict, исходный ввод для агента, картинки для агента)."""
    kind = str(req.get("type", "")).lower()
    online = bool(req.get("online", True))
    if kind in ("url", "text"):
        value = str(req.get("value", "")).strip()
        if not value:
            raise ValueError("поле value пустое")
        v = analyze_url(value, online) if kind == "url" else analyze_text(value, online)
        return v, value, None
    elif kind in ("file", "image", "video"):
        try:
            data = base64.b64decode(req.get("data_base64", ""), validate=True)
        except (binascii.Error, ValueError, TypeError):
            raise ValueError("data_base64 не является корректным base64") from None
        name = str(req.get("filename") or {"image": "image.jpg", "video": "video.mp4"}.get(kind, "file"))
        if kind == "image":
            v = analyze_image(data, name)
            return v, name, [data] if v.final_score < 0.9 else None
        if kind == "video":
            v = analyze_video(data, name)
            return v, name, [f for f, _ in frames_for_llm(v)]
        return analyze_file(data, name, req.get("mime"), True), name, None
    raise ValueError("type должен быть одним из: url, text, file, image, video")


async def _respond(send, status: int, obj: dict) -> None:
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"),
                            (b"access-control-allow-origin", b"*")]})
    await send({"type": "http.response.body", "body": body})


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
        await _respond(send, 200, SPEC)
        return
    if scope["method"] != "POST":
        await _respond(send, 405, {"error": "используйте POST"})
        return

    key = os.getenv("CHECK_API_KEY", "").strip()
    if key:
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        if not hmac.compare_digest(headers.get("authorization", ""), f"Bearer {key}"):
            await _respond(send, 401, {"error": "нужен заголовок Authorization: Bearer <CHECK_API_KEY>"})
            return

    body = b""
    while True:
        msg = await receive()
        body += msg.get("body", b"")
        if len(body) > MAX_BODY:
            await _respond(send, 413, {"error": "слишком большой запрос"})
            return
        if not msg.get("more_body"):
            break
    try:
        req = json.loads(body or b"{}")
        if not isinstance(req, dict):
            raise ValueError("ожидается JSON-объект")
        v, raw, images = await asyncio.to_thread(run_check, req)
    except (ValueError, json.JSONDecodeError) as e:
        await _respond(send, 400, {"error": str(e)})
        return
    if req.get("agent") and agent.is_enabled():
        v.merge_ai(await agent.agent_assess(v, raw, images))
    result = v.to_dict()
    result["agent"] = agent.backend_name() if req.get("agent") and agent.is_enabled() else None
    await _respond(send, 200, result)


# Модели грузятся в фоне сразу при старте функции, пока Vercel принимает первый запрос.
from phishguard.text_analyzer import warmup_in_background  # noqa: E402

warmup_in_background()
