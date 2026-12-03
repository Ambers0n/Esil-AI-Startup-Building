"""Webhook-точка входа для Vercel (serverless).

Telegram присылает обновления POST-запросом на /api/webhook, функция обрабатывает
их тем же диспетчером, что и локальный бот (bot.py). GET возвращает статус.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aiogram import Bot  # noqa: E402
from aiogram.client.default import DefaultBotProperties  # noqa: E402
from aiogram.enums import ParseMode  # noqa: E402
from aiogram.types import Update  # noqa: E402

from bot import dp  # noqa: E402
from phishguard.text_analyzer import warmup_in_background  # noqa: E402

warmup_in_background()  # модели грузятся в фоне при холодном старте функции


def webhook_secret(token: str) -> str:
    """Секрет вебхука выводится из токена — отдельная переменная окружения не нужна."""
    return hashlib.sha256(("phishguard-webhook:" + token).encode()).hexdigest()[:48]


async def _respond(send, status: int, body: bytes, ctype: bytes = b"text/plain; charset=utf-8") -> None:
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", ctype)]})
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

    token = os.getenv("BOT_TOKEN", "").strip()
    if scope["method"] != "POST":
        status = "ok" if token else "BOT_TOKEN is not set"
        await _respond(send, 200, json.dumps({"service": "Anti_Stiller", "status": status}).encode(), b"application/json")
        return
    if not token:
        await _respond(send, 500, b"BOT_TOKEN is not set")
        return

    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    if not hmac.compare_digest(headers.get("x-telegram-bot-api-secret-token", ""), webhook_secret(token)):
        await _respond(send, 403, b"forbidden")
        return

    body = b""
    while True:
        msg = await receive()
        body += msg.get("body", b"")
        if not msg.get("more_body"):
            break

    bot = Bot(token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    try:
        update = Update.model_validate(json.loads(body), context={"bot": bot})
        await dp.feed_update(bot, update)
    except Exception as e:  # ответ 200, чтобы Telegram не повторял «сломанное» обновление бесконечно
        print(f"update failed: {type(e).__name__}: {e}")
    finally:
        await bot.session.close()
    await _respond(send, 200, b"ok")
