"""Переключить бота в режим webhook (Vercel) или обратно в polling.

    python scripts/set_webhook.py https://<project>.vercel.app   # включить webhook
    python scripts/set_webhook.py --delete                        # вернуть polling (python bot.py)
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aiogram import Bot  # noqa: E402
from dotenv import load_dotenv  # noqa: E402

from api.webhook import webhook_secret  # noqa: E402
from bot import dp, setup_bot  # noqa: E402


async def main() -> None:
    load_dotenv(ROOT / ".env")
    token = os.environ["BOT_TOKEN"].strip()
    bot = Bot(token)
    try:
        if len(sys.argv) > 1 and sys.argv[1] == "--delete":
            await bot.delete_webhook()
            print("Webhook удалён — можно запускать python bot.py")
        else:
            base = sys.argv[1].rstrip("/")
            await bot.set_webhook(f"{base}/api/webhook", secret_token=webhook_secret(token),
                                  allowed_updates=dp.resolve_used_update_types(), drop_pending_updates=True)
            await setup_bot(bot)
            info = await bot.get_webhook_info()
            print("Webhook:", info.url, "| ожидающих обновлений:", info.pending_update_count)
            me = await bot.get_me()
            print("inline-режим:", "включён" if me.supports_inline_queries else "выключен (BotFather -> /setinline)")
    finally:
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
