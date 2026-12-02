"""PhishGuard KZ — Telegram-бот для проверки ссылок, сообщений, файлов, фото и видео на фишинг.

Запуск:  python bot.py   (токен берётся из переменной BOT_TOKEN или файла .env)
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import os
import time
from html import escape as html_escape
from collections import Counter
from pathlib import Path

from aiogram import Bot, Dispatcher, F
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ChatAction, ParseMode
from aiogram.filters import Command, CommandStart
from aiogram.types import BotCommand, Message
from dotenv import load_dotenv

from phishguard import agent, llm
from phishguard.file_analyzer import analyze_file
from phishguard.media_analyzer import analyze_image, analyze_video, frames_for_llm
from phishguard.report import format_verdict
from phishguard.text_analyzer import analyze_text
from phishguard.url_features import extract_urls
from phishguard.verdict import Verdict

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("phishguard.bot")

MAX_DOWNLOAD = 20 * 1024 * 1024  # лимит Telegram Bot API на скачивание файлов
STATS: Counter = Counter()
STARTED = time.time()

dp = Dispatcher()

START_TEXT = (
    "🛡 <b>PhishGuard KZ</b> — ИИ-помощник, который проверяет, не пытаются ли вас обмануть.\n\n"
    "Просто отправьте или перешлите мне:\n"
    "🔗 <b>ссылку</b> — проверю домен, редиректы, страницу и возраст сайта\n"
    "💬 <b>подозрительное сообщение</b> (SMS, WhatsApp, Telegram) — распознаю схемы мошенников\n"
    "📎 <b>файл</b> — найду вирусные расширения, макросы, скрытые программы, опасные ссылки внутри\n"
    "🖼 <b>фото / скриншот</b> — найду QR-коды и признаки фейковых страниц\n"
    "🎬 <b>видео</b> — проверю, что это действительно видео, и найду QR-коды и скам в кадрах\n"
    "🎤 <b>голосовое</b> — распознаю речь и проверю на приёмы телефонных мошенников\n\n"
    "❓ <b>/ask вопрос</b> — спросить ИИ-консультанта (например: «я ввёл данные карты на сайте, что делать?»)\n"
    "Отвечу за несколько секунд: 🟢 безопасно · 🟡 подозрительно · 🔴 опасно — с объяснением и советом.\n\n"
    "/help — примеры  ·  /about — как это работает"
)

HELP_TEXT = (
    "<b>Примеры для проверки</b> (скопируйте и отправьте):\n\n"
    "<code>http://kaspl.kz/login</code>\n"
    "<code>https://kaspi.kz.bonus-oplata.xyz/verify.php</code>\n"
    "<code>Вам положена компенсация 85000 тг от государства. Получите на https://egov-vyplata.top</code>\n"
    "<code>Мама, это мой новый номер, срочно переведи 50000 тг на Kaspi</code>\n"
    "<code>https://kaspi.kz</code> — а это настоящий сайт\n\n"
    "Можно пересылать сообщения из других чатов, отправлять документы (до 20 МБ), фото и видео."
)


def _about_text() -> str:
    try:
        m = json.loads((ROOT / "models" / "metrics.json").read_text(encoding="utf-8"))
        url_acc = m["url"]["report"]["accuracy"]
        txt_acc = m["text"]["report"]["accuracy"]
        metrics = f"• модель ссылок: точность {url_acc:.1%}, ROC-AUC {m['url']['roc_auc']}\n" \
                  f"• модель сообщений: точность {txt_acc:.1%} на незнакомых шаблонах, ROC-AUC {m['text']['roc_auc']}\n"
    except Exception:
        metrics = ""
    return (
        "<b>Как работает PhishGuard KZ</b>\n\n"
        "1️⃣ <b>ML-модель ссылок</b> (Gradient Boosting, 29 признаков): тайпсквоттинг брендов Kaspi/Halyk/eGov, "
        "подозрительные зоны, IP-адреса, punycode, поддомены и др.\n"
        "2️⃣ <b>ML-модель сообщений</b> (TF-IDF + логистическая регрессия) на русском, казахском и английском + "
        "правила социальной инженерии (коды из SMS, «безопасный счёт», выигрыши, выплаты).\n"
        "3️⃣ <b>Онлайн-проверки</b>: раскрытие редиректов, анализ страницы (формы пароля и карты), возраст домена (RDAP).\n"
        "4️⃣ <b>Статический анализ файлов</b>: реальный тип по сигнатуре, двойные расширения, макросы, JavaScript в PDF, "
        "фишинговые HTML/SVG, архивы с программами, APK.\n"
        "5️⃣ <b>Компьютерное зрение</b>: поиск QR-кодов (квишинг) на фото и в кадрах видео.\n"
        f"6️⃣ <b>LLM Claude</b> — ИИ-аналитик для скриншотов и сложных случаев: {'включён ✅' if llm.is_enabled() else 'не подключён'}.\n"
        f"7️⃣ <b>ИИ-агент</b> ({agent.backend_name() or '—'}): {'подключён ✅' if agent.is_enabled() else 'не подключён'} — "
        "перепроверяет результат, сам вызывает проверку ссылок и текстов, смотрит скриншоты, распознаёт голосовые (Whisper).\n\n"
        f"{metrics}"
        "Модели обучены на синтетических данных. Бот не хранит ваши файлы и сообщения.\n"
        "Хакатон Esil AI: Startup Building · трек AI for IT"
    )


async def _download(bot: Bot, file_id: str, size: int | None) -> bytes | None:
    if size and size > MAX_DOWNLOAD:
        return None
    buf = io.BytesIO()
    await bot.download(file_id, destination=buf)
    return buf.getvalue()


def _context(v: Verdict) -> str:
    lines = [f"Итоговый риск по правилам и ML: {v.final_score:.2f}"] + [f"- {r}" for r in v.reasons[:8]]
    for c in v.children[:5]:
        lines.append(f"Вложенная проверка {c.kind} {c.target}: {c.final_score:.2f}; " + "; ".join(c.reasons[:3]))
    return "\n".join(lines)


def _merge_llm(v: Verdict, res: dict | None) -> None:
    """ИИ-мнение может повысить риск, но не понижает найденные технические угрозы ниже «подозрительно»."""
    if not res:
        return
    v.ai_summary = (res.get("advice") or "") + (" Причины: " + "; ".join(res["reasons"][:3]) if res.get("reasons") else "")
    v.details["llm_score"] = res["score"]
    if res["score"] > v.score:
        v.score = round(0.5 * v.score + 0.5 * res["score"], 3) if v.score < 0.35 else max(v.score, res["score"] * 0.9)
    elif res["score"] < 0.2 and v.score < 0.5 and not v.children:
        v.score = round((v.score + res["score"]) / 2, 3)


async def _reply(message: Message, status: Message, v: Verdict, raw: str = "", images: list[bytes] | None = None) -> None:
    # ИИ-агент (Groq или внешний AGENT_API_URL) — «второе мнение» поверх ML и правил.
    if agent.is_enabled():
        res = await agent.agent_assess(v, raw or v.target, images)
        if res:
            prev = v.ai_summary
            _merge_llm(v, res)
            if prev:
                v.ai_summary = prev + " | Агент: " + (v.ai_summary or "")
    STATS[v.kind] += 1
    STATS[v.level] += 1
    await status.edit_text(format_verdict(v), disable_web_page_preview=True)


# ------------------------------------------------------------------ команды

@dp.message(CommandStart())
async def cmd_start(message: Message) -> None:
    await message.answer(START_TEXT)


@dp.message(Command("help"))
async def cmd_help(message: Message) -> None:
    await message.answer(HELP_TEXT)


@dp.message(Command("about"))
async def cmd_about(message: Message) -> None:
    await message.answer(_about_text())


@dp.message(Command("stats"))
async def cmd_stats(message: Message) -> None:
    up = int((time.time() - STARTED) / 60)
    total = sum(STATS[k] for k in ("url", "text", "file", "image", "video", "voice"))
    await message.answer(
        f"📊 С момента запуска ({up} мин): проверок — {total}\n"
        f"🔴 опасных: {STATS['danger']} · 🟡 подозрительных: {STATS['suspicious']} · 🟢 безопасных: {STATS['safe']}"
    )


# --------------------------------------------------------------- проверки

async def check_text(message: Message, text: str) -> None:
    status = await message.reply("🔎 Проверяю…")
    await message.bot.send_chat_action(message.chat.id, ChatAction.TYPING)
    urls = extract_urls(text)
    only_url = len(urls) == 1 and len(text.strip()) <= len(urls[0]) + 3
    if only_url:
        from phishguard.url_analyzer import analyze_url
        v = await asyncio.to_thread(analyze_url, urls[0], True)
    else:
        v = await asyncio.to_thread(analyze_text, text, True)
    # Для одиночной «чистой» ссылки LLM не нужен; для сообщений и сомнительных ссылок — спрашиваем.
    if llm.is_enabled() and (not only_url or v.final_score >= 0.2):
        _merge_llm(v, await llm.llm_assess_text(text, _context(v)))
    await _reply(message, status, v, raw=text)


async def check_image(message: Message, data: bytes, name: str, caption: str | None) -> None:
    status = await message.reply("🔎 Проверяю изображение…")
    v = await asyncio.to_thread(analyze_image, data, name)
    if caption:
        v.children.append(await asyncio.to_thread(analyze_text, caption, True))
    if llm.is_enabled() and not v.details.get("real_type", "").startswith(("PE", "ELF")):
        mt = "image/png" if data[:4] == b"\x89PNG" else "image/jpeg"
        _merge_llm(v, await llm.llm_assess_images([(data, mt)], _context(v)))
    await _reply(message, status, v, raw=caption or name, images=[data] if v.final_score < 0.9 else None)


async def check_video(message: Message, data: bytes, name: str, caption: str | None) -> None:
    status = await message.reply("🔎 Проверяю видео: смотрю кадры…")
    v = await asyncio.to_thread(analyze_video, data, name)
    frames = frames_for_llm(v)
    if caption:
        v.children.append(await asyncio.to_thread(analyze_text, caption, True))
    if llm.is_enabled() and frames:
        _merge_llm(v, await llm.llm_assess_images(frames, _context(v)))
    await _reply(message, status, v, raw=caption or name, images=[f for f, _ in frames])


async def check_file(message: Message, data: bytes, name: str, mime: str | None, caption: str | None) -> None:
    status = await message.reply("🔎 Анализирую файл…")
    v = await asyncio.to_thread(analyze_file, data, name, mime, True)
    if caption:
        v.children.append(await asyncio.to_thread(analyze_text, caption, True))
    await _reply(message, status, v, raw=caption or name)


# --------------------------------------------------------------- хэндлеры

@dp.message(F.photo)
async def on_photo(message: Message) -> None:
    ph = message.photo[-1]
    data = await _download(message.bot, ph.file_id, ph.file_size)
    await check_image(message, data or b"", "photo.jpg", message.caption)


@dp.message(F.video | F.video_note | F.animation)
async def on_video(message: Message) -> None:
    media = message.video or message.video_note or message.animation
    if media.file_size and media.file_size > MAX_DOWNLOAD:
        await message.reply("⚠️ Видео больше 20 МБ — Telegram не даёт ботам скачивать такие файлы. Пришлите отрывок покороче.")
        return
    data = await _download(message.bot, media.file_id, media.file_size)
    await check_video(message, data or b"", getattr(media, "file_name", None) or "video.mp4", message.caption)


@dp.message(F.document)
async def on_document(message: Message) -> None:
    doc = message.document
    if doc.file_size and doc.file_size > MAX_DOWNLOAD:
        await message.reply("⚠️ Файл больше 20 МБ — Telegram не даёт ботам скачивать такие файлы.\n"
                            "Совет: не открывайте неожиданные большие файлы и архивы от незнакомцев.")
        return
    data = await _download(message.bot, doc.file_id, doc.file_size) or b""
    name, mime = doc.file_name or "file", doc.mime_type or ""
    low = name.lower()
    # Изображения и видео, отправленные «файлом», тоже смотрим глазами CV — но только если расширение безопасное.
    if mime.startswith("image/") and low.endswith((".jpg", ".jpeg", ".png", ".webp", ".bmp")):
        await check_image(message, data, name, message.caption)
    elif mime.startswith("video/") and low.endswith((".mp4", ".mov", ".webm", ".mkv", ".avi")):
        await check_video(message, data, name, message.caption)
    else:
        await check_file(message, data, name, mime, message.caption)


@dp.message(Command("ask"))
async def cmd_ask(message: Message) -> None:
    question = (message.text or "").partition(" ")[2].strip()
    if not question:
        await message.answer("Напишите вопрос после команды, например:\n<code>/ask мне позвонили из банка и просят код из SMS</code>")
        return
    if not agent.is_enabled():
        await message.answer("ИИ-консультант не подключён (нужен GROQ_API_KEY).")
        return
    status = await message.reply("🤖 Думаю…")
    await message.bot.send_chat_action(message.chat.id, ChatAction.TYPING)
    answer = await agent.agent_chat(question)
    await status.edit_text("🤖 " + html_escape(answer or "Не удалось получить ответ, попробуйте ещё раз.")[:4000],
                           disable_web_page_preview=True)


@dp.message(F.voice | F.audio)
async def on_voice(message: Message) -> None:
    media = message.voice or message.audio
    if not agent.is_enabled():
        await message.reply("Распознавание голосовых пока не подключено (нужен GROQ_API_KEY).")
        return
    if media.file_size and media.file_size > MAX_DOWNLOAD:
        await message.reply("⚠️ Аудио больше 20 МБ — пришлите отрывок покороче.")
        return
    status = await message.reply("🎤 Распознаю речь…")
    data = await _download(message.bot, media.file_id, media.file_size) or b""
    name = getattr(media, "file_name", None) or "voice.ogg"
    text = await agent.transcribe(data, name)
    if not text:
        await status.edit_text("Не удалось распознать речь в сообщении.")
        return
    v = await asyncio.to_thread(analyze_text, text, True)
    v.kind = "voice"
    v.details["transcript"] = text
    await _reply(message, status, v, raw=text)


@dp.message(F.text)
async def on_text(message: Message) -> None:
    await check_text(message, message.text)


@dp.message()
async def on_other(message: Message) -> None:
    await message.reply("Пришлите ссылку, текст сообщения, файл, фото или видео — я проверю их на фишинг. /help")


async def main() -> None:
    token = os.getenv("BOT_TOKEN", "").strip()
    if not token:
        raise SystemExit("Не задан BOT_TOKEN (переменная окружения или файл .env)")
    bot = Bot(token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    await bot.set_my_commands([
        BotCommand(command="start", description="Что умеет бот"),
        BotCommand(command="help", description="Примеры для проверки"),
        BotCommand(command="about", description="Как работает ИИ"),
        BotCommand(command="ask", description="Спросить ИИ-консультанта"),
        BotCommand(command="stats", description="Статистика проверок"),
    ])
    await bot.set_my_description(
        "PhishGuard KZ проверяет ссылки, сообщения, файлы, фото и видео на фишинг и мошенничество "
        "с помощью ИИ. Просто перешлите мне подозрительное сообщение."
    )
    await bot.set_my_short_description("ИИ-проверка ссылок, файлов и сообщений на фишинг 🛡")
    me = await bot.get_me()
    log.info("Бот @%s запущен. Claude: %s · Агент: %s", me.username, "вкл" if llm.is_enabled() else "выкл",
             agent.backend_name() or "выкл")
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
