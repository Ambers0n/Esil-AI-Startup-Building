"""PhishGuard KZ — Telegram-бот для проверки ссылок, сообщений, файлов, фото и видео на фишинг.

Запуск:  python bot.py   (токен берётся из переменной BOT_TOKEN или файла .env)
"""

from __future__ import annotations

import asyncio
import hashlib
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
from aiogram.enums import ChatAction, ChatMemberStatus, ChatType, ParseMode
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError
from aiogram.filters import JOIN_TRANSITION, PROMOTED_TRANSITION, ChatMemberUpdatedFilter, Command, CommandStart
from aiogram.types import (
    BotCommand,
    BotCommandScopeAllGroupChats,
    BotCommandScopeAllPrivateChats,
    ChatMemberUpdated,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InlineQuery,
    InlineQueryResultArticle,
    InlineQueryResultsButton,
    InputTextMessageContent,
    LinkPreviewOptions,
    Message,
)
from dotenv import load_dotenv

from phishguard import agent, llm
from phishguard.file_analyzer import analyze_file
from phishguard.media_analyzer import analyze_image, analyze_video, frames_for_llm
from phishguard.report import ICON, TITLE, format_verdict
from phishguard.text_analyzer import analyze_text
from phishguard.url_analyzer import analyze_url
from phishguard.url_features import extract_urls
from phishguard.verdict import DANGER, Verdict

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("phishguard.bot")

MAX_DOWNLOAD = 20 * 1024 * 1024  # лимит Telegram Bot API на скачивание файлов
STATS: Counter = Counter()
STARTED = time.time()

dp = Dispatcher()

START_TEXT = (
    "🛡 <b>Anti_Stiller</b> — ИИ-помощник, который проверяет, не пытаются ли вас обмануть.\n\n"
    "Просто отправьте или перешлите мне:\n"
    "🔗 <b>ссылку</b> — проверю домен, редиректы, страницу и возраст сайта\n"
    "💬 <b>подозрительное сообщение</b> (SMS, WhatsApp, Telegram) — распознаю схемы мошенников\n"
    "📎 <b>файл</b> — найду вирусные расширения, макросы, скрытые программы, опасные ссылки внутри\n"
    "🖼 <b>фото / скриншот</b> — найду QR-коды и признаки фейковых страниц\n"
    "🎬 <b>видео</b> — проверю, что это действительно видео, и найду QR-коды и скам в кадрах\n"
    "🎤 <b>голосовое</b> — распознаю речь и проверю на приёмы телефонных мошенников\n\n"
    "❓ <b>/ask вопрос</b> — спросить ИИ-консультанта (например: «я ввёл данные карты на сайте, что делать?»)\n"
    "Отвечу за несколько секунд: 🟢 безопасно · 🟡 подозрительно · 🔴 опасно — с объяснением и советом.\n\n"
    "/help — примеры  ·  /about — как это работает\n\n"
    "👥 <b>Защита чатов</b>: добавьте меня в группу — буду проверять ссылки, файлы и QR-коды "
    "и предупреждать участников о мошенниках.\n"
    "💬 <b>В любом чате</b>: напишите <code>@{username} ссылка или текст</code> — и отправьте результат проверки собеседнику."
)

GROUP_HELLO = (
    "🛡 <b>Anti_Stiller</b> защищает этот чат.\n\n"
    "Я молча проверяю ссылки, файлы, фото с QR-кодами и подозрительные сообщения и пишу, "
    "только если нашёл угрозу.\n\n"
    "<b>Команды</b>\n"
    "/check — ответьте этой командой на сообщение, чтобы проверить его подробно (в том числе видео и голосовые)\n"
    "<code>/check текст или ссылка</code> — проверить напрямую\n"
    "/mode — режим защиты (для администраторов)\n"
    "/ask вопрос — спросить ИИ-консультанта"
)

GROUP_TYPES = {ChatType.GROUP, ChatType.SUPERGROUP}
DEFAULT_MODE = "warn"
MODES = {
    "warn": "предупреждать о подозрительных и опасных сообщениях",
    "danger": "предупреждать только об опасных",
    "strict": "удалять опасные сообщения (нужно право администратора «Удаление сообщений»)",
    "off": "не проверять автоматически, только по /check",
}
# Режимы хранятся в памяти процесса: на Vercel после «холодного старта» возвращается режим по умолчанию.
CHAT_MODE: dict[int, str] = {}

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
        "<b>Как работает Anti_Stiller</b>\n\n"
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
    v.merge_ai(res)


async def _reply(message: Message, status: Message, v: Verdict, raw: str = "", images: list[bytes] | None = None) -> None:
    # ИИ-агент (Groq или внешний AGENT_API_URL) — «второе мнение» поверх ML и правил.
    if agent.is_enabled():
        res = await agent.agent_assess(v, raw or v.target, images)
        v.merge_ai(res)
    STATS[v.kind] += 1
    STATS[v.level] += 1
    await status.edit_text(format_verdict(v), disable_web_page_preview=True)


# ------------------------------------------------------------------ команды

@dp.message(CommandStart())
async def cmd_start(message: Message) -> None:
    if message.chat.type in GROUP_TYPES:
        await message.answer(GROUP_HELLO)
        return
    me = await message.bot.me()
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="➕ Добавить в группу",
                              url=f"https://t.me/{me.username}?startgroup=protect&admin=delete_messages")],
        [InlineKeyboardButton(text="💬 Проверить в любом чате", switch_inline_query="")],
    ])
    await message.answer(START_TEXT.format(username=me.username), reply_markup=kb)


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


# ------------------------------------------------------ интеграция в чаты

async def check_message(message: Message) -> None:
    """Полная проверка любого сообщения: тем же путём, что и в личном чате."""
    if message.photo:
        await on_photo(message)
    elif message.video or message.video_note or message.animation:
        await on_video(message)
    elif message.document:
        await on_document(message)
    elif message.voice or message.audio:
        await on_voice(message)
    elif message.text or message.caption:
        await check_text(message, message.text or message.caption)
    else:
        await message.reply("В этом сообщении нечего проверять: пришлите ссылку, текст, файл, фото, видео или голосовое.")


@dp.message(Command("check"))
async def cmd_check(message: Message) -> None:
    arg = (message.text or "").partition(" ")[2].strip()
    if arg:
        await check_text(message, arg)
        return
    me = await message.bot.me()
    target = message.reply_to_message
    if target is not None and target.from_user and target.from_user.id == me.id:
        await message.reply("Это моё сообщение. Ответьте /check на сообщение с подозрительной ссылкой, "
                            "текстом или файлом.")
        return
    if target is not None and _has_content(target):
        await check_message(target.as_(message.bot))
        return
    # Сообщение, на которое ответили, может не прийти целиком (режим приватности, ответ с цитатой,
    # ответ из другого чата). Берём то, что Telegram всё-таки передал: цитату и ссылку из превью.
    parts = []
    if message.quote and message.quote.text:
        parts.append(message.quote.text)
    ext = message.external_reply
    if ext and ext.link_preview_options and ext.link_preview_options.url:
        parts.append(ext.link_preview_options.url)
    if target is not None and target.link_preview_options and target.link_preview_options.url:
        parts.append(target.link_preview_options.url)
    if parts:
        await check_text(message, "\n".join(dict.fromkeys(parts)))
        return
    hint = ""
    if message.chat.type in GROUP_TYPES and not me.can_read_all_group_messages:
        hint = ("\n\n⚙️ Сейчас Telegram не показывает мне сообщения участников, поэтому я не вижу, на что вы "
                "ответили, и не могу проверять чат автоматически. Назначьте меня администратором группы "
                "(достаточно права «Удаление сообщений») — и всё заработает.")
    await message.reply("Не вижу сообщение, которое нужно проверить. Ответьте командой /check на сообщение "
                        "со ссылкой или файлом, или напишите <code>/check ссылка или текст</code>." + hint)


def _has_content(m: Message) -> bool:
    return bool(m.text or m.caption or m.photo or m.video or m.video_note or m.animation
                or m.document or m.voice or m.audio)


async def _is_admin(message: Message) -> bool:
    if message.sender_chat and message.sender_chat.id == message.chat.id:
        return True  # анонимный администратор
    if not message.from_user:
        return False
    member = await message.bot.get_chat_member(message.chat.id, message.from_user.id)
    return member.status in (ChatMemberStatus.ADMINISTRATOR, ChatMemberStatus.CREATOR)


@dp.message(Command("mode"))
async def cmd_mode(message: Message) -> None:
    if message.chat.type not in GROUP_TYPES:
        await message.answer("Режимы защиты работают в группах. Добавьте меня в группу — /start.")
        return
    arg = (message.text or "").partition(" ")[2].strip().lower()
    current = CHAT_MODE.get(message.chat.id, DEFAULT_MODE)
    if arg not in MODES:
        lines = [f"{'▸' if k == current else '·'} <code>/mode {k}</code> — {d}" for k, d in MODES.items()]
        await message.reply(f"Текущий режим: <b>{current}</b>\n\n" + "\n".join(lines))
        return
    if not await _is_admin(message):
        await message.reply("Менять режим защиты могут только администраторы чата.")
        return
    CHAT_MODE[message.chat.id] = arg
    await message.reply(f"✅ Режим <b>{arg}</b>: {MODES[arg]}.")


@dp.my_chat_member(ChatMemberUpdatedFilter(member_status_changed=JOIN_TRANSITION))
async def on_added_to_chat(event: ChatMemberUpdated) -> None:
    if event.chat.type not in GROUP_TYPES:
        return
    me = await event.bot.me()
    note = ""
    if not me.can_read_all_group_messages and event.new_chat_member.status != ChatMemberStatus.ADMINISTRATOR:
        note = ("\n\n⚙️ Сейчас я вижу только команды. Чтобы проверять все сообщения автоматически, "
                "назначьте меня администратором (достаточно права «Удаление сообщений»).")
    await event.bot.send_message(event.chat.id, GROUP_HELLO + note)


@dp.my_chat_member(ChatMemberUpdatedFilter(member_status_changed=PROMOTED_TRANSITION))
async def on_promoted(event: ChatMemberUpdated) -> None:
    if event.chat.type not in GROUP_TYPES:
        return
    await event.bot.send_message(
        event.chat.id,
        "✅ Теперь я администратор и вижу все сообщения: ссылки, файлы и QR-коды проверяю автоматически "
        "и предупреждаю, только если нашёл угрозу. Режим защиты — /mode.")


async def _group_scan(message: Message) -> tuple[Verdict, str] | None:
    """Быстрая «тихая» проверка сообщения в группе. None — проверять нечего."""
    text = message.text or message.caption or ""
    if message.document:
        doc = message.document
        if doc.file_size and doc.file_size > MAX_DOWNLOAD:
            return None
        data = await _download(message.bot, doc.file_id, doc.file_size) or b""
        name, mime = doc.file_name or "file", doc.mime_type or ""
        if mime.startswith("image/") and name.lower().endswith((".jpg", ".jpeg", ".png", ".webp", ".bmp")):
            v = await asyncio.to_thread(analyze_image, data, name)
        else:
            v = await asyncio.to_thread(analyze_file, data, name, mime, True)
    elif message.photo:
        ph = message.photo[-1]
        data = await _download(message.bot, ph.file_id, ph.file_size) or b""
        v = await asyncio.to_thread(analyze_image, data, "photo.jpg")
    elif text and not text.startswith("/"):
        urls = extract_urls(text)
        if not urls and len(text) < 25:
            return None  # короткие реплики без ссылок не трогаем
        if len(urls) == 1 and len(text.strip()) <= len(urls[0]) + 3:
            v = await asyncio.to_thread(analyze_url, urls[0], True)
        else:
            v = await asyncio.to_thread(analyze_text, text, True)
        return v, text
    else:
        return None  # видео и голосовые в группе — только по /check
    if text:
        v.children.append(await asyncio.to_thread(analyze_text, text, True))
    return v, text or v.target


@dp.message(F.chat.type.in_(GROUP_TYPES))
async def on_group_message(message: Message) -> None:
    if message.from_user and message.from_user.is_bot:
        return
    mode = CHAT_MODE.get(message.chat.id, DEFAULT_MODE)
    if mode == "off":
        return
    try:
        res = await _group_scan(message)
    except Exception:
        log.exception("group scan failed")
        return
    if res is None:
        return
    v, raw = res
    threshold = 0.35 if mode == "warn" else 0.7
    if v.final_score < threshold:
        return
    if agent.is_enabled():
        v.merge_ai(await agent.agent_assess(v, raw))
        if v.final_score < threshold:
            return
    STATS[v.kind] += 1
    STATS[v.level] += 1
    who = html_escape(message.from_user.full_name) if message.from_user else "отправителя"
    report = format_verdict(v)
    if mode == "strict" and v.level == DANGER:
        try:
            await message.delete()
            await message.answer(f"🛡 Удалил опасное сообщение от {who}.\n\n{report}", disable_web_page_preview=True)
            return
        except (TelegramBadRequest, TelegramForbiddenError):
            report += "\n\n<i>Не смог удалить сообщение: дайте мне право «Удаление сообщений».</i>"
    await message.reply(f"⚠️ Осторожно: сообщение от {who} похоже на мошенничество.\n\n{report}",
                        disable_web_page_preview=True)


@dp.inline_query()
async def on_inline(query: InlineQuery) -> None:
    """Inline-режим: @бот <ссылка или текст> в любом чате — карточка с вердиктом."""
    text = query.query.strip()
    hint = InlineQueryResultsButton(text="Как пользоваться Anti_Stiller", start_parameter="inline")
    if len(text) < 4:
        await query.answer([], cache_time=5, button=hint)
        return
    urls = extract_urls(text)
    if len(urls) == 1 and len(text) <= len(urls[0]) + 3:
        fn, arg = analyze_url, urls[0]
    else:
        fn, arg = analyze_text, text
    try:  # у inline-запроса мало времени: онлайн-проверки ограничиваем, иначе — офлайн (ML + правила)
        v = await asyncio.wait_for(asyncio.to_thread(fn, arg, True), timeout=7)
    except asyncio.TimeoutError:
        v = await asyncio.to_thread(fn, arg, False)
    STATS["inline"] += 1
    STATS[v.level] += 1
    reason = v.reasons[0] if v.reasons else "Явных признаков угрозы нет"
    result = InlineQueryResultArticle(
        id=hashlib.sha256(text.encode()).hexdigest()[:32],
        title=f"{ICON[v.level]} {TITLE[v.level]} · риск {v.final_score:.0%}",
        description=reason[:120],
        input_message_content=InputTextMessageContent(
            message_text=format_verdict(v), parse_mode=ParseMode.HTML,
            link_preview_options=LinkPreviewOptions(is_disabled=True)),
    )
    await query.answer([result], cache_time=300, is_personal=False, button=hint)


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


async def setup_bot(bot: Bot) -> None:
    """Команды и описание бота. Вызывается при запуске polling и из scripts/set_webhook.py."""
    private = [
        BotCommand(command="start", description="Что умеет бот"),
        BotCommand(command="help", description="Примеры для проверки"),
        BotCommand(command="check", description="Проверить ссылку или текст"),
        BotCommand(command="ask", description="Спросить ИИ-консультанта"),
        BotCommand(command="about", description="Как работает ИИ"),
        BotCommand(command="stats", description="Статистика проверок"),
    ]
    group = [
        BotCommand(command="check", description="Проверить сообщение (ответом) или текст"),
        BotCommand(command="mode", description="Режим защиты чата (админы)"),
        BotCommand(command="ask", description="Спросить ИИ-консультанта"),
        BotCommand(command="help", description="Примеры для проверки"),
    ]
    await bot.set_my_commands(private)
    await bot.set_my_commands(private, scope=BotCommandScopeAllPrivateChats())
    await bot.set_my_commands(group, scope=BotCommandScopeAllGroupChats())
    await bot.set_my_description(
        "Anti_Stiller проверяет ссылки, сообщения, файлы, фото, видео и голосовые на фишинг и мошенничество "
        "с помощью ИИ. Перешлите подозрительное сообщение, добавьте бота в группу или напишите @бот в любом чате."
    )
    await bot.set_my_short_description("ИИ-проверка ссылок, файлов и сообщений на фишинг. Работает в группах 🛡")


async def main() -> None:
    token = os.getenv("BOT_TOKEN", "").strip()
    if not token:
        raise SystemExit("Не задан BOT_TOKEN (переменная окружения или файл .env)")
    from phishguard.text_analyzer import warmup_in_background
    warmup_in_background()
    bot = Bot(token, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    await setup_bot(bot)
    me = await bot.get_me()
    log.info("Бот @%s запущен. Claude: %s · Агент: %s · inline: %s · видит все сообщения в группах: %s",
             me.username, "вкл" if llm.is_enabled() else "выкл", agent.backend_name() or "выкл",
             "вкл" if me.supports_inline_queries else "выкл (BotFather → /setinline)",
             "да" if me.can_read_all_group_messages else "нет (privacy mode, нужен админ)")
    await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())


if __name__ == "__main__":
    asyncio.run(main())
