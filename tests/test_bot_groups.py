"""Работа бота в группах и inline-режим (без сети и без Telegram)."""

import asyncio
from types import SimpleNamespace

import bot
from phishguard.text_analyzer import analyze_text
from phishguard.url_analyzer import analyze_url


def _offline(monkeypatch):
    monkeypatch.setattr(bot, "analyze_url", lambda u, online=True: analyze_url(u, online=False))
    monkeypatch.setattr(bot, "analyze_text", lambda t, online=True: analyze_text(t, online=False))
    monkeypatch.setattr(bot.agent, "is_enabled", lambda: False)


def _msg(text, replies):
    async def reply(t, **kw):
        replies.append(t)
    return SimpleNamespace(text=text, caption=None, document=None, photo=None,
                           chat=SimpleNamespace(id=-100, type=bot.ChatType.SUPERGROUP),
                           from_user=SimpleNamespace(is_bot=False, full_name="Test <User>"),
                           reply=reply)


def test_group_ignores_short_chat(monkeypatch):
    _offline(monkeypatch)
    replies = []
    asyncio.run(bot.on_group_message(_msg("привет всем", replies)))
    assert replies == []


def test_group_warns_on_phishing_link(monkeypatch):
    _offline(monkeypatch)
    replies = []
    asyncio.run(bot.on_group_message(_msg("https://kaspi.kz.bonus-oplata.xyz/verify.php", replies)))
    assert len(replies) == 1 and "Осторожно" in replies[0]
    assert "Test &lt;User&gt;" in replies[0]  # имя экранировано


def test_group_mode_off(monkeypatch):
    _offline(monkeypatch)
    bot.CHAT_MODE[-100] = "off"
    try:
        replies = []
        asyncio.run(bot.on_group_message(_msg("https://kaspi.kz.bonus-oplata.xyz/verify.php", replies)))
        assert replies == []
    finally:
        bot.CHAT_MODE.pop(-100, None)


def test_inline_returns_verdict_card(monkeypatch):
    _offline(monkeypatch)
    answers = []

    async def answer(results, **kw):
        answers.append((results, kw))

    q = SimpleNamespace(query="http://kaspl.kz/login", answer=answer)
    asyncio.run(bot.on_inline(q))
    results, kw = answers[0]
    assert len(results) == 1
    assert "риск" in results[0].title
    assert kw["button"].start_parameter == "inline"


def test_used_update_types():
    assert {"message", "inline_query", "my_chat_member"} <= set(bot.dp.resolve_used_update_types())


def _check_msg(replies, checked, **kw):
    async def reply(t, **_):
        replies.append(t)

    async def me():
        return SimpleNamespace(id=1, can_read_all_group_messages=False)

    base = dict(text="/check", reply_to_message=None, quote=None, external_reply=None,
                chat=SimpleNamespace(id=-100, type=bot.ChatType.SUPERGROUP), reply=reply,
                bot=SimpleNamespace(me=me))
    base.update(kw)
    return SimpleNamespace(**base)


def test_check_uses_link_preview_when_reply_is_hidden(monkeypatch):
    replies, checked = [], []

    async def fake_check_text(message, text):
        checked.append(text)

    monkeypatch.setattr(bot, "check_text", fake_check_text)
    url = "https://androidapplications.store/games/15839-dota-2-mobile.html"
    ext = SimpleNamespace(link_preview_options=SimpleNamespace(url=url))
    asyncio.run(bot.cmd_check(_check_msg(replies, checked, external_reply=ext)))
    assert checked == [url] and replies == []


def test_check_explains_privacy_mode(monkeypatch):
    replies = []
    asyncio.run(bot.cmd_check(_check_msg(replies, [])))
    assert "администратором" in replies[0]


def test_check_ignores_own_message():
    replies = []
    own = SimpleNamespace(from_user=SimpleNamespace(id=1), text="Ответьте командой /check")
    asyncio.run(bot.cmd_check(_check_msg(replies, [], reply_to_message=own)))
    assert "моё сообщение" in replies[0]
