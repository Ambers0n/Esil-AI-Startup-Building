"""ИИ-агент бота.

Два способа подключения (проверяются по порядку):
1. AGENT_API_URL — свой внешний агент по HTTP (контракт ниже).
2. GROQ_API_KEY — встроенный агент на Groq: LLM с инструментами (проверка ссылок и текстов
   нашими анализаторами), vision-модель для скриншотов и кадров видео, Whisper для голосовых.

Контракт внешнего агента (POST AGENT_API_URL, JSON):
    запрос:  {"kind": "url|text|file|image|video|voice", "input": "...",
              "analysis": {...Verdict.to_dict()...}, "images_base64": ["<jpeg>", ...]}
    заголовок: Authorization: Bearer <AGENT_API_KEY>   (если ключ задан)
    ответ:   {"score": 0..1, "verdict": "safe|suspicious|danger", "reasons": ["..."], "advice": "..."}

Агент может и сам вызывать проверки бота через REST API: POST /api/check (см. api/check.py).
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re

import httpx

from .verdict import Verdict

log = logging.getLogger(__name__)
TIMEOUT_S = 40.0
GROQ_URL = "https://api.groq.com/openai/v1"
MAX_TOOL_STEPS = 4

SYSTEM_PROMPT = (
    "Ты — ИИ-агент кибербезопасности бота Anti_Stiller (PhishGuard KZ). Ты защищаешь жителей Казахстана "
    "от фишинга и мошенничества: поддельные Kaspi/Halyk/eGov, «компенсации от государства», розыгрыши, "
    "фейковые доставки и покупатели OLX, «мама, это мой новый номер», «безопасный счёт», инвестиционные и "
    "криптосхемы, поддельные APK, просьбы назвать код из SMS или CVV.\n"
    "Тебе дают материал и результат автоматического анализа (ML-модели + правила). Перепроверь его: "
    "если в материале есть ссылки или фразы, которые стоит проверить отдельно, вызови инструменты. "
    "Не выдумывай факты о сайтах — опирайся на результаты инструментов.\n"
    "Когда вывод готов, ОБЯЗАТЕЛЬНО вызови инструмент submit_verdict: score (0..1), verdict "
    "(safe|suspicious|danger), reasons (до 4 коротких причин на русском), advice (одна короткая рекомендация).\n"
    "В reasons и advice пиши только по-русски: не используй слова safe/suspicious/danger, вместо них — "
    "«безопасно», «подозрительно», «опасно». Совет должен соответствовать verdict: если советуешь не открывать "
    "ссылку или файл — verdict не может быть safe. Ссылки на файлообменники (Google Drive, Dropbox, Quick Share, "
    "MEGA, Яндекс Диск и т.п.) ведут на настоящий сервис, но файл неизвестен — это suspicious, пока файл не проверен."
)

CHAT_PROMPT = (
    "Ты — ИИ-консультант по кибербезопасности бота Anti_Stiller для жителей Казахстана. Отвечай по-русски "
    "(или по-казахски, если спросили по-казахски), коротко и практично, без markdown-таблиц. Если человек уже "
    "ввёл данные или перевёл деньги — первым делом скажи позвонить в банк по номеру с карты, заблокировать карту, "
    "сменить пароли, обратиться в полицию (102). Если в вопросе есть ссылка или текст сообщения — проверь их "
    "инструментами. Не помогай совершать мошенничество или взлом."
)

SUBMIT_TOOL = {"type": "function", "function": {
    "name": "submit_verdict",
    "description": "Отправить итоговый вердикт (вызвать один раз в конце).",
    "parameters": {"type": "object", "properties": {
        "score": {"type": "number", "description": "вероятность угрозы 0..1"},
        "verdict": {"type": "string", "enum": ["safe", "suspicious", "danger"]},
        "reasons": {"type": "array", "items": {"type": "string"}},
        "advice": {"type": "string"},
    }, "required": ["score", "verdict", "reasons", "advice"]},
}}

TOOLS = [
    {"type": "function", "function": {
        "name": "check_url",
        "description": "Проверить ссылку на фишинг: ML-модель, правила, редиректы, страница, возраст домена.",
        "parameters": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    }},
    {"type": "function", "function": {
        "name": "check_text",
        "description": "Проверить текст сообщения на признаки мошенничества (ML + правила социальной инженерии).",
        "parameters": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    }},
]


# ------------------------------------------------------------------ общие

def _groq_key() -> str:
    return os.getenv("GROQ_API_KEY", "").strip()


def is_enabled() -> bool:
    return bool(os.getenv("AGENT_API_URL", "").strip() or _groq_key())


def backend_name() -> str:
    if os.getenv("AGENT_API_URL", "").strip():
        return "внешний агент"
    if _groq_key():
        return f"Groq · {os.getenv('GROQ_MODEL', 'openai/gpt-oss-120b')}"
    return ""


_LEVEL_RU = {"safe": "безопасно", "suspicious": "подозрительно", "danger": "опасно", "dangerous": "опасно"}
_LEVEL_RE = re.compile(r"\b(safe|suspicious|dangerous|danger)\b", re.IGNORECASE)


def _ru_levels(text: str) -> str:
    """Убрать служебные английские названия уровней из текста для пользователя."""
    return _LEVEL_RE.sub(lambda m: _LEVEL_RU[m.group(1).lower()], text)


def _normalize(data: dict) -> dict | None:
    try:
        score = max(0.0, min(1.0, float(data.get("score", 0.0))))
    except (TypeError, ValueError):
        return None
    verdict = str(data.get("verdict", "")).lower()
    if verdict not in ("safe", "suspicious", "danger"):
        verdict = "danger" if score >= 0.7 else "suspicious" if score >= 0.35 else "safe"
    reasons = data.get("reasons") or []
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    return {"score": score, "verdict": verdict, "reasons": [_ru_levels(str(r)) for r in reasons][:4],
            "advice": _ru_levels(str(data.get("advice", "") or ""))}


def _parse_json(text: str) -> dict | None:
    text = re.sub(r"```(?:json)?", "", text or "")
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    return _normalize(data) if isinstance(data, dict) else None


def _compact(v: Verdict) -> dict:
    """Короткая версия анализа для LLM (без лишних технических полей)."""
    d = v.to_dict()
    keep = ("ml_probability", "domain", "trusted", "domain_age_days", "final_url", "page_title", "real_type",
            "extension", "qr_payloads", "macros", "dangerous_members", "transcript")
    d["details"] = {k: val for k, val in d["details"].items() if k in keep}
    d["children"] = [{"kind": c["kind"], "target": c["target"], "level": c["level"], "score": c["score"],
                      "reasons": c["reasons"][:3]} for c in d["children"][:5]]
    return d


# --------------------------------------------------------------- инструменты

def _run_tool(name: str, args: dict) -> dict:
    from .text_analyzer import analyze_text
    from .url_analyzer import analyze_url

    if name == "check_url" and args.get("url"):
        return _compact(analyze_url(str(args["url"])[:500], True))
    if name == "check_text" and args.get("text"):
        return _compact(analyze_text(str(args["text"])[:3000], False))
    return {"error": f"неизвестный инструмент или пустые аргументы: {name}"}


async def _chat(client: httpx.AsyncClient, payload: dict) -> dict:
    r = await client.post(f"{GROQ_URL}/chat/completions", json=payload,
                          headers={"Authorization": f"Bearer {_groq_key()}"})
    r.raise_for_status()
    return r.json()["choices"][0]["message"]


def _failed_generation(e: httpx.HTTPStatusError) -> str | None:
    """Groq отвечает 400 tool_use_failed, если модель «вызвала» несуществующий инструмент
    (например, json) — достаём из ответа её сгенерированные аргументы."""
    try:
        gen = e.response.json()["error"].get("failed_generation") or ""
        data = json.loads(gen)
        args = data.get("arguments", data) if isinstance(data, dict) else None
        return json.dumps(args, ensure_ascii=False) if isinstance(args, dict) else gen
    except (ValueError, KeyError, AttributeError):
        return None


async def _agent_loop(messages: list[dict], use_tools: bool = True, verdict_mode: bool = False) -> str:
    """Цикл агента: модель решает, вызывать ли инструменты; возвращает финальный текст (или JSON вердикта)."""
    model = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    tools = TOOLS + ([SUBMIT_TOOL] if verdict_mode else [])
    async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
        for step in range(MAX_TOOL_STEPS + 1):
            payload = {"model": model, "messages": messages, "max_tokens": 1500, "reasoning_effort": "low"}
            if use_tools and step < MAX_TOOL_STEPS:
                payload["tools"] = tools if step < MAX_TOOL_STEPS - 1 or not verdict_mode else [SUBMIT_TOOL]
                payload["tool_choice"] = "auto"
            try:
                msg = await _chat(client, payload)
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 400 and (gen := _failed_generation(e)):
                    return gen
                raise
            calls = msg.get("tool_calls") or []
            if not calls:
                return msg.get("content") or ""
            for call in calls:
                if call["function"]["name"] == "submit_verdict":
                    return call["function"].get("arguments") or "{}"
            messages.append({"role": "assistant", "content": msg.get("content") or "", "tool_calls": calls})
            for call in calls[:3]:
                try:
                    args = json.loads(call["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                log.info("Агент вызывает %s(%s)", call["function"]["name"], str(args)[:80])
                result = await asyncio.to_thread(_run_tool, call["function"]["name"], args)
                messages.append({"role": "tool", "tool_call_id": call["id"],
                                 "content": json.dumps(result, ensure_ascii=False)[:6000]})
            for call in calls[3:]:  # на каждый вызов нужен ответ, даже если пропустили
                messages.append({"role": "tool", "tool_call_id": call["id"], "content": '{"error": "лимит вызовов"}'})
    return ""


# ------------------------------------------------------------- публичные API

async def agent_assess(v: Verdict, raw_input: str, images: list[bytes] | None = None) -> dict | None:
    """«Второе мнение» агента. Возвращает dict {score, verdict, reasons, advice} или None."""
    if os.getenv("AGENT_API_URL", "").strip():
        return await _external_assess(v, raw_input, images)
    if not _groq_key():
        return None
    analysis = json.dumps(_compact(v), ensure_ascii=False)[:5000]
    try:
        if images:
            content = [{"type": "text", "text": (
                "Проверь изображения (скриншот или кадры видео) на фишинг и мошенничество: фейковые страницы "
                "банков/eGov, розыгрыши, криптосхемы, дипфейк-реклама, просьбы ввести код/CVV, QR на оплату.\n"
                f"Подпись/имя файла: {raw_input[:500]}\nАвтоматический анализ: {analysis}\n"
                "Ответь ТОЛЬКО JSON: {\"score\":0..1,\"verdict\":\"safe|suspicious|danger\","
                "\"reasons\":[...],\"advice\":\"...\"} на русском.")}]
            for img in images[:3]:
                content.append({"type": "image_url", "image_url": {
                    "url": "data:image/jpeg;base64," + base64.b64encode(img).decode("ascii")}})
            async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
                msg = await _chat(client, {"model": os.getenv("GROQ_VISION_MODEL", "qwen/qwen3.8-27b"),
                                           "messages": [{"role": "user", "content": content}], "max_tokens": 600})
            return _parse_json(msg.get("content") or "")
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Тип: {v.kind}\nМатериал:\n<material>\n{raw_input[:5000]}\n</material>\n"
                                        f"Результат автоматического анализа:\n{analysis}"},
        ]
        result = _parse_json(await _agent_loop(list(messages), verdict_mode=True))
        if result is None:  # запасной путь: без инструментов, строгий JSON-режим
            async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
                msg = await _chat(client, {
                    "model": os.getenv("GROQ_MODEL", "openai/gpt-oss-120b"), "max_tokens": 800,
                    "reasoning_effort": "low", "response_format": {"type": "json_object"},
                    "messages": messages + [{"role": "user", "content":
                        'Верни итог JSON-объектом: {"score":0..1,"verdict":"safe|suspicious|danger",'
                        '"reasons":[...],"advice":"..."}'}]})
            result = _parse_json(msg.get("content") or "")
        return result
    except (httpx.HTTPError, KeyError, ValueError) as e:
        log.warning("Groq-агент: ошибка %s", e)
        return None


async def agent_chat(question: str) -> str | None:
    """Ответ консультанта на вопрос пользователя (команда /ask)."""
    if not _groq_key():
        return None
    try:
        text = await _agent_loop([{"role": "system", "content": CHAT_PROMPT},
                                  {"role": "user", "content": question[:4000]}])
        return text.strip() or None
    except (httpx.HTTPError, KeyError, ValueError) as e:
        log.warning("Groq-консультант: ошибка %s", e)
        return None


async def transcribe(audio: bytes, filename: str = "voice.ogg") -> str | None:
    """Распознать голосовое сообщение (Whisper на Groq)."""
    if not _groq_key() or not audio:
        return None
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_S) as client:
            r = await client.post(f"{GROQ_URL}/audio/transcriptions",
                                  headers={"Authorization": f"Bearer {_groq_key()}"},
                                  data={"model": os.getenv("GROQ_STT_MODEL", "whisper-large-v3-turbo")},
                                  files={"file": (filename, audio)})
            r.raise_for_status()
            return (r.json().get("text") or "").strip() or None
    except (httpx.HTTPError, ValueError) as e:
        log.warning("Whisper: ошибка %s", e)
        return None


async def _external_assess(v: Verdict, raw_input: str, images: list[bytes] | None) -> dict | None:
    headers = {"Content-Type": "application/json"}
    if key := os.getenv("AGENT_API_KEY", "").strip():
        headers["Authorization"] = f"Bearer {key}"
    payload = {
        "kind": v.kind,
        "input": raw_input[:6000],
        "analysis": v.to_dict(),
        "images_base64": [base64.b64encode(i).decode("ascii") for i in (images or [])[:4]],
    }
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_S) as c:
            r = await c.post(os.environ["AGENT_API_URL"].strip(), json=payload, headers=headers)
            r.raise_for_status()
            return _normalize(r.json())
    except (httpx.HTTPError, ValueError, KeyError) as e:
        log.warning("Агент недоступен: %s", e)
        return None
