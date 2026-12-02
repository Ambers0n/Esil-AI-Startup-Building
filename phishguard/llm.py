"""Необязательная интеграция с Claude: ИИ-оценка текста и изображений (скриншоты, кадры видео).

Если переменная ANTHROPIC_API_KEY не задана — модуль выключен, все функции возвращают None.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
from typing import Any

log = logging.getLogger(__name__)

MODEL = "claude-opus-5-5"
TIMEOUT_S = 45.0

SYSTEM_PROMPT = (
    "Ты — аналитик по кибербезопасности сервиса PhishGuard KZ, который защищает пользователей "
    "в Казахстане от фишинга и мошенничества (поддельные банки Kaspi/Halyk, eGov, «выплаты от "
    "государства», розыгрыши, фейковые доставки, инвестиционные и криптоскамы, просьбы назвать "
    "код из SMS или данные карты). Оцени присланный материал на признаки фишинга и мошенничества. "
    "Отвечай ТОЛЬКО JSON-объектом без пояснений вокруг, строго в формате: "
    '{"score": число от 0 до 1 (вероятность угрозы), "verdict": "safe" | "suspicious" | "danger", '
    '"reasons": [короткие причины на русском, до 5 штук], "advice": "одна короткая рекомендация на русском"}'
)

IMAGE_TASK = (
    "Проанализируй изображения (скриншоты или кадры видео). Ищи: фишинговые страницы входа, "
    "поддельные экраны банков и eGov, фейковые розыгрыши и подарки, инвестиционные и криптовалютные "
    "схемы, дипфейк-рекламу со знаменитостями, QR-коды, ведущие на оплату, просьбы сообщить код из "
    "SMS, CVV или данные карты. Если ничего подозрительного нет — так и скажи (verdict safe)."
)

_client = None


def is_enabled() -> bool:
    return bool(os.getenv("ANTHROPIC_API_KEY", "").strip())


def _get_client():
    global _client
    if _client is None:
        import anthropic

        _client = anthropic.AsyncAnthropic(timeout=TIMEOUT_S, max_retries=1)
    return _client


def _parse_json(text: str) -> dict | None:
    text = re.sub(r"```(?:json)?", "", text or "").strip()
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    try:
        score = float(data.get("score", 0.0))
    except (TypeError, ValueError):
        score = 0.0
    score = max(0.0, min(1.0, score))
    verdict = str(data.get("verdict", "")).lower()
    if verdict not in ("safe", "suspicious", "danger"):
        verdict = "danger" if score >= 0.7 else "suspicious" if score >= 0.35 else "safe"
    reasons = data.get("reasons") or []
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    return {
        "score": score,
        "verdict": verdict,
        "reasons": [str(r) for r in reasons][:5],
        "advice": str(data.get("advice", "") or ""),
    }


async def _ask(content: list[dict[str, Any]]) -> dict | None:
    import anthropic

    try:
        response = await _get_client().beta.messages.create(
            model=MODEL,
            max_tokens=2048,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            output_config={"effort": "low"},
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": content}],
        )
    except anthropic.AuthenticationError:
        log.warning("Claude: неверный ANTHROPIC_API_KEY")
        return None
    except anthropic.RateLimitError:
        log.warning("Claude: превышен лимит запросов")
        return None
    except anthropic.APIStatusError as e:
        log.warning("Claude API error %s: %s", e.status_code, e.message)
        return None
    except anthropic.APIConnectionError:
        log.warning("Claude: нет соединения с API")
        return None
    except Exception as e:  # noqa: BLE001 — модуль необязательный, бот не должен падать
        log.warning("Claude: неожиданная ошибка: %s", e)
        return None

    if response.stop_reason == "refusal":
        log.warning("Claude отказался отвечать на запрос")
        return None
    text = "".join(b.text for b in response.content if getattr(b, "type", "") == "text")
    parsed = _parse_json(text)
    if parsed is None:
        log.warning("Claude: не удалось разобрать JSON-ответ")
    return parsed


async def llm_assess_text(text: str, context: str = "") -> dict | None:
    if not is_enabled() or not (text or "").strip():
        return None
    prompt = "Проверь сообщение/ссылку на фишинг и мошенничество.\n\n<material>\n" + text[:6000] + "\n</material>"
    if context:
        prompt += "\n\nРезультаты автоматического анализа (ML и эвристики):\n" + context[:3000]
    return await _ask([{"type": "text", "text": prompt}])


async def llm_assess_images(images: list[tuple[bytes, str]], context: str = "") -> dict | None:
    if not is_enabled() or not images:
        return None
    content: list[dict[str, Any]] = []
    for data, media_type in images[:4]:
        content.append({
            "type": "image",
            "source": {
                "type": "base64",
                "media_type": media_type or "image/jpeg",
                "data": base64.standard_b64encode(data).decode("ascii"),
            },
        })
    task = IMAGE_TASK
    if context:
        task += "\n\nРезультаты автоматического анализа:\n" + context[:3000]
    content.append({"type": "text", "text": task})
    return await _ask(content)
