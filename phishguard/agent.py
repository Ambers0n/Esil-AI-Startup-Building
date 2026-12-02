"""Место для интеграции внешнего ИИ-агента.

Если задана переменная AGENT_API_URL, бот после собственной проверки отправляет агенту
материал и результаты анализа и учитывает его ответ (так же, как ответ Claude в llm.py).

Контракт (POST AGENT_API_URL, JSON):
    запрос:  {"kind": "url|text|file|image|video", "input": "<ссылка/текст/имя файла>",
              "analysis": {...Verdict.to_dict()...}, "images_base64": ["<jpeg>", ...]}
    заголовок: Authorization: Bearer <AGENT_API_KEY>   (если ключ задан)
    ответ:   {"score": 0..1, "verdict": "safe|suspicious|danger",
              "reasons": ["..."], "advice": "..."}

Агент может и сам вызывать проверки бота через REST API: POST /api/check (см. api/check.py).
"""

from __future__ import annotations

import base64
import logging
import os

import httpx

from .verdict import Verdict

log = logging.getLogger(__name__)
TIMEOUT_S = 40.0


def is_enabled() -> bool:
    return bool(os.getenv("AGENT_API_URL", "").strip())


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
    return {"score": score, "verdict": verdict, "reasons": [str(r) for r in reasons][:5],
            "advice": str(data.get("advice", "") or "")}


async def agent_assess(v: Verdict, raw_input: str, images: list[bytes] | None = None) -> dict | None:
    """Спросить внешнего агента. Возвращает dict в формате llm.py или None (агент выключен/ошибка)."""
    url = os.getenv("AGENT_API_URL", "").strip()
    if not url:
        return None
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
            r = await c.post(url, json=payload, headers=headers)
            r.raise_for_status()
            return _normalize(r.json())
    except (httpx.HTTPError, ValueError) as e:
        log.warning("Агент недоступен: %s", e)
        return None
