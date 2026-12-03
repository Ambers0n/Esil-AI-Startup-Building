"""Анализ текста сообщений (SMS, мессенджеры, письма): ML + правила социальной инженерии."""

from __future__ import annotations

import logging
import re
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

import joblib

from .url_analyzer import analyze_url
from .url_features import extract_urls
from .verdict import Verdict

log = logging.getLogger(__name__)
MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "text_model.joblib"

# (регулярное выражение, причина, риск) — признаки социальной инженерии на рус/каз/англ.
PATTERNS: list[tuple[str, str, float]] = [
    (r"(код|code|кодты).{0,30}(sms|смс)|(sms|смс).{0,30}(код|кодты)|назовите код|скажите код|айтыңыз", "Просят сообщить код из SMS — банк никогда так не делает", 0.6),
    (r"cvv|cvc|срок действия карты|данные карты|номер карты|карта деректер|card (number|details)", "Запрашивают данные банковской карты", 0.6),
    (r"заблокир|блокир|бұғатта|suspend|locked|будет удал|отключ", "Запугивание блокировкой или удалением аккаунта", 0.3),
    (r"срочно|немедленно|в течение 24|до конца дня|шұғыл|urgent|immediately|within 24|final notice", "Давление срочностью", 0.2),
    (r"выигр|приз|розыгрыш|подарок|ұтыс|сыйлық|won|winner|prize|gift card|giveaway|airdrop", "Обещание выигрыша или подарка", 0.3),
    (r"компенсац|выплат|пособи|өтемақы|субсиди|возврат ндс", "Обещание выплаты или компенсации", 0.3),
    (r"безопасный счёт|безопасный счет|служба безопасности|кнб|нацбанк|national bank", "Звонящий/пишущий выдаёт себя за силовые органы или банк", 0.35),
    (r"новый номер|сломался телефон|жаңа нөмір|переведи|перевед|аударып", "Просьба перевести деньги «от знакомого»", 0.3),
    (r"доход .{0,20}(%|в день|в месяц)|гарантированн|30% в месяц|per day from home|инвестиц", "Нереалистичный доход / инвестиционная схема", 0.35),
    (r"оплатите (доставку|пошлину)|оплата доставки|redelivery fee|таможн", "Требуют оплатить доставку или пошлину", 0.35),
    (r"\.apk\b|скачайте (новую версию|приложение)", "Предлагают установить приложение не из официального магазина", 0.5),
    (r"подтверд|verify|растаңыз|confirm your", "Просят «подтвердить» данные", 0.15),
    (r"парол|password|құпия сөз", "Упоминается пароль", 0.15),
    (r"никому не говорите|никому не сообщайте об этом|не говори никому", "Просят сохранить тайну — типичный приём мошенников", 0.3),
]
# Признаки легитимных уведомлений банков, снижающие ложные срабатывания.
SAFE_HINTS = [r"никому не сообщайте.{0,30}код", r"do not share it", r"банк никогда не запрашивает"]


@lru_cache(maxsize=1)
def _model():
    return joblib.load(MODEL_PATH)


def ml_probability(text: str) -> float:
    return float(_model().predict_proba([text])[0, 1])


def analyze_text(text: str, online: bool = True, max_urls: int = 3) -> Verdict:
    preview = re.sub(r"\s+", " ", text).strip()
    v = Verdict(kind="text", target=preview[:80] + ("…" if len(preview) > 80 else ""))
    low = text.lower()
    try:
        prob = ml_probability(text)
    except Exception as e:
        log.warning("Text model unavailable: %s", e)
        prob = 0.0
    v.details["ml_probability"] = round(prob, 3)

    safe_hint = any(re.search(p, low) for p in SAFE_HINTS)
    hits = 0
    for pattern, reason, risk in PATTERNS:
        if re.search(pattern, low):
            if safe_hint and "SMS" in reason:
                continue
            v.add(reason, risk)
            hits += 1
    v.details["social_engineering_signals"] = hits
    v.score = 1 - (1 - v.score) * (1 - prob * 0.7)
    if prob >= 0.75:
        v.reasons.insert(0, f"ML-модель распознаёт мошеннический шаблон сообщения ({prob:.0%})")
    if safe_hint and hits <= 1:
        v.score = min(v.score, 0.3)

    urls = extract_urls(text, limit=max_urls)
    if len(urls) > 1:  # несколько ссылок проверяем параллельно, порядок сохраняется
        with ThreadPoolExecutor(max_workers=len(urls), thread_name_prefix="text-url") as pool:
            v.children.extend(pool.map(lambda u: analyze_url(u, online=online), urls))
    else:
        v.children.extend(analyze_url(u, online=online) for u in urls)
    return v


def warmup() -> None:
    """Заранее загрузить обе ML-модели (импорт scikit-learn занимает несколько секунд).

    Вызывается в фоновом потоке при старте бота и API, чтобы первая проверка не ждала загрузку.
    """
    try:
        from .url_analyzer import _model as url_model
        url_model()
        _model()
    except Exception as e:  # модели нет — проверки работают на правилах
        log.warning("model warmup failed: %s", e)


def warmup_in_background() -> None:
    import threading
    threading.Thread(target=warmup, name="model-warmup", daemon=True).start()
