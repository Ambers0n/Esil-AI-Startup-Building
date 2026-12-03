"""Общий формат результата проверки для всех анализаторов."""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Any

_ADD_LOCK = threading.Lock()

# Совет «не открывайте / не переходите…» означает, что вердикт не может быть «безопасно».
_CAUTION_RE = re.compile(r"не\s+(открыва|переход|скачива|ввод|вводи|устанавлива|запуска|нажима)", re.IGNORECASE)

SAFE, SUSPICIOUS, DANGER = "safe", "suspicious", "danger"


@dataclass
class Verdict:
    kind: str                      # "url" | "text" | "file" | "image" | "video"
    target: str                    # что проверяли (ссылка, имя файла, первые символы текста)
    score: float = 0.0             # итоговый риск 0..1
    reasons: list[str] = field(default_factory=list)   # человеко-понятные причины (рус.)
    details: dict[str, Any] = field(default_factory=dict)  # технические детали (ML-вероятность, хэш и т.п.)
    children: list["Verdict"] = field(default_factory=list)  # вложенные проверки (ссылки из файла, QR и т.п.)
    ai_summary: str | None = None  # объяснение от LLM, если доступно

    @property
    def level(self) -> str:
        s = self.final_score
        if s >= 0.7:
            return DANGER
        if s >= 0.35:
            return SUSPICIOUS
        return SAFE

    @property
    def final_score(self) -> float:
        """Риск с учётом вложенных проверок: опасная ссылка внутри файла делает файл опасным."""
        child_max = max((c.final_score for c in self.children), default=0.0)
        return round(min(1.0, max(self.score, child_max * 0.95)), 3)

    def to_dict(self) -> dict[str, Any]:
        """JSON-представление для API и внешнего агента (без служебных полей с «_»)."""
        return {
            "kind": self.kind,
            "target": self.target,
            "level": self.level,
            "score": self.final_score,
            "reasons": list(dict.fromkeys(self.reasons)),
            "details": {k: v for k, v in self.details.items() if not k.startswith("_")},
            "ai_summary": self.ai_summary,
            "children": [c.to_dict() for c in self.children],
        }

    def merge_ai(self, res: dict | None) -> None:
        """Учесть мнение LLM/агента: может повысить риск, но не «отменяет» найденные технические угрозы."""
        if not res:
            return
        advice = (res.get("advice") or "").strip().rstrip(".")
        reasons = "; ".join((res.get("reasons") or [])[:3])
        summary = ". ".join(p for p in (advice, f"Причины: {reasons}" if reasons else "") if p) + "."
        self.ai_summary = f"{self.ai_summary} | {summary}" if self.ai_summary else summary
        self.details["ai_score"] = res["score"]
        if res["score"] > self.score:
            self.score = round(0.5 * self.score + 0.5 * res["score"], 3) if self.score < 0.35 else max(self.score, res["score"] * 0.9)
        elif res["score"] < 0.2 and self.score < 0.5 and not self.children and not self.details.get("file_host"):
            self.score = round((self.score + res["score"]) / 2, 3)
        # Цвет вердикта не должен спорить с советом агента: «не открывайте» не может идти под «безопасно».
        cautious = res.get("verdict") in ("suspicious", "danger") or bool(_CAUTION_RE.search(advice))
        if cautious and self.final_score < 0.35:
            self.score = max(self.score, 0.4)

    def add(self, reason: str, risk: float) -> None:
        """Добавить причину и поднять риск по формуле «вероятностного ИЛИ».

        Онлайн-проверки идут параллельно в потоках, поэтому обновление — под общей блокировкой.
        """
        with _ADD_LOCK:
            self.reasons.append(reason)
            self.score = 1 - (1 - self.score) * (1 - max(0.0, min(1.0, risk)))
