"""Общий формат результата проверки для всех анализаторов."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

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

    def add(self, reason: str, risk: float) -> None:
        """Добавить причину и поднять риск по формуле «вероятностного ИЛИ»."""
        self.reasons.append(reason)
        self.score = 1 - (1 - self.score) * (1 - max(0.0, min(1.0, risk)))
