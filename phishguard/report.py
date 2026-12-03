"""Форматирование вердикта в сообщение Telegram (HTML)."""

from __future__ import annotations

from html import escape

from .verdict import DANGER, SAFE, SUSPICIOUS, Verdict

ICON = {SAFE: "🟢", SUSPICIOUS: "🟡", DANGER: "🔴"}
TITLE = {SAFE: "Угроз не обнаружено", SUSPICIOUS: "ПОДОЗРИТЕЛЬНО", DANGER: "ОПАСНО — вероятен фишинг"}
KIND = {"url": "Ссылка", "text": "Сообщение", "file": "Файл", "image": "Изображение", "video": "Видео", "voice": "Голосовое"}

ADVICE = {
    DANGER: [
        "Не переходите по ссылке и не открывайте файл",
        "Не вводите пароли, данные карты и коды из SMS",
        "Если уже ввели данные — сразу позвоните в банк по номеру с обратной стороны карты и смените пароли",
        "Сообщите о мошенниках: 1414 (eGov) или в свой банк",
    ],
    SUSPICIOUS: [
        "Не вводите личные данные, пока не убедитесь в источнике",
        "Откройте сайт вручную, набрав официальный адрес, а не по ссылке",
        "Уточните у отправителя по другому каналу связи",
    ],
    SAFE: ["Явных признаков угрозы нет, но всегда проверяйте адрес сайта перед вводом данных"],
}


FILE_HOST_ADVICE = [
    "Скачивайте файл, только если ждали его от этого человека",
    "Не открывайте скачанный файл сразу — сначала пришлите его мне на проверку",
    "Особенно опасны .exe, .apk, .scr, .bat, архивы с паролем и документы, которые просят «включить содержимое»",
    "Если файл прислал незнакомец, «банк» или «служба поддержки» — лучше не скачивайте вовсе",
]


def _has_file_host(v: Verdict) -> bool:
    return bool(v.details.get("file_host")) or any(_has_file_host(c) for c in v.children)


def _line(v: Verdict) -> str:
    target = escape(v.target if len(v.target) <= 70 else v.target[:67] + "…")
    return f"{ICON[v.level]} {KIND.get(v.kind, v.kind)}: <code>{target}</code> — {v.final_score:.0%}"


def format_verdict(v: Verdict, ai_enabled: bool = False) -> str:
    lvl = v.level
    out = [f"{ICON[lvl]} <b>{TITLE[lvl]}</b>", f"Риск: <b>{v.final_score:.0%}</b>  ·  {KIND.get(v.kind, v.kind)}: <code>{escape(v.target[:80])}</code>"]

    if d_tr := v.details.get("transcript"):
        out.append(f"🎤 <i>«{escape(d_tr[:300])}{'…' if len(d_tr) > 300 else ''}»</i>")

    reasons = list(dict.fromkeys(v.reasons))[:8]
    if reasons:
        out.append("\n<b>Почему:</b>")
        out += [f"• {escape(r)}" for r in reasons]

    if v.children:
        out.append("\n<b>Вложенные проверки:</b>")
        for c in v.children[:6]:
            out.append(_line(c))
            for r in list(dict.fromkeys(c.reasons))[:3]:
                out.append(f"   ↳ {escape(r)}")
            for g in c.children[:2]:
                out.append("   " + _line(g))

    d = v.details
    tech = []
    if "ml_probability" in d:
        tech.append(f"ML-модель: {d['ml_probability']:.0%}")
    if d.get("domain_age_days") is not None:
        tech.append(f"возраст домена: {d['domain_age_days']} дн.")
    if d.get("final_url"):
        tech.append(f"ведёт на: {escape(str(d['final_url'])[:60])}")
    if d.get("real_type"):
        tech.append(f"тип: {escape(str(d['real_type']))}")
    if d.get("sha256"):
        tech.append(f"SHA-256: <code>{str(d['sha256'])[:16]}…</code>")
    if d.get("qr_payloads"):
        tech.append(f"QR-кодов: {len(d['qr_payloads'])}")
    if tech:
        out.append("\n<i>" + " · ".join(tech) + "</i>")

    if v.ai_summary:
        out.append(f"\n🤖 <b>ИИ-агент:</b> {escape(v.ai_summary)}")

    out.append("\n<b>Что делать:</b>")
    advice = FILE_HOST_ADVICE if lvl == SUSPICIOUS and _has_file_host(v) else ADVICE[lvl]
    out += [f"✅ {a}" for a in advice]
    return "\n".join(out)[:4000]
