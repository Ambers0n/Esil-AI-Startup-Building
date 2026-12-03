"""Файлообменники, согласованность совета ИИ и итогового цвета, русские названия уровней."""

from phishguard.agent import _normalize
from phishguard.url_analyzer import analyze_url
from phishguard.verdict import Verdict


def test_file_hosts_are_suspicious():
    for url in ("https://quickshare.samsungcloud.com/wF84CxVVaZd9",
                "https://drive.google.com/file/d/abc/view",
                "https://www.dropbox.com/s/abc/doc.pdf",
                "https://mega.nz/file/abc"):
        v = analyze_url(url, online=False)
        assert v.level == "suspicious", url
        assert any("файлообменник" in r for r in v.reasons)


def test_regular_trusted_site_stays_safe():
    assert analyze_url("https://kaspi.kz", online=False).level == "safe"


def test_cautious_advice_lifts_safe_verdict():
    v = Verdict(kind="url", target="x", score=0.1)
    v.merge_ai({"score": 0.3, "verdict": "safe", "reasons": [], "advice": "Не открывайте ссылку"})
    assert v.level == "suspicious"


def test_calm_advice_keeps_safe():
    v = Verdict(kind="url", target="x", score=0.1)
    v.merge_ai({"score": 0.05, "verdict": "safe", "reasons": [], "advice": "Всё в порядке"})
    assert v.level == "safe"


def test_agent_cannot_lower_file_host():
    v = analyze_url("https://quickshare.samsungcloud.com/x", online=False)
    v.merge_ai({"score": 0.05, "verdict": "safe", "reasons": [], "advice": "Можно открыть"})
    assert v.level == "suspicious"


def test_level_words_translated():
    res = _normalize({"score": 0.2, "verdict": "safe", "reasons": ["анализ пометил как safe, но Danger"],
                      "advice": "это suspicious"})
    assert res["reasons"] == ["анализ пометил как безопасно, но опасно"]
    assert res["advice"] == "это подозрительно"
    assert res["verdict"] == "safe"  # служебное поле не трогаем


def test_file_host_explanation_names_service():
    from phishguard.report import format_verdict
    v = analyze_url("https://quickshare.samsungcloud.com/x", online=False)
    assert v.details["file_host"] == "Quick Share (Samsung)"
    assert any("официальная" in r for r in v.reasons)
    assert "пришлите его мне на проверку" in format_verdict(v)
