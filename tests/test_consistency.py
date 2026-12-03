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


def test_page_brand_only_from_page_sign_not_scripts_or_links():
    from phishguard.url_analyzer import _page_checks
    html = ('<html><head><title>Dota 2 Mobile — скачать</title><script>'
            'addEventListener("beforeinstallprompt",e=>{}); var t="доступ к sms и отправляет коды";</script></head>'
            '<body><h1>Dota 2 Mobile</h1><form><input type="password"></form>'
            '<a href="https://instagram.com/x">Instagram</a></body></html>')
    v = Verdict(kind="url", target="x")
    _page_checks(v, "https://games.example.store/", html)
    assert not any("выдаёт себя" in r for r in v.reasons)
    assert not any("SMS" in r for r in v.reasons)


def test_page_fake_bank_still_detected():
    from phishguard.url_analyzer import _page_checks
    html = ('<html><head><title>Kaspi.kz — вход</title></head><body><h1>Kaspi Банк</h1>'
            '<form><input type="password"><p>Введите код из SMS</p><input name="c"><p>CVV</p></form></body></html>')
    v = Verdict(kind="url", target="x")
    _page_checks(v, "https://kaspi-login.top/", html)
    assert any("kaspi.kz" in r for r in v.reasons)
    assert any("SMS" in r for r in v.reasons)
