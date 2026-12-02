from phishguard.text_analyzer import analyze_text
from phishguard.url_analyzer import analyze_url
from phishguard.url_features import extract_urls
from phishguard.verdict import DANGER, SAFE


def test_official_domain_safe():
    assert analyze_url("https://kaspi.kz/shop", online=False).level == SAFE
    assert analyze_url("https://egov.kz/cms/ru", online=False).level == SAFE


def test_typosquat_and_brand_abuse_danger():
    for u in ["http://kaspl.kz/login", "https://kaspi.kz.bonus-oplata.xyz/verify.php",
              "https://halyk-secure.top/auth", "http://185.22.11.4/halyk/login.php"]:
        assert analyze_url(u, online=False).level == DANGER, u


def test_unknown_small_business_not_danger():
    assert analyze_url("https://myshop24.kz/catalog", online=False).level != DANGER


def test_phishing_message():
    v = analyze_text("Kaspi: ваша карта заблокирована. Срочно перейдите https://kaspi-unlock.top/verify", online=False)
    assert v.level == DANGER
    assert v.children and v.children[0].kind == "url"


def test_relative_scam_without_link():
    assert analyze_text("Мама, это мой новый номер, срочно переведи 50000 тг на Kaspi", online=False).level != SAFE


def test_normal_message_safe():
    assert analyze_text("Привет! Во сколько завтра встречаемся у университета?", online=False).level == SAFE
    assert analyze_text("Ваш код 4821. Никому не сообщайте код, даже сотрудникам банка", online=False).level == SAFE


def test_extract_urls():
    urls = extract_urls("зайди на kaspi.kz и https://evil.xyz/a?b=1, а также просто слово.точка")
    assert "kaspi.kz" in urls and "https://evil.xyz/a?b=1" in urls
