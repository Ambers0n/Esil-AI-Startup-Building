"""Проверка ссылок: ML-модель + правила + (опционально) онлайн-проверки.

Онлайн-проверки: раскрытие редиректов, анализ страницы (формы пароля, бренды),
возраст домена через RDAP, VirusTotal / Google Safe Browsing при наличии ключей.
"""

from __future__ import annotations

import base64
import html as html_lib
import ipaddress
import logging
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin

import httpx
import joblib

from .brands import BRANDS, FILE_HOSTS
from .url_features import brand_impersonation, feature_vector, features, is_trusted, parse_url, typosquat_target
from .verdict import Verdict

log = logging.getLogger(__name__)
MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "url_model.joblib"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishGuardKZ/0.1 (security scanner)"
MAX_PAGE = 400_000


@lru_cache(maxsize=1)
def _model():
    return joblib.load(MODEL_PATH)["model"]


def ml_probability(url: str) -> float:
    return float(_model().predict_proba([feature_vector(parse_url(url))])[0, 1])


# ------------------------------------------------------------------ правила

def _rules(v: Verdict, url: str) -> None:
    p = parse_url(url)
    f = features(p)
    if f["has_ip"]:
        v.add("Вместо названия сайта указан IP-адрес — так часто маскируют фишинг", 0.5)
    if f["has_at"]:
        v.add("Символ «@» в адресе: браузер откроет сайт после «@», а не тот, что указан в начале", 0.6)
    if f["has_punycode"] or f["has_homoglyph"]:
        v.add("Домен содержит похожие на латиницу символы (punycode/гомоглифы) — подделка под известный сайт", 0.6)
    if (b := typosquat_target(p)):
        v.add(f"Адрес похож на {b}, но отличается на 1–2 символа (тайпсквоттинг)", 0.75)
    elif (b := brand_impersonation(p)):
        v.add(f"Упоминается бренд {b}, но сайт ему не принадлежит", 0.65)
    if f["suspicious_tld"] and not f["is_trusted"]:
        v.add(f"Доменная зона .{p.suffix} часто используется в мошеннических рассылках", 0.25)
    host = (p.host or "").lower()
    service = next((name for d, name in FILE_HOSTS.items() if host == d or host.endswith("." + d)), None)
    if service:
        v.details["file_host"] = service
        v.add(f"Ссылка официальная: это файлообменник {service} от настоящего разработчика, сам сайт не поддельный", 0.0)
        v.add("Но файлы туда загружают обычные пользователи — и мошенники тоже. По такой ссылке часто рассылают "
              "вирусы, стилеры паролей и поддельные приложения, поэтому оценка «подозрительно»", 0.45)
        v.add("Файл желательно проверить до открытия: скачайте его, не запуская, и пришлите мне", 0.0)
    if f["is_shortener"]:
        v.add("Сокращённая ссылка скрывает настоящий адрес", 0.2)
    if f["has_port"]:
        v.add(f"Нестандартный порт :{p.port}", 0.2)
    if f["num_subdomains"] >= 3:
        v.add("Слишком много поддоменов — приём, чтобы спрятать настоящий домен", 0.25)
    if f["path_has_exe"]:
        v.add("Ссылка ведёт на скачивание исполняемого файла или архива", 0.5)
    if f["keyword_count"] >= 2 and not f["is_trusted"]:
        v.add("В адресе слова-приманки (login, verify, bonus, oplata…)", 0.2)
    if p.scheme == "http" and not f["is_trusted"]:
        v.add("Нет шифрования HTTPS — данные передаются открыто", 0.1)
    v.details["domain"] = p.registered_domain
    v.details["trusted"] = bool(f["is_trusted"])


# ------------------------------------------------------------- онлайн-часть

DNS_TIMEOUT = 2.5  # системный резолвер на несуществующий домен может думать 8+ секунд
_DNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="dns")


@lru_cache(maxsize=512)
def _resolve(host: str) -> tuple[str, ...]:
    return tuple(info[4][0] for info in socket.getaddrinfo(host, None))


def _is_public_host(host: str) -> bool:
    """Защита от SSRF: не ходим на localhost и во внутренние сети. DNS ограничен по времени."""
    try:
        ips = _DNS_POOL.submit(_resolve, host).result(timeout=DNS_TIMEOUT)
        for addr in ips:
            ip = ipaddress.ip_address(addr)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False
        return True
    except (socket.gaierror, ValueError, UnicodeError, FutureTimeout):
        return False


def _follow(url: str, v: Verdict) -> tuple[str, str | None]:
    """Раскрыть редиректы вручную (с проверкой каждого хоста) и скачать начало страницы."""
    chain = [url]
    html = None
    cur = url
    with httpx.Client(timeout=httpx.Timeout(5.0, connect=3.0), headers={"User-Agent": UA}, follow_redirects=False, verify=True) as c:
        for _ in range(6):
            host = parse_url(cur).host
            if not _is_public_host(host):
                v.details["fetch"] = "хост недоступен или внутренний"
                if len(chain) == 1:
                    v.add("Домен не существует или не отвечает (часто — уже заблокированный фишинг)", 0.15)
                break
            try:
                with c.stream("GET", cur) as r:
                    if r.is_redirect and r.headers.get("location"):
                        cur = urljoin(cur, r.headers["location"])
                        chain.append(cur)
                        continue
                    buf = b""
                    for chunk in r.iter_bytes():
                        buf += chunk
                        if len(buf) > MAX_PAGE:
                            break
                    if "html" in r.headers.get("content-type", ""):
                        html = buf.decode(r.encoding or "utf-8", errors="ignore")
                    v.details["http_status"] = r.status_code
                    v.details["content_type"] = r.headers.get("content-type", "")
            except httpx.ConnectError as e:
                if "CERTIFICATE" in str(e).upper():
                    v.add("Сайт использует недействительный SSL-сертификат", 0.45)
                else:
                    v.details["fetch"] = "нет соединения"
            except httpx.HTTPError as e:
                v.details["fetch"] = f"ошибка: {type(e).__name__}"
            break
    v.details["redirects"] = chain
    return cur, html


def _page_checks(v: Verdict, final_url: str, html: str) -> None:
    p = parse_url(final_url)
    low = html.lower()
    has_pwd = bool(re.search(r"<input[^>]+type=[\"']?password", low))
    has_input = "<input" in low
    # Текст, который видит человек: без скриптов, стилей и тегов. Иначе правила срабатывают на код
    # (например, «insta» в beforeinstallprompt или слово «SMS» в строке внутри JavaScript).
    visible = re.sub(r"<(script|style|noscript|template)[^>]*>.*?</\1>", " ", low, flags=re.DOTALL)
    visible = html_lib.unescape(re.sub(r"<[^>]+>", " ", visible))
    visible = re.sub(r"\s+", " ", visible)[:30000]
    card = has_input and bool(re.search(r"\b(cvv|cvc|cvv2|card number|номер карты|срок действия карты)\b", visible))
    code = has_input and bool(re.search(r"(sms|смс)[^.!?]{0,40}(код|code)|(код|code)[^.!?]{0,40}(sms|смс)|one.?time (code|password)", visible))
    title = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    title_text = html_lib.unescape(re.sub(r"\s+", " ", title.group(1))).strip()[:120] if title else ""
    v.details["page_title"] = title_text
    # За кого страница себя выдаёт — смотрим только на её «вывеску»: заголовок, og-метки и <h1>,
    # и только целыми словами. Ссылки на соцсети в подвале подделкой не считаются.
    meta = " ".join(re.findall(r"<meta[^>]+(?:og:site_name|og:title|application-name)[^>]+content=[\"']([^\"']+)", low))
    h1 = " ".join(re.sub(r"<[^>]+>", " ", m) for m in re.findall(r"<h1[^>]*>(.*?)</h1>", low, re.DOTALL)[:2])
    sign = html_lib.unescape(f"{title_text.lower()} {meta} {h1}")
    mentioned = [b for b, keys in BRANDS.items()
                 if any(len(k) > 3 and re.search(rf"(?<![a-zа-я0-9]){re.escape(k)}(?![a-zа-я0-9])", sign) for k in keys)]
    trusted = is_trusted(p)
    if has_pwd and not trusted:
        v.add("Страница просит ввести пароль на непроверенном сайте", 0.45)
    if card and not trusted:
        v.add("Страница запрашивает данные банковской карты", 0.5)
    if code and not trusted:
        v.add("Страница просит код из SMS", 0.45)
    if mentioned and not trusted and (has_pwd or card or code):
        v.add(f"Страница выдаёт себя за {mentioned[0]}, но находится на чужом домене", 0.6)
    for m in re.finditer(r"<form[^>]+action=[\"']?([^\"' >]+)", low):
        act = urljoin(final_url, m.group(1))
        if parse_url(act).registered_domain != p.registered_domain and act.startswith("http"):
            v.add("Форма отправляет введённые данные на другой сайт", 0.4)
            break
    if re.search(r"(eval\(|atob\(|unescape\(|fromcharcode)", low) and not trusted:
        v.add("На странице обфусцированный JavaScript", 0.15)


def _domain_age(v: Verdict, domain: str) -> None:
    try:
        r = httpx.get(f"https://rdap.org/domain/{domain}", timeout=4.0, follow_redirects=True, headers={"User-Agent": UA})
        if r.status_code != 200:
            return
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration":
                created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                days = (datetime.now(timezone.utc) - created).days
                v.details["domain_age_days"] = days
                if days < 30:
                    v.add(f"Домен зарегистрирован всего {days} дн. назад — типично для фишинга", 0.45)
                elif days < 180:
                    v.add(f"Молодой домен ({days} дн.)", 0.15)
                return
    except (httpx.HTTPError, ValueError, KeyError):
        return


def _virustotal(v: Verdict, url: str) -> None:
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        return
    try:
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        r = httpx.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}, timeout=8.0)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            bad = stats.get("malicious", 0) + stats.get("suspicious", 0)
            v.details["virustotal"] = stats
            if bad >= 3:
                v.add(f"VirusTotal: {bad} антивирусов считают ссылку опасной", 0.9)
            elif bad >= 1:
                v.add(f"VirusTotal: {bad} антивирус(а) отметили ссылку", 0.4)
    except (httpx.HTTPError, KeyError, ValueError):
        return


def _safe_browsing(v: Verdict, url: str) -> None:
    key = os.getenv("GSB_API_KEY", "").strip()
    if not key:
        return
    body = {
        "client": {"clientId": "phishguard-kz", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = httpx.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=body, timeout=8.0)
        if r.status_code == 200 and r.json().get("matches"):
            v.add("Google Safe Browsing: ссылка в базе опасных сайтов", 0.95)
    except (httpx.HTTPError, ValueError):
        return


# ------------------------------------------------------------------ главное

def analyze_url(url: str, online: bool = True) -> Verdict:
    v = Verdict(kind="url", target=url)
    try:
        prob = ml_probability(url)
    except Exception as e:  # модель не найдена/повреждена — работаем только на правилах
        log.warning("URL model unavailable: %s", e)
        prob = 0.0
    v.details["ml_probability"] = round(prob, 3)
    _rules(v, url)
    trusted = v.details.get("trusted", False)
    # ML-оценка входит в итог как отдельный «голос»; для доверенных доменов приглушаем её.
    v.score = 1 - (1 - v.score) * (1 - prob * (0.2 if trusted else 0.75))
    if prob >= 0.8 and not trusted:
        v.reasons.insert(0, f"ML-модель оценивает вероятность фишинга в {prob:.0%}")

    if online:
        # Независимые сетевые запросы идут параллельно: страница, возраст домена, VirusTotal, Safe Browsing.
        domain = parse_url(url).registered_domain
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="url") as pool:
            follow = pool.submit(_follow, parse_url(url).url, v)
            age = pool.submit(_domain_age, v, domain) if not trusted else None
            extra = [pool.submit(_virustotal, v, url), pool.submit(_safe_browsing, v, url)]
            final, html = follow.result()
            if age:
                age.result()
            for f in extra:
                f.result()
        if final != parse_url(url).url:
            fp = parse_url(final)
            if fp.registered_domain != domain:
                v.details["final_url"] = final
                if not is_trusted(fp):
                    sub = analyze_url(final, online=False)
                    sub.reasons.insert(0, "Конечный адрес после переадресации")
                    v.children.append(sub)
                # Возраст важен у конечного сайта: у сокращателя ссылок домен старый, у фишинга — нет.
                if not trusted:
                    v.details.pop("domain_age_days", None)
                    _domain_age(v, fp.registered_domain)
        if html:
            _page_checks(v, final, html)
        # Домен старше 3 лет без явных признаков подделки — приглушаем чисто статистическую ML-оценку.
        strong = [r for r in v.reasons if not r.startswith(("ML-модель", "Нет шифрования", "В адресе слова"))]
        if (v.details.get("domain_age_days") or 0) > 1095 and not strong:
            v.score = round(v.score * 0.5, 3)
            v.reasons.append(f"Домену {v.details['domain_age_days'] // 365} лет — фишинговые сайты обычно живут дни")

    if trusted and not v.reasons:
        v.reasons.append("Официальный домен известного сервиса")
        v.score = min(v.score, 0.1)
    return v
