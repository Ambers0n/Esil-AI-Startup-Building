"""Извлечение признаков из URL для ML-модели и правил."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

import tldextract

from .brands import BRANDS, HOMOGLYPHS, SHORTENERS, SUSPICIOUS_TLDS, TRUSTED_DOMAINS, URL_KEYWORDS

# Офлайн-режим: используем встроенный снимок Public Suffix List, без сетевых запросов.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

URL_RE = re.compile(
    r"""(?:(?:https?|hxxps?)://|www\.)[^\s<>"'`]+|"""
    r"""\b(?:[a-z0-9-]{1,63}\.)+(?:[a-z]{2,24})(?:/[^\s<>"'`]*)?""",
    re.IGNORECASE,
)

FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "query_len", "num_dots_host", "num_subdomains",
    "num_hyphens_host", "num_digits_host", "digit_ratio", "has_ip", "has_at", "has_punycode",
    "has_homoglyph", "suspicious_tld", "keyword_count", "brand_impersonation",
    "typosquat", "is_https", "is_shortener", "host_entropy", "has_port", "double_slash_path",
    "num_params", "is_kz", "is_trusted", "num_special_path", "has_hex_encoding",
    "longest_token", "path_has_exe",
]


@dataclass
class ParsedURL:
    raw: str
    url: str
    scheme: str
    host: str
    registered_domain: str
    subdomain: str
    suffix: str
    path: str
    query: str
    port: int | None


def normalize_url(raw: str) -> str:
    u = raw.strip().strip(".,;:!?)»\"'(«")
    u = re.sub(r"^hxxp", "http", u, flags=re.IGNORECASE)
    u = u.replace("[.]", ".").replace("(.)", ".")
    if not re.match(r"^[a-z][a-z0-9+.-]*://", u, re.IGNORECASE):
        u = "http://" + u
    return u


def parse_url(raw: str) -> ParsedURL:
    url = normalize_url(raw)
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().rstrip(".")
    try:
        port = parts.port
    except ValueError:
        port = None
    ext = _EXTRACT(host)
    registered = ext.top_domain_under_public_suffix if hasattr(ext, "top_domain_under_public_suffix") else ext.registered_domain
    return ParsedURL(
        raw=raw,
        url=url,
        scheme=parts.scheme.lower(),
        host=host,
        registered_domain=(registered or host).lower(),
        subdomain=ext.subdomain.lower(),
        suffix=ext.suffix.lower(),
        path=unquote(parts.path or ""),
        query=parts.query or "",
        port=port,
    )


def extract_urls(text: str, limit: int = 10) -> list[str]:
    found: list[str] = []
    for m in URL_RE.finditer(text or ""):
        cand = m.group(0).rstrip(".,;:!?)»\"'")
        # Отсекаем «слова с точкой», похожие на домен, но без известного суффикса.
        p = parse_url(cand)
        if not p.host or (not p.suffix and not _is_ip(p.host)):
            continue
        if cand not in found:
            found.append(cand)
        if len(found) >= limit:
            break
    return found


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d+", host)) or host.startswith("0x")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_trusted(p: ParsedURL) -> bool:
    host = p.host
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)


def brand_impersonation(p: ParsedURL) -> str | None:
    """Бренд упомянут в хосте/пути, но домен не принадлежит бренду."""
    if is_trusted(p):
        return None
    haystack = f"{p.host} {p.path}".lower()
    for official, keys in BRANDS.items():
        for k in keys:
            if len(k) <= 3:
                # Короткие ключи (wb, fb, bcc) — только как отдельный токен хоста.
                if k in re.split(r"[.\-]", p.host):
                    return official
            elif k in haystack:
                return official
    return None


def typosquat_target(p: ParsedURL) -> str | None:
    """Домен похож на бренд, но отличается 1–2 символами (kaspl.kz, ha1yk.kz)."""
    if is_trusted(p):
        return None
    label = p.registered_domain.split(".")[0]
    normalized = label.translate(str.maketrans("0134567", "oleasgt")).replace("rn", "m")
    for official in BRANDS:
        brand_label = official.split(".")[0]
        if len(brand_label) < 4:
            continue
        if normalized == brand_label and label != brand_label:
            return official
        d = _levenshtein(label, brand_label)
        if 0 < d <= (1 if len(brand_label) <= 5 else 2):
            return official
    return None


def features(p: ParsedURL) -> dict[str, float]:
    host = p.host
    full = p.url.lower()
    path_q = (p.path + "?" + p.query).lower()
    digits_host = sum(ch.isdigit() for ch in host)
    tokens = re.split(r"[./\-_?=&]", full)
    return {
        "url_len": len(p.url),
        "host_len": len(host),
        "path_len": len(p.path),
        "query_len": len(p.query),
        "num_dots_host": host.count("."),
        "num_subdomains": len([s for s in p.subdomain.split(".") if s and s != "www"]),
        "num_hyphens_host": host.count("-"),
        "num_digits_host": digits_host,
        "digit_ratio": digits_host / max(len(host), 1),
        "has_ip": float(_is_ip(host)),
        "has_at": float("@" in p.url.split("?")[0][8:]),
        "has_punycode": float("xn--" in host),
        "has_homoglyph": float(any(ch in HOMOGLYPHS for ch in p.raw)),
        "suspicious_tld": float(p.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "keyword_count": sum(k in full for k in URL_KEYWORDS),
        "brand_impersonation": float(brand_impersonation(p) is not None),
        "typosquat": float(typosquat_target(p) is not None),
        "is_https": float(p.scheme == "https"),
        "is_shortener": float(p.registered_domain in SHORTENERS or host in SHORTENERS),
        "host_entropy": _entropy(host.replace(".", "")),
        "has_port": float(p.port is not None and p.port not in (80, 443)),
        "double_slash_path": float("//" in p.path),
        "num_params": p.query.count("&") + (1 if p.query else 0),
        "is_kz": float(p.suffix.endswith("kz")),
        "is_trusted": float(is_trusted(p)),
        "num_special_path": sum(path_q.count(c) for c in "~%$!*+,;"),
        "has_hex_encoding": float("%" in p.raw and re.search(r"%[0-9a-f]{2}", p.raw.lower()) is not None),
        "longest_token": max((len(t) for t in tokens), default=0),
        "path_has_exe": float(bool(re.search(r"\.(exe|apk|scr|bat|msi|js|vbs|ps1|zip|rar|iso)(\b|$)", p.path.lower()))),
    }


def feature_vector(p: ParsedURL) -> list[float]:
    f = features(p)
    return [float(f[n]) for n in FEATURE_NAMES]
