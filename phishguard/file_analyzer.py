"""Статический анализ файлов на признаки фишинга и вредоносного ПО.

Ничего не запускает и не распаковывает на диск — только анализ байтов в памяти.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile

from .verdict import Verdict

EXEC_EXT = {"exe", "scr", "bat", "cmd", "com", "pif", "msi", "dll", "cpl", "reg"}
SCRIPT_EXT = {"ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "jar", "chm"}
DISK_EXT = {"iso", "img"}
DANGEROUS_EXT = EXEC_EXT | SCRIPT_EXT | DISK_EXT | {"lnk", "apk"}
DOC_EXT = {"pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "txt",
           "rtf", "jpg", "jpeg", "png", "gif", "webp", "mp4", "mov", "avi", "mkv", "webm", "mp3",
           "zip", "rar", "7z", "csv", "html", "htm", "odt"}
OOXML_EXT = {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm", "dotm", "xltm"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
ARCHIVE_TYPES = {"zip", "rar", "7z", "iso"}

# Какие реальные типы допустимы для расширения.
EXPECTED_TYPES: dict[str, set[str]] = {
    "pdf": {"pdf"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "png": {"png"}, "gif": {"gif"},
    "webp": {"webp"}, "mp4": {"mp4"}, "mov": {"mp4"}, "m4v": {"mp4"}, "avi": {"avi"},
    "mkv": {"mkv"}, "webm": {"mkv"}, "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"},
    "docm": {"zip"}, "xlsm": {"zip"}, "doc": {"ole"}, "xls": {"ole"}, "ppt": {"ole"},
    "zip": {"zip"}, "rar": {"rar"}, "7z": {"7z"}, "txt": {"text"}, "csv": {"text"},
    "mp3": {"mp3"},
}
DANGEROUS_REAL = {"pe": "исполняемый файл Windows (.exe)", "elf": "исполняемый файл Linux",
                  "macho": "исполняемый файл macOS", "lnk": "ярлык Windows (.lnk)"}

PS_IOCS = [
    (r"-enc(odedcommand)?\b", "закодированная команда PowerShell"),
    (r"downloadstring|downloadfile", "загрузка файлов из интернета"),
    (r"\biex\b|invoke-expression", "выполнение произвольного кода (IEX)"),
    (r"frombase64string", "декодирование скрытого кода"),
    (r"bitsadmin", "скрытая загрузка через bitsadmin"),
    (r"certutil[^\n]{0,40}-urlcache", "загрузка через certutil"),
    (r"\bmshta\b", "запуск через mshta"),
    (r"\brundll32\b", "запуск через rundll32"),
    (r"\bregsvr32\b", "запуск через regsvr32"),
    (r"wscript\.shell", "запуск команд через WScript.Shell"),
]
HTML_OBFUSCATION = [r"eval\(", r"atob\(", r"unescape\(", r"document\.write", r"fromcharcode"]


def _detect_type(data: bytes) -> str:
    h = data[:16]
    if h.startswith(b"MZ"):
        return "pe"
    if h.startswith(b"\x7fELF"):
        return "elf"
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    if h.startswith(b"PK\x03\x04") or h.startswith(b"PK\x05\x06"):
        return "zip"
    if h.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if h.startswith(b"%PDF") or b"%PDF" in data[:1024]:
        return "pdf"
    if h.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if h.startswith(b"\x89PNG"):
        return "png"
    if h.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if h[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "webp"
    if h[:4] == b"RIFF" and h[8:12] == b"AVI ":
        return "avi"
    if h[4:8] == b"ftyp":
        return "mp4"
    if h.startswith(b"\x1a\x45\xdf\xa3"):
        return "mkv"
    if h.startswith(b"ID3") or h[:2] in (b"\xff\xfb", b"\xff\xf3"):
        return "mp3"
    if h.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    sample = data[:4096]
    if sample and not b"\x00" in sample:
        try:
            sample.decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            try:
                sample.decode("cp1251")
                return "text"
            except UnicodeDecodeError:
                pass
    return "unknown"


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _text(data: bytes, limit: int = 2_000_000) -> str:
    chunk = data[:limit]
    try:
        return chunk.decode("utf-8")
    except UnicodeDecodeError:
        return chunk.decode("latin-1", errors="ignore")


def _safe(fn, *args) -> None:
    try:
        fn(*args)
    except Exception:  # анализ не должен падать на битых файлах
        pass


def _check_name(v: Verdict, name: str) -> None:
    ext = _ext(name)
    if "‮" in name:
        v.add("В имени файла спрятан символ RTLO — он переворачивает расширение, чтобы выдать программу за документ", 0.9)
    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in DANGEROUS_EXT and parts[-2] in DOC_EXT:
        v.add(f"Двойное расширение «.{parts[-2]}.{parts[-1]}»: программа маскируется под документ", 0.9)
    if ext in EXEC_EXT or ext in {"lnk"}:
        v.add(f"Исполняемый файл (.{ext}) — запуск может заразить компьютер", 0.8)
    elif ext in SCRIPT_EXT:
        v.add(f"Файл-скрипт (.{ext}) — при открытии выполняет команды на компьютере", 0.8)
    elif ext == "apk":
        v.add("Android-приложение (.apk) не из Google Play. Мошенники в Казахстане рассылают "
              "поддельные «банковские» и «госприложения» через WhatsApp и Telegram", 0.75)
    elif ext in DISK_EXT:
        v.add(f"Образ диска (.{ext}) — часто используется, чтобы обойти антивирус почты", 0.6)


def _check_mismatch(v: Verdict, ext: str, real: str) -> None:
    if real in DANGEROUS_REAL and ext not in DANGEROUS_EXT:
        v.add(f"Файл выдаёт себя за .{ext or 'без расширения'}, но на самом деле это {DANGEROUS_REAL[real]}", 0.95)
        return
    expected = EXPECTED_TYPES.get(ext)
    if expected and real not in expected and real != "unknown":
        v.add(f"Содержимое не соответствует расширению: .{ext}, а внутри {real.upper()}", 0.5)


def _check_zip(v: Verdict, data: bytes, ext: str, urls: list[str]) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        v.details["archive_members"] = names[:20]
        v.details["archive_count"] = len(names)
        is_ooxml = any(n.startswith(("word/", "xl/", "ppt/")) for n in names) or ext in OOXML_EXT
        if is_ooxml:
            v.details["office_type"] = "ooxml"
            macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
            if macros:
                v.details["macros"] = macros
                v.add("Документ содержит макросы (VBA) — классический способ заражения через «счета» и «договоры»", 0.7)
            for n in names:
                if not (n.endswith(".rels") or n.endswith(".xml")):
                    continue
                info = zf.getinfo(n)
                if info.file_size > 5_000_000:
                    continue
                xml = zf.read(n).decode("utf-8", errors="ignore")
                if re.search(r'TargetMode="External"', xml) and re.search(r'Target="https?://', xml) and (
                        "attachedTemplate" in xml or "settings.xml.rels" in n or "oleObject" in xml):
                    v.add("Документ загружает внешний шаблон из интернета (атака Remote Template Injection)", 0.75)
                    break
            for n in names:
                if n.endswith((".xml", ".rels")) and zf.getinfo(n).file_size < 5_000_000:
                    urls.extend(re.findall(r'https?://[^\s"<>]+', zf.read(n).decode("utf-8", errors="ignore")))
            # служебные ссылки схем OOXML не интересны
            urls[:] = [u for u in urls if not re.search(r"schemas\.(openxmlformats|microsoft)\.|purl\.org|w3\.org", u)]
            return
        bad, nested = [], []
        encrypted = any(i.flag_bits & 0x1 for i in infos)
        for n in names:
            e = _ext(n)
            if e in DANGEROUS_EXT:
                bad.append(n)
            elif e in {"zip", "rar", "7z", "iso", "img"}:
                nested.append(n)
            parts = n.lower().split(".")
            if len(parts) >= 3 and parts[-1] in DANGEROUS_EXT and parts[-2] in DOC_EXT:
                v.add(f"В архиве файл с двойным расширением: {n}", 0.9)
        if bad:
            v.details["dangerous_members"] = bad[:20]
            risk = 0.75 if any(_ext(b) in EXEC_EXT | SCRIPT_EXT | {"lnk", "apk"} for b in bad) else 0.5
            v.add(f"В архиве исполняемые файлы или скрипты: {', '.join(bad[:5])}", risk)
        if encrypted:
            v.add("Архив защищён паролем — так злоумышленники прячут вирусы от антивирусов", 0.5 if bad or not names else 0.4)
        if nested:
            v.add(f"Вложенные архивы ({', '.join(nested[:3])}) — частый приём сокрытия вредоносного файла", 0.3)
        for i in infos:
            if _ext(i.filename) in {"txt", "html", "htm", "url", "svg"} and i.file_size < 1_000_000 and not (i.flag_bits & 0x1):
                urls.extend(re.findall(r'https?://[^\s"<>\']+', zf.read(i).decode("utf-8", errors="ignore")))


def _check_ole(v: Verdict, data: bytes) -> None:
    import olefile

    ole = olefile.OleFileIO(io.BytesIO(data))
    try:
        streams = ["/".join(s) for s in ole.listdir()]
    finally:
        ole.close()
    macro = [s for s in streams if re.search(r"(^|/)(macros|_vba_project|vba)(/|$)", s, re.I)]
    v.details["office_type"] = "ole"
    if macro:
        v.details["macros"] = macro[:10]
        v.add("Документ Office содержит макросы (VBA) — могут скачать и запустить вирус", 0.7)


def _check_pdf(v: Verdict, data: bytes, urls: list[str]) -> None:
    txt = _text(data, 10_000_000)
    keys = {k: len(re.findall(re.escape(k) + r"\b", txt)) for k in
            ["/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/SubmitForm", "/URI"]}
    v.details["pdf_keys"] = {k: c for k, c in keys.items() if c}
    has_js = keys["/JavaScript"] or keys["/JS"]
    if keys["/Launch"]:
        v.add("PDF пытается запустить внешнюю программу (/Launch)", 0.85)
    if has_js and (keys["/OpenAction"] or keys["/AA"]):
        v.add("PDF автоматически выполняет JavaScript при открытии", 0.75)
    elif has_js:
        v.add("PDF содержит JavaScript", 0.45)
    if keys["/EmbeddedFile"]:
        v.add("PDF содержит вложенные файлы", 0.35)
    if keys["/SubmitForm"]:
        v.add("PDF содержит форму, отправляющую данные на сервер", 0.4)
    urls.extend(re.findall(r"/URI\s*\(\s*([^)\s]+)\s*\)", txt))


def _check_html(v: Verdict, data: bytes, urls: list[str], is_svg: bool) -> None:
    html = _text(data, 5_000_000)
    low = html.lower()
    if re.search(r"<input[^>]+type\s*=\s*[\"']?password", low):
        v.add("Файл содержит форму ввода пароля — так выглядят фишинговые «страницы входа» во вложениях", 0.65)
    for action in re.findall(r"<form[^>]+action\s*=\s*[\"']?(https?://[^\"'\s>]+)", html, re.I):
        v.add(f"Форма отправляет введённые данные на внешний сервер: {action[:80]}", 0.6)
        urls.append(action)
        break
    obf = [p for p in HTML_OBFUSCATION if re.search(p, low)]
    if re.search(r"[A-Za-z0-9+/]{400,}={0,2}", html):
        obf.append("base64")
    if obf:
        v.details["obfuscation"] = obf
        v.add("Скрытый (обфусцированный) JavaScript-код", 0.45 if len(obf) >= 2 else 0.3)
    if re.search(r"http-equiv\s*=\s*[\"']?refresh|window\.location|location\.href\s*=|location\.replace\(", low):
        v.add("Автоматическое перенаправление на другой сайт", 0.35)
    if is_svg and "<script" in low:
        v.add("SVG-картинка содержит скрипт — популярный сейчас способ фишинговых вложений", 0.7)
    urls.extend(re.findall(r'(?:href|src|action)\s*=\s*["\']?(https?://[^"\'\s>]+)', html, re.I))


def _check_script(v: Verdict, data: bytes, urls: list[str]) -> None:
    txt = _text(data)
    low = txt.lower()
    hits = [desc for pat, desc in PS_IOCS if re.search(pat, low)]
    if hits:
        v.details["script_iocs"] = hits
        v.add("Вредоносные команды в тексте: " + ", ".join(hits[:4]), min(0.9, 0.45 + 0.15 * len(hits)))
    try:
        from .url_features import extract_urls

        urls.extend(extract_urls(txt, limit=20))
    except Exception:
        urls.extend(re.findall(r"https?://[^\s\"'<>]+", txt)[:20])


def _check_urls(v: Verdict, urls: list[str]) -> None:
    seen: list[str] = []
    for u in urls:
        u = u.strip().rstrip(".,;)'\"")
        if u and u not in seen:
            seen.append(u)
    v.details["urls"] = seen[:20]
    if not seen:
        return
    try:
        from .url_analyzer import analyze_url
    except Exception:
        return
    for u in seen[:5]:
        try:
            v.children.append(analyze_url(u, online=False))
        except Exception:
            continue


def analyze_file(data: bytes, filename: str, mime: str | None = None, check_urls: bool = True) -> Verdict:
    filename = filename or "file"
    v = Verdict(kind="file", target=filename)
    ext = _ext(filename)
    real = "unknown"
    try:
        real = _detect_type(data)
    except Exception:
        pass
    v.details.update({
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "real_type": real,
        "extension": ext,
        "mime": mime,
    })
    urls: list[str] = []

    _safe(_check_name, v, filename)
    _safe(_check_mismatch, v, ext, real)
    if real in DANGEROUS_REAL and not v.reasons:
        v.add(f"Это {DANGEROUS_REAL[real]}", 0.8)
    if real == "zip":
        _safe(_check_zip, v, data, ext, urls)
    elif real == "ole":
        _safe(_check_ole, v, data)
    elif real == "pdf":
        _safe(_check_pdf, v, data, urls)
    elif real in ("rar", "7z"):
        v.add(f"Архив {real.upper()} нельзя проверить изнутри — открывайте только от знакомых отправителей", 0.2)
    if real == "text" or ext in HTML_EXT:
        low_head = _text(data[:4096]).lower()
        if ext in HTML_EXT or "<html" in low_head or "<svg" in low_head or "<form" in low_head:
            _safe(_check_html, v, data, urls, ext == "svg" or "<svg" in low_head)
        _safe(_check_script, v, data, urls)
    if check_urls:
        _safe(_check_urls, v, urls)
    else:
        v.details["urls"] = list(dict.fromkeys(urls))[:20]
    if not v.reasons:
        v.details["note"] = "Признаков угроз при статическом анализе не найдено"
    return v
