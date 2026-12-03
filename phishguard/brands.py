"""Справочники: бренды, которые чаще всего подделывают, подозрительные TLD, сокращатели ссылок."""

# Официальные домены брендов -> ключевые слова, по которым бренд узнаётся в чужом домене.
BRANDS: dict[str, list[str]] = {
    "kaspi.kz": ["kaspi", "kaspibank", "kaspigold"],
    "halykbank.kz": ["halyk", "halykbank", "homebank"],
    "homebank.kz": ["homebank"],
    "egov.kz": ["egov", "e-gov", "elicense"],
    "jusan.kz": ["jusan", "jysan"],
    "bcc.kz": ["bcc", "centercredit"],
    "forte.kz": ["forte", "fortebank"],
    "freedombank.kz": ["freedom", "ffin"],
    "kazpost.kz": ["kazpost", "post.kz", "kazpochta"],
    "olx.kz": ["olx"],
    "kolesa.kz": ["kolesa"],
    "krisha.kz": ["krisha"],
    "wildberries.ru": ["wildberries", "wb"],
    "ozon.ru": ["ozon"],
    "telegram.org": ["telegram", "tgram"],
    "whatsapp.com": ["whatsapp"],
    "instagram.com": ["instagram", "insta"],
    "facebook.com": ["facebook", "fb"],
    "google.com": ["google", "gmail"],
    "apple.com": ["apple", "icloud", "appleid"],
    "microsoft.com": ["microsoft", "office365", "outlook", "onedrive"],
    "paypal.com": ["paypal"],
    "binance.com": ["binance"],
    "steamcommunity.com": ["steam", "steamcommunity"],
    "mail.ru": ["mailru"],
    "yandex.kz": ["yandex"],
    "sberbank.kz": ["sberbank", "sber"],
    "gov.kz": ["gov"],
    "esil.edu.kz": ["esil"],
}

# Домены, которые считаются доверенными (точное совпадение зарегистрированного домена).
TRUSTED_DOMAINS: set[str] = set(BRANDS) | {
    "youtube.com", "youtu.be", "wikipedia.org", "github.com", "linkedin.com",
    "tiktok.com", "vk.com", "x.com", "twitter.com", "zoom.us", "amazon.com",
    "netflix.com", "spotify.com", "stackoverflow.com", "hh.kz", "tengrinews.kz",
    "nur.kz", "zakon.kz", "kn.kz", "chocolife.me", "aviata.kz", "2gis.kz",
    "beeline.kz", "kcell.kz", "tele2.kz", "altel.kz", "kazakhtelecom.kz",
    "enbek.kz", "edu.gov.kz", "stat.gov.kz", "kgd.gov.kz", "nationalbank.kz",
    "t.me", "wa.me", "claude.ai", "anthropic.com", "openai.com", "office.com",
    "live.com", "dropbox.com", "docs.google.com", "drive.google.com",
}

SUSPICIOUS_TLDS: set[str] = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "icu", "online",
    "site", "live", "shop", "work", "rest", "monster", "cyou", "sbs", "cfd",
    "quest", "zip", "mov", "support", "info", "biz", "win", "loan", "bid",
    "kim", "country", "stream", "gdn", "men", "review", "fit", "pw", "cc", "ws",
    "lat", "bond", "today", "vip", "space", "fun", "store", "pro", "help",
}

# Файлообменники: сам сервис настоящий, но файл по ссылке мог загрузить кто угодно.
# Значение — название сервиса и его разработчик для пояснения пользователю.
FILE_HOSTS: dict[str, str] = {
    "quickshare.samsungcloud.com": "Quick Share (Samsung)",
    "drive.google.com": "Google Диск (Google)",
    "drive.usercontent.google.com": "Google Диск (Google)",
    "dropbox.com": "Dropbox",
    "dl.dropboxusercontent.com": "Dropbox",
    "mega.nz": "MEGA",
    "mega.io": "MEGA",
    "disk.yandex.ru": "Яндекс Диск (Яндекс)",
    "disk.yandex.kz": "Яндекс Диск (Яндекс)",
    "disk.yandex.com": "Яндекс Диск (Яндекс)",
    "yadi.sk": "Яндекс Диск (Яндекс)",
    "wetransfer.com": "WeTransfer",
    "we.tl": "WeTransfer",
    "mediafire.com": "MediaFire",
    "1drv.ms": "OneDrive (Microsoft)",
    "onedrive.live.com": "OneDrive (Microsoft)",
    "cloud.mail.ru": "Облако Mail.ru (VK)",
    "files.fm": "Files.fm",
    "gofile.io": "Gofile",
    "pixeldrain.com": "Pixeldrain",
    "sendspace.com": "SendSpace",
    "catbox.moe": "Catbox",
    "transfer.sh": "transfer.sh",
    "uploadnow.io": "UploadNow",
    "filetransfer.io": "FileTransfer.io",
    "anonfiles.com": "AnonFiles",
}

SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "clck.ru", "vk.cc", "tiny.cc",
    "rb.gy", "s.id", "qr.co", "lnkd.in", "v.gd", "u.to", "bitly.com",
}

# Слова-триггеры в URL (рус/каз транслит + англ).
URL_KEYWORDS: list[str] = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "password", "passwd", "bank", "wallet",
    "payment", "pay", "oplata", "bonus", "prize", "gift", "win", "promo",
    "free", "claim", "reward", "auth", "unlock", "suspend", "blocked", "limit",
    "support", "service", "cabinet", "kabinet", "lk", "vyplata", "vozvrat",
    "kompensaciya", "kompensatsiya", "posobie", "subsidiya", "dostavka",
    "delivery", "track", "invoice", "refund", "crypto", "airdrop", "giveaway",
]

# Символы, похожие на латиницу (гомоглифы) — кириллица и греческий.
HOMOGLYPHS = set("аеорсухіјѕԁɡοντеАВЕКМНОРСТХ")
