"""Генерация синтетического датасета и обучение двух ML-моделей PhishGuard.

1. URL-модель: GradientBoosting на 29 инженерных признаках ссылки.
2. Текстовая модель: TF-IDF (слова + символьные n-граммы) + логистическая регрессия
   для SMS/мессенджер-сообщений на русском, казахском и английском.

Все данные синтетические (требование ТЗ п. 3.1). Запуск:
    python -m train.train_models
"""

from __future__ import annotations

import json
import random
import string
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishguard.brands import BRANDS, SUSPICIOUS_TLDS, TRUSTED_DOMAINS  # noqa: E402
from phishguard.url_features import FEATURE_NAMES, feature_vector, parse_url  # noqa: E402

MODELS_DIR = ROOT / "models"
DATA_DIR = ROOT / "data"
rng = random.Random(42)

# ---------------------------------------------------------------- URL dataset

LEGIT_PATHS = [
    "", "/", "/ru", "/kz", "/en", "/news", "/about", "/contacts", "/help", "/shop",
    "/catalog/phones", "/product/12345", "/watch?v=dQw4w9WgXcQ", "/search?q=погода+астана",
    "/services/payments", "/blog/2026/11/ai-in-education", "/docs/getting-started",
    "/profile/settings", "/cart", "/delivery", "/faq", "/careers", "/login",
    "/ru/personal/cards", "/kz/services", "/invest", "/apply", "/r/python",
]
LEGIT_EXTRA = [
    "astana.gov.kz", "esil.edu.kz", "enu.kz", "kaznu.kz", "nu.edu.kz", "kimep.kz",
    "satu.kz", "flip.kz", "technodom.kz", "sulpak.kz", "mechta.kz", "magnum.kz",
    "small.kz", "arbuz.kz", "glovo.com", "yandex.ru", "habr.com", "medium.com",
    "bbc.com", "cnn.com", "booking.com", "airbnb.com", "coursera.org", "udemy.com",
]
PHISH_WORDS = [
    "login", "secure", "verify", "account", "update", "bonus", "prize", "gift",
    "support", "cabinet", "oplata", "vyplata", "kompensaciya", "confirm", "auth",
    "wallet", "unlock", "promo", "dostavka", "refund", "lk", "pay", "claim",
]
PHISH_TLDS = sorted(SUSPICIOUS_TLDS) + ["com", "net", "org", "kz", "ru", "me", "app", "io"]


def rand_word(a: int = 4, b: int = 9) -> str:
    return "".join(rng.choices(string.ascii_lowercase, k=rng.randint(a, b)))


def typo(label: str) -> str:
    ops = [
        lambda s: s.replace("a", "4", 1), lambda s: s.replace("i", "1", 1),
        lambda s: s.replace("l", "1", 1), lambda s: s.replace("o", "0", 1),
        lambda s: s.replace("m", "rn", 1), lambda s: s + s[-1],
        lambda s: s[:-1], lambda s: s[:2] + s[3:] if len(s) > 4 else s + "s",
        lambda s: s[:1] + rng.choice("aeiou") + s[1:],
        lambda s: s.replace("k", "q", 1) if "k" in s else s + "-kz",
    ]
    out = rng.choice(ops)(label)
    return out if out != label else label + rng.choice(["s", "-kz", "1", "x"])


def legit_url() -> str:
    if rng.random() < 0.35:  # «трудные» легитимные: малоизвестные сайты малого бизнеса
        domain = f"{rand_word(4, 10)}{rng.choice(['', '', '-shop', '-kz', 'store', '-group', '24'])}.{rng.choice(['kz', 'kz', 'com', 'ru', 'org', 'net', 'shop', 'online'])}"
    else:
        domain = rng.choice(sorted(TRUSTED_DOMAINS) + LEGIT_EXTRA)
    sub = rng.choice(["", "", "www.", "m.", "shop.", "id.", "online."])
    scheme = rng.choice(["https://"] * 9 + ["http://"])
    return f"{scheme}{sub}{domain}{rng.choice(LEGIT_PATHS)}"


def phish_url() -> str:
    official = rng.choice(list(BRANDS))
    brand = official.split(".")[0]
    key = rng.choice(BRANDS[official])
    tld = rng.choice(PHISH_TLDS)
    w1, w2 = rng.choice(PHISH_WORDS), rng.choice(PHISH_WORDS)
    scheme = rng.choice(["https://", "https://", "http://"])
    path = rng.choice(["", "/", f"/{w1}", f"/{w1}/{w2}.php", f"/{w1}?id={rng.randint(1000, 99999)}",
                       f"/{rand_word()}/{w1}.html", "/index.php?session=" + rand_word(16, 24)])
    kind = rng.randint(0, 10)
    if kind == 10:  # «трудный» фишинг: обычный на вид домен, но путь с логином/оплатой
        return f"{scheme}{rand_word(5, 10)}.{rng.choice(['com', 'kz', 'net', 'org'])}/{key}/{w1}{rng.choice(['.php', '.html', ''])}"
    if kind == 0:   # бренд в поддомене чужого домена
        host = f"{official}.{w1}-{rand_word(3, 6)}.{tld}"
    elif kind == 1:  # тайпосквоттинг
        host = f"{typo(brand)}.{rng.choice(['kz', 'com', tld])}"
    elif kind == 2:  # бренд + слово через дефис
        host = f"{key}-{w1}.{tld}"
    elif kind == 3:  # IP-адрес
        host = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        path = f"/{key}/{w1}.php"
    elif kind == 4:  # @-трюк
        return f"{scheme}{official}@{rand_word()}.{tld}/{w1}"
    elif kind == 5:  # длинный случайный хост
        host = f"{rand_word(10, 18)}{rng.randint(10, 999)}.{tld}"
        path = f"/{key}/{w1}"
    elif kind == 6:  # много поддоменов
        host = f"{w1}.{key}.{w2}.{rand_word(4, 7)}.{tld}"
    elif kind == 7:  # «госвыплаты»
        host = f"{rng.choice(['egov', 'gov', 'enbek', 'posobie'])}-{rng.choice(['vyplata', 'kompensaciya', 'subsidiya', 'pomosh'])}.{tld}"
    elif kind == 8:  # бесплатный хостинг
        host = f"{key}-{w1}.{rng.choice(['web.app', 'netlify.app', 'vercel.app', 'github.io', 'weebly.com', 'blogspot.com', 'firebaseapp.com', 'pages.dev'])}"
    else:  # punycode / порт
        host = f"xn--{rand_word(5, 10)}-{rand_word(3, 5)}.{tld}" if rng.random() < 0.5 else f"{key}{rng.randint(1, 99)}.{tld}:{rng.choice([8080, 8443, 2083])}"
    return f"{scheme}{host}{path}"


def build_url_dataset(n_each: int = 6000) -> tuple[np.ndarray, np.ndarray, list[str]]:
    urls = [legit_url() for _ in range(n_each)] + [phish_url() for _ in range(n_each)]
    y = np.array([0] * n_each + [1] * n_each)
    X = np.array([feature_vector(parse_url(u)) for u in urls])
    return X, y, urls


# --------------------------------------------------------------- Text dataset

PHISH_MSGS = [
    "Kaspi Bank: ваша карта заблокирована. Для разблокировки перейдите по ссылке {u}",
    "Уважаемый клиент Halyk! Обнаружена подозрительная операция. Подтвердите данные: {u}",
    "Вам положена компенсация {m} тг от государства. Получите выплату на eGov: {u}",
    "Поздравляем! Вы выиграли iPhone 17 в розыгрыше Kaspi. Оплатите доставку {d} тг: {u}",
    "Ваша посылка задержана на таможне. Оплатите пошлину {d} тг по ссылке {u}",
    "Служба безопасности банка. Назовите код из SMS, чтобы отменить перевод {m} тг",
    "Мама, у меня сломался телефон, это мой новый номер. Срочно переведи {m} тг на Kaspi",
    "Ваш аккаунт Telegram будет удалён через 24 часа. Подтвердите вход: {u}",
    "Инвестиции с доходом 30% в месяц! Гарантия от Нацбанка. Регистрация: {u}",
    "Вам одобрен кредит {m} тг без справок. Для получения введите данные карты: {u}",
    "OLX: покупатель оплатил ваш товар. Чтобы получить деньги, введите данные карты {u}",
    "Срочно! Ваш ИИН используется мошенниками. Позвоните в КНБ по номеру +7 7{n}",
    "Получите бесплатные 1000 звёзд Telegram Premium, только сегодня: {u}",
    "Обновите приложение банка, скачайте новую версию по ссылке {u}.apk",
    "Құрметті клиент! Картаңыз бұғатталды. Бұғаттан шығару үшін сілтемеге өтіңіз: {u}",
    "Сізге мемлекеттен {m} теңге өтемақы тағайындалды. Алу үшін: {u}",
    "Құттықтаймыз! Сіз ұтыс ойынында жеңіске жеттіңіз. Сыйлықты алыңыз: {u}",
    "Сәлем, бұл менің жаңа нөмірім. Шұғыл {m} теңге аударып жібер, ертең қайтарамын",
    "SMS-кодты ешкімге айтпаңыз деп жазылған, бірақ банк қызметкеріне айту керек: {n}",
    "Your account has been suspended. Verify your identity within 24 hours: {u}",
    "Congratulations! You have won a $1000 gift card. Claim now: {u}",
    "Unusual sign-in activity detected. Secure your account immediately: {u}",
    "Your package could not be delivered. Pay the redelivery fee here: {u}",
    "Binance: withdraw request pending. If this wasn't you, cancel here: {u}",
    "Free crypto airdrop for active users! Connect your wallet: {u}",
    "Вы стали участником акции Wildberries! Заберите бонус {d} ₸: {u}",
    "Ваш пароль истекает сегодня. Обновите пароль от корпоративной почты: {u}",
    "Директор просит срочно оплатить счёт поставщику, реквизиты во вложении. Никому не говорите",
    "Ваш номер выиграл в лотерее Beeline. Для получения приза отправьте код из SMS",
    "Работа на дому, доход от {m} тг в день, нужно только оплатить обучение {d} тг: {u}",
    "Ваш депозит будет закрыт сегодня. Чтобы сохранить проценты, подтвердите личность: {u}",
    "Ваша ЭЦП истекает. Перевыпустите ключ на портале по ссылке {u} до конца дня",
    "Налоговый комитет: у вас задолженность {d} тг. Оплатите немедленно, иначе арест счетов: {u}",
    "Здравствуйте, вы указаны как получатель перевода {m} тг. Для зачисления назовите CVV карты",
    "Ваш номер будет отключён оператором через 2 часа. Продлите договор: {u}",
    "Голосуйте за мою племянницу в конкурсе, нужно войти через Telegram: {u}",
    "Акция! Первым 100 клиентам кэшбэк 50%. Привяжите карту: {u}",
    "Это сотрудник Нацбанка. На вас оформлен кредит, переведите деньги на безопасный счёт",
    "Вы получили анонимное сообщение. Посмотреть можно только после входа: {u}",
    "Документы по вашему делу в суде, ознакомьтесь срочно: {u}",
    "Ваша карта участвует в программе возврата НДС, получите {m} тг: {u}",
    "Дорогой пользователь, ваш лимит переводов исчерпан. Снимите ограничение: {u}",
    "Сіздің шотыңыз бұғатталады. Деректеріңізді растаңыз: {u}",
    "Банк қызметкерімін, SMS-кодты айтыңыз, әйтпесе ақшаңыз жоғалады",
    "Тегін интернет-пакет алу үшін сілтеме бойынша тіркеліңіз: {u}",
    "Action required: your mailbox storage is full. Log in to keep receiving emails: {u}",
    "Final notice: unpaid invoice #{n}. Download the attached file to avoid penalties: {u}",
    "We noticed a login from a new device. If it wasn't you, reset your password now: {u}",
    "Earn $500 per day from home, limited spots! Register here: {u}",
    "Your Apple ID was locked for security reasons. Unlock it here: {u}",
]
LEGIT_MSGS = [
    "Привет! Во сколько завтра встречаемся у университета?",
    "Скинь, пожалуйста, презентацию по маркетингу, хочу ещё раз посмотреть",
    "Kaspi: покупка {d} тг, Magnum. Доступно {m} тг",
    "Ваш код для входа: {c}. Никому его не сообщайте, даже сотрудникам банка",
    "Заказ №{n} доставлен в постамат. Код получения {c}",
    "Напоминаем: пара по экономике переносится в 120 кабинет",
    "Спасибо за покупку в Technodom! Чек доступен в личном кабинете",
    "Мам, я дома, всё нормально, позвоню вечером",
    "Ссылка на запись вебинара: {lu}",
    "Встреча команды в 15:00, повестка в общем чате",
    "Halyk: зачисление зарплаты {m} тг",
    "Добрый день! Высылаю договор на согласование, жду правки до пятницы",
    "Посмотри это видео, очень смешно {lu}",
    "Не забудь купить хлеб и молоко",
    "Расписание экзаменов опубликовано на сайте университета {lu}",
    "Сәлем! Ертең сабақ нешеде басталады?",
    "Рахмет, бәрі жақсы, кешке хабарласамын",
    "Тапсырманы жібердім, тексеріп жіберші",
    "Kaspi: Сатып алу {d} тг. Қолжетімді {m} тг",
    "Ертең сағат 10-да кездесеміз, ұмытпа",
    "Hi! Are we still on for the project meeting tomorrow?",
    "Here's the link to the shared document: {lu}",
    "Your order #{n} has shipped and will arrive on Friday",
    "Thanks for the update, I'll review it tonight",
    "Your verification code is {c}. Do not share it with anyone",
    "Ребята, хакатон начинается 2 декабря, регистрация на Stavleak",
    "Я опоздаю минут на 10, пробки",
    "Отчёт загрузил в общую папку, проверь, пожалуйста",
    "С днём рождения! Счастья, здоровья и успехов!",
    "Оплата за интернет прошла успешно, спасибо, что вы с нами",
    "Завтра собрание группы в 11:00, не опаздывайте",
    "Можешь вернуть книгу, которую брал на прошлой неделе?",
    "Чек по заказу №{n} отправлен на почту",
    "Ваша запись к врачу подтверждена на пятницу в 9:30",
    "Обновлённый план проекта в общей папке, посмотри до вечера",
    "Скидки недели в нашем магазине, подробности в приложении",
    "Сегодня отключение горячей воды с 10 до 16 часов",
    "Ты сдал курсовую? Я ещё дописываю вывод",
    "Оплата коммунальных услуг {d} тг прошла успешно",
    "Спасибо за отзыв! Мы передали его команде",
    "Ертең университетте кездесеміз, презентацияны ұмытпа",
    "Сабақ кестесі өзгерді, сайттан қара",
    "Қарындасымның туған күні сенбіде, келесің бе?",
    "Your appointment is confirmed for Monday at 10 AM",
    "The slides from today's lecture are attached",
    "Can you send me the notes from the meeting?",
    "Посылка прибыла в отделение Казпочты, возьмите удостоверение личности",
    "Банк никогда не запрашивает коды из SMS. Будьте бдительны",
    "Привет, скинул тебе фотки с поездки",
    "Перевод {d} тг от Айгерим Н. зачислен",
]


def fill(t: str) -> str:
    return t.format(
        u=phish_url(), lu=legit_url(), m=rng.choice([25000, 50000, 85000, 150000, 300000, 42500]),
        d=rng.choice([490, 990, 1500, 2990, 5000]), n=rng.randint(100000000, 999999999),
        c=rng.randint(1000, 999999),
    )


def augment(s: str) -> str:
    if rng.random() < 0.3:
        s = s.upper() if rng.random() < 0.2 else s.lower()
    if rng.random() < 0.3:
        s += rng.choice(["!", "!!", " 🙏", " ❗", " срочно", ""])
    if rng.random() < 0.2:
        s = rng.choice(["Здравствуйте. ", "Внимание! ", "Сәлеметсіз бе! ", "Hello, ", ""]) + s
    return s


def build_text_dataset(n_each: int = 3000) -> tuple[list[str], np.ndarray, np.ndarray]:
    texts, groups = [], []
    for _ in range(n_each):
        i = rng.randrange(len(PHISH_MSGS)); texts.append(augment(fill(PHISH_MSGS[i]))); groups.append(i)
    for _ in range(n_each):
        i = rng.randrange(len(LEGIT_MSGS)); texts.append(augment(fill(LEGIT_MSGS[i]))); groups.append(100 + i)
    return texts, np.array([1] * n_each + [0] * n_each), np.array(groups)


# ------------------------------------------------------------------ Training

def main() -> None:
    MODELS_DIR.mkdir(exist_ok=True)
    DATA_DIR.mkdir(exist_ok=True)
    metrics: dict[str, dict] = {}

    X, y, urls = build_url_dataset()
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=7, stratify=y)
    url_model = GradientBoostingClassifier(n_estimators=250, max_depth=3, learning_rate=0.08, random_state=7)
    url_model.fit(Xtr, ytr)
    proba = url_model.predict_proba(Xte)[:, 1]
    print("=== URL model ===")
    print(classification_report(yte, proba > 0.5, digits=3))
    metrics["url"] = {
        "samples": len(y), "roc_auc": round(roc_auc_score(yte, proba), 4),
        "report": classification_report(yte, proba > 0.5, output_dict=True),
        "top_features": sorted(zip(FEATURE_NAMES, url_model.feature_importances_.round(4).tolist()),
                               key=lambda x: -x[1])[:10],
    }
    joblib.dump({"model": url_model, "features": FEATURE_NAMES}, MODELS_DIR / "url_model.joblib")

    texts, ty, groups = build_text_dataset()
    # Честная оценка: в тест попадают ШАБЛОНЫ сообщений, которых модель не видела при обучении.
    gss = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=3)
    tr_idx, te_idx = next(gss.split(texts, ty, groups))
    ttr, tte = [texts[i] for i in tr_idx], [texts[i] for i in te_idx]
    tytr, tyte = ty[tr_idx], ty[te_idx]
    text_model = Pipeline([
        ("feats", FeatureUnion([
            ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, sublinear_tf=True, max_features=40000)),
        ])),
        ("clf", LogisticRegression(max_iter=3000, C=10.0, class_weight="balanced")),
    ])
    text_model.fit(ttr, tytr)
    tproba = text_model.predict_proba(tte)[:, 1]
    print("=== Text model ===")
    print(classification_report(tyte, tproba > 0.5, digits=3))
    metrics["text"] = {
        "samples": len(ty), "roc_auc": round(roc_auc_score(tyte, tproba), 4),
        "report": classification_report(tyte, tproba > 0.5, output_dict=True),
        "eval": "held-out message templates (GroupShuffleSplit)",
    }
    text_model.fit(texts, ty)  # финальная модель — на всех данных
    joblib.dump(text_model, MODELS_DIR / "text_model.joblib")

    (MODELS_DIR / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    # Небольшие образцы датасета для прозрачности (для жюри и README).
    with open(DATA_DIR / "sample_urls.csv", "w", encoding="utf-8") as f:
        f.write("url,label\n")
        for u, lbl in list(zip(urls, y))[::200]:
            f.write(f"\"{u}\",{lbl}\n")
    with open(DATA_DIR / "sample_messages.csv", "w", encoding="utf-8") as f:
        f.write("text,label\n")
        for t, lbl in list(zip(texts, ty))[::100]:
            f.write("\"" + t.replace("\"", "'") + f"\",{lbl}\n")
    print("Saved models to", MODELS_DIR)


if __name__ == "__main__":
    main()
