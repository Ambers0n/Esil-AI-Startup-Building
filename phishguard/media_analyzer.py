"""Анализ изображений и видео: QR-коды (квишинг), подмена типа файла, кадры для ИИ-проверки."""

from __future__ import annotations

import logging
import os
import re
import tempfile

import cv2
import numpy as np

from .verdict import Verdict

log = logging.getLogger(__name__)

_URL_LIKE = re.compile(r"^(?:https?://|www\.)|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/|$)", re.IGNORECASE)


def _decode_qr(img: np.ndarray) -> list[str]:
    """Ищет QR-коды на исходном, серым и увеличенном вариантах кадра."""
    found: list[str] = []
    det = cv2.QRCodeDetector()
    variants = [img]
    try:
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img
        variants.append(gray)
        h, w = gray.shape[:2]
        if max(h, w) < 1200:
            variants.append(cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC))
    except cv2.error:
        pass
    for v in variants:
        try:
            ok, decoded, _, _ = det.detectAndDecodeMulti(v)
            if ok:
                found.extend(s for s in decoded if s)
            if not found:
                s, _, _ = det.detectAndDecode(v)
                if s:
                    found.append(s)
        except cv2.error:
            continue
        if found:
            break
    return list(dict.fromkeys(found))


def _magic_check(data: bytes, v: Verdict, media: str) -> bool:
    """True, если файл — замаскированный исполняемый файл/архив (анализ дальше не нужен)."""
    if data[:2] == b"MZ":
        v.add(f"Это не {media}, а исполняемая программа Windows (.exe), замаскированная под {media}", 0.95)
        v.details["real_type"] = "exe"
        return True
    if data[:4] == b"PK\x03\x04":
        v.add(f"Это не {media}, а архив (ZIP/APK), выдающий себя за {media}", 0.8)
        v.details["real_type"] = "zip"
        return True
    if data[:4] == b"\x7fELF":
        v.add(f"Это не {media}, а исполняемый файл Linux/Android", 0.9)
        v.details["real_type"] = "elf"
        return True
    return False


def _handle_payloads(payloads: list[str], v: Verdict, where: str) -> None:
    v.details["qr_payloads"] = payloads
    for p in payloads:
        low = p.lower().strip()
        if _URL_LIKE.search(low):
            # Ссылка в QR не видна до сканирования (квишинг) — минимум «подозрительно».
            v.add(f"{where} найден QR-код со ссылкой: {p[:120]}", 0.35)
            try:
                from .url_analyzer import analyze_url

                v.children.append(analyze_url(p, online=True))
            except Exception as e:  # noqa: BLE001 — url_analyzer может отсутствовать/упасть
                log.warning("URL-анализ QR не удался: %s", e)
        elif low.startswith(("bitcoin:", "ethereum:", "usdt:", "tron:", "litecoin:")) or re.fullmatch(r"(0x[0-9a-f]{40}|t[1-9a-z]{33}|(bc1|[13])[a-z0-9]{25,62})", low):
            v.add(f"{where} найден QR-код с адресом криптокошелька — частый приём мошенников", 0.45)
        elif low.startswith("wifi:"):
            v.add(f"{where} найден QR-код для подключения к Wi-Fi — подключайтесь только к известным сетям", 0.2)
        elif any(k in low for k in ("pay", "kaspi.kz/pay", "st00012", "oplata", "invoice")):
            v.add(f"{where} найден QR-код оплаты — проверьте получателя перед переводом", 0.3)
        else:
            v.add(f"{where} найден QR-код с текстом: {p[:80]}", 0.05)


def analyze_image(data: bytes, filename: str = "image.jpg") -> Verdict:
    v = Verdict(kind="image", target=filename)
    try:
        if _magic_check(data, v, "изображение"):
            return v
        arr = np.frombuffer(data, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR) if arr.size else None
        if img is None:
            v.add("Файл не является изображением (не удалось открыть как картинку)", 0.5)
            return v
        h, w = img.shape[:2]
        v.details.update({"width": w, "height": h})
        payloads = _decode_qr(img)
        v.details["qr_payloads"] = payloads
        if payloads:
            _handle_payloads(payloads, v, "На изображении")
    except Exception as e:  # noqa: BLE001
        log.warning("analyze_image failed: %s", e)
        v.details["error"] = str(e)
    return v


def _jpeg(frame: np.ndarray, max_side: int = 1024) -> bytes | None:
    h, w = frame.shape[:2]
    scale = min(1.0, max_side / max(h, w))
    if scale < 1.0:
        frame = cv2.resize(frame, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    ok, buf = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 80])
    return buf.tobytes() if ok else None


def analyze_video(data: bytes, filename: str = "video.mp4") -> Verdict:
    v = Verdict(kind="video", target=filename)
    path = None
    try:
        if _magic_check(data, v, "видео"):
            return v
        suffix = os.path.splitext(filename)[1] or ".mp4"
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
        path = tmp.name
        tmp.write(data)
        tmp.close()

        cap = cv2.VideoCapture(path)
        if not cap.isOpened():
            v.add("Видео не удалось открыть — файл повреждён или это не видео", 0.3)
            return v
        total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
        v.details["fps"] = round(fps, 2)
        v.details["duration_s"] = round(total / fps, 1) if fps > 0 and total > 0 else None

        n_samples = 24
        if total > 0:
            idxs = sorted({int(i) for i in np.linspace(0, max(total - 1, 0), num=min(n_samples, total))})
        else:
            idxs = list(range(n_samples))

        frames: list[np.ndarray] = []
        payloads: list[str] = []
        for i in idxs:
            if total > 0:
                cap.set(cv2.CAP_PROP_POS_FRAMES, i)
            ok, frame = cap.read()
            if not ok or frame is None:
                if total <= 0:
                    break
                continue
            frames.append(frame)
            for p in _decode_qr(frame):
                if p not in payloads:
                    payloads.append(p)
        cap.release()

        v.details["frames_checked"] = len(frames)
        v.details["qr_payloads"] = payloads
        if not frames:
            v.add("В видео не удалось прочитать ни одного кадра", 0.3)
            return v
        if payloads:
            _handle_payloads(payloads, v, "В видео")

        pick = sorted({int(i) for i in np.linspace(0, len(frames) - 1, num=min(4, len(frames)))})
        jpegs = [j for j in (_jpeg(frames[i]) for i in pick) if j]
        v.details["_frames"] = jpegs
    except Exception as e:  # noqa: BLE001
        log.warning("analyze_video failed: %s", e)
        v.details["error"] = str(e)
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass
    return v


def frames_for_llm(verdict: Verdict) -> list[tuple[bytes, str]]:
    try:
        frames = verdict.details.pop("_frames", None) or []
        return [(f, "image/jpeg") for f in frames]
    except Exception:  # noqa: BLE001
        return []
