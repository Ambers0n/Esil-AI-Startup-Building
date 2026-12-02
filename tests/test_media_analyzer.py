import os
import sys
import tempfile
from pathlib import Path

import cv2
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishguard import llm  # noqa: E402
from phishguard.media_analyzer import analyze_image, analyze_video, frames_for_llm  # noqa: E402
from phishguard.verdict import DANGER, SAFE  # noqa: E402

PAYLOAD = "http://kaspi-bonus.xyz/login"


def _qr_frame(size: int = 480) -> np.ndarray:
    qr = cv2.QRCodeEncoder.create().encode(PAYLOAD)
    qr = cv2.resize(qr, (300, 300), interpolation=cv2.INTER_NEAREST)
    canvas = np.full((size, size, 3), 255, dtype=np.uint8)
    off = (size - 300) // 2
    canvas[off:off + 300, off:off + 300] = cv2.cvtColor(qr, cv2.COLOR_GRAY2BGR)
    return canvas


def test_image_qr_found():
    ok, buf = cv2.imencode(".png", _qr_frame())
    assert ok
    v = analyze_image(buf.tobytes(), "qr.png")
    assert PAYLOAD in v.details["qr_payloads"]
    assert v.level != SAFE


def test_random_bytes_image_not_safe():
    v = analyze_image(os.urandom(2048), "photo.jpg")
    assert v.level != SAFE


def test_exe_disguised_as_video():
    v = analyze_video(b"MZ\x90\x00" + os.urandom(1024), "video.mp4")
    assert v.level == DANGER


def test_video_qr_found():
    fd, path = tempfile.mkstemp(suffix=".mp4")
    os.close(fd)
    try:
        writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"mp4v"), 10, (480, 480))
        frame = _qr_frame()
        for _ in range(20):
            writer.write(frame)
        writer.release()
        data = Path(path).read_bytes()
    finally:
        os.unlink(path)
    v = analyze_video(data, "clip.mp4")
    assert PAYLOAD in v.details["qr_payloads"]
    assert v.details["frames_checked"] > 0
    frames = frames_for_llm(v)
    assert frames and frames[0][1] == "image/jpeg"
    assert "_frames" not in v.details


def test_llm_disabled_without_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert llm.is_enabled() is False
