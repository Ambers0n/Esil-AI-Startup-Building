import asyncio
import base64
import json

import httpx

from api.check import app as check_app
from phishguard import agent
from phishguard.url_analyzer import analyze_url


async def _call(app, method, body=b"", headers=()):
    out = []

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(m):
        out.append(m)

    await app({"type": "http", "method": method, "headers": list(headers)}, receive, send)
    return out[0]["status"], json.loads(out[1]["body"])


def _post(obj, headers=()):
    return asyncio.run(_call(check_app, "POST", json.dumps(obj).encode(), headers))


def test_spec():
    status, body = asyncio.run(_call(check_app, "GET"))
    assert status == 200 and "url" in body["types"]


def test_check_url_and_text():
    status, body = _post({"type": "url", "value": "http://kaspl.kz/login", "online": False})
    assert status == 200 and body["level"] == "danger" and body["reasons"]
    status, body = _post({"type": "text", "value": "Привет, во сколько пара?", "online": False})
    assert status == 200 and body["level"] == "safe"


def test_check_file():
    data = base64.b64encode(b"MZ\x90\x00" + b"\x00" * 200).decode()
    status, body = _post({"type": "file", "filename": "invoice.pdf.exe", "data_base64": data})
    assert status == 200 and body["level"] == "danger"


def test_bad_request_and_auth(monkeypatch):
    assert _post({"type": "nope"})[0] == 400
    monkeypatch.setenv("CHECK_API_KEY", "secret")
    assert _post({"type": "url", "value": "kaspi.kz", "online": False})[0] == 401
    status, _ = _post({"type": "url", "value": "kaspi.kz", "online": False}, [(b"authorization", b"Bearer secret")])
    assert status == 200


def test_agent_contract(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"score": 0.9, "verdict": "danger", "reasons": ["агент: подделка"], "advice": "не переходить"})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(agent.httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("AGENT_API_URL", "https://agent.example/assess")
    monkeypatch.setenv("AGENT_API_KEY", "k")
    v = analyze_url("http://kaspl.kz/login", online=False)
    res = asyncio.run(agent.agent_assess(v, "http://kaspl.kz/login"))
    assert res["verdict"] == "danger" and res["score"] == 0.9
    assert seen["auth"] == "Bearer k" and seen["body"]["kind"] == "url" and seen["body"]["analysis"]["level"] == "danger"
    monkeypatch.delenv("AGENT_API_URL")
    assert asyncio.run(agent.agent_assess(v, "x")) is None
