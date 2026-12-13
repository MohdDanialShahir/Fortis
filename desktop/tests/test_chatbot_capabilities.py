"""Offline tests for enhanced chatbot capabilities (auto-role, history summary, /iocs, /help)."""
import io

from fastapi.testclient import TestClient

from core.rag import build_chat_messages, detect_chat_role
from server.app import app as server_app


def test_detect_chat_role_routes_domains():
    assert detect_chat_role("Review this Flask snippet for SQL injection") == "code"
    assert detect_chat_role("Map these MITRE ATT&CK TTPs and SHA-256 IOCs") == "cti"
    assert detect_chat_role("Does our access control policy meet ISO 27001?") == "grc"
    assert detect_chat_role("What is defense in depth?") == "general"


def test_auto_role_plumbing_in_chat_endpoint(monkeypatch):
    from core.routers import chat as chat_router

    captured = {}
    orig = chat_router.rag.build_chat_messages

    def spy(engagement_id, message, history=None, role=None, retrieval_query=None):
        captured["role"] = role
        return orig(engagement_id, message, history, role=role, retrieval_query=retrieval_query)

    monkeypatch.setattr(chat_router.rag, "build_chat_messages", spy)

    async def fake_chat(messages):
        return "ok"

    monkeypatch.setattr("core.routers.chat.chat", fake_chat)

    with TestClient(server_app) as client:
        eng = client.post(
            "/engagements",
            json={"client_name": "AutoRole Co", "engagement_name": "Role Test"},
        ).json()
        resp = client.post(
            "/chat",
            json={
                "engagement_id": eng["id"],
                "message": "Check this snippet for SQL injection",
                "role": "auto",
            },
        )
        assert resp.status_code == 200
        assert captured["role"] == "code"


def test_overflow_history_summarized_without_growing_window():
    history = []
    for i in range(10):
        history.append({"role": "user", "content": f"Question {i} about NIST controls"})
        history.append({"role": "assistant", "content": f"Answer {i}"})

    with TestClient(server_app) as client:
        eng = client.post(
            "/engagements",
            json={"client_name": "HistSum Co", "engagement_name": "Long Chat"},
        ).json()
        msgs = build_chat_messages(eng["id"], "Latest question", history=history)
        # 1 system + 16 recent history + 1 current user = 18
        assert len(msgs) == 18
        assert "Earlier conversation topics" in msgs[-1]["content"]
        assert "Question 0 about NIST controls" in msgs[-1]["content"]


def test_help_and_iocs_slash_commands():
    with TestClient(server_app) as client:
        help_resp = client.post("/api/command", json={"text": "/help"})
        assert help_resp.status_code == 200
        assert "/iocs" in help_resp.json()["text"]
        assert "/report" in help_resp.json()["text"]

        eng = client.post(
            "/engagements",
            json={"client_name": "SlashIOC Co", "engagement_name": "IOC Scan"},
        ).json()
        client.post("/engagements/active", json={"user_id": "local", "engagement_id": eng["id"]})
        try:
            client.post(
                "/upload",
                files={"file": ("alerts.log", io.BytesIO(b"SRC=198.51.100.24 DST=192.168.1.10 CVE-2024-3094\n"), "text/plain")},
                data={"engagement_id": eng["id"]},
            )
            ioc_resp = client.post("/api/command", json={"text": "/iocs"})
            assert ioc_resp.status_code == 200
            body = ioc_resp.json()["text"]
            assert "198.51.100.24" in body
            assert "192.168.1.10" in body
            assert "CVE-2024-3094" in body
        finally:
            client.delete("/engagements/active/local")
