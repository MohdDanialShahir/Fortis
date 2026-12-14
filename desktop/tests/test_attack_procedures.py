"""Offline tests for ATT&CK procedure enrichment, lookup, and /attack command."""
from fastapi.testclient import TestClient

from core.attack import format_attack_context, lookup_attack_id, search_attack_procedures
from core.rag import build_chat_messages
from server.app import app as server_app


def test_lookup_subtechnique_procedure_detection_mitigation():
    entry = lookup_attack_id("t1059.001")
    assert entry is not None
    assert entry["id"] == "T1059.001"
    assert "PowerShell" in entry["title"]
    assert "Procedure:" in entry["text"]
    assert "Detection:" in entry["text"]
    assert "Mitigation:" in entry["text"]


def test_search_attack_by_parent_id_and_keyword():
    parent_hits = search_attack_procedures("T1059", limit=5)
    ids = [h["id"] for h in parent_hits]
    assert "T1059" in ids
    assert "T1059.001" in ids

    lsass_hits = search_attack_procedures("lsass", limit=3)
    assert any(h["id"] == "T1003.001" for h in lsass_hits)


def test_format_attack_context_deduplicates():
    block = format_attack_context(["T1003.001", "t1003.001", "T9999"])
    assert "T1003.001" in block
    assert "LSASS Memory" in block
    assert block.count("T1003.001 — LSASS Memory") == 1


def test_build_chat_messages_enriches_attack_ids():
    with TestClient(server_app) as client:
        eng = client.post(
            "/engagements",
            json={"client_name": "Attack Co", "engagement_name": "TTP Review"},
        ).json()
        msgs = build_chat_messages(eng["id"], "How do we detect T1053.005 and T1003.001?")
        user_msg = msgs[-1]["content"]
        assert "MITRE ATT&CK technique & procedure details" in user_msg
        assert "T1053.005" in user_msg
        assert "T1003.001" in user_msg


def test_attack_slash_command():
    with TestClient(server_app) as client:
        resp = client.post("/api/command", json={"text": "/attack T1486"})
        assert resp.status_code == 200
        text = resp.json()["text"]
        assert "T1486" in text
        assert "vssadmin" in text

        help_resp = client.post("/api/command", json={"text": "/help"})
        assert "/attack" in help_resp.json()["text"]
