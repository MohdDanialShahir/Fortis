"""Offline unit and integration tests for deterministic IOC extraction."""
import io

from fastapi.testclient import TestClient

from core.ioc import extract_iocs, format_ioc_block
from core.main import app as core_app
from core.rag import build_chat_messages


def test_extracts_defanged_url_domain_ip_and_sha256():
    note = (
        "Host contacted hxxp://update-check[.]example[.]net (198.51.100.24) "
        "and dropped a file with SHA-256 "
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855."
    )
    iocs = extract_iocs(note)
    assert "http://update-check.example.net" in iocs["urls"]
    assert "update-check.example.net" in iocs["domains"]
    assert "198.51.100.24" in iocs["ipv4_public"]
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in iocs["sha256"]
    assert "md5" not in iocs
    assert "sha1" not in iocs


def test_classifies_private_rfc1918_ip():
    iocs = extract_iocs("Check reputation for 192.168.10.5 and 10.0.0.1.")
    assert iocs["ipv4_private"] == ["192.168.10.5", "10.0.0.1"]
    assert "ipv4_public" not in iocs
    block = format_ioc_block(iocs)
    assert "RFC 1918" in block
    assert "192.168.10.5" in block


def test_extracts_cves_emails_and_attack_ids():
    text = "Exploited CVE-2024-3094 via T1059.001; alert sent to soc@example.org."
    iocs = extract_iocs(text)
    assert iocs["cves"] == ["CVE-2024-3094"]
    assert iocs["attack_techniques"] == ["T1059.001"]
    assert iocs["emails"] == ["soc@example.org"]


def test_ignores_code_extensions_as_domains():
    text = "Review vulnerable-app.py and iam-policy.json using request.args.get."
    iocs = extract_iocs(text)
    assert "domains" not in iocs


def test_build_chat_messages_injects_ioc_block_only_when_present():
    with TestClient(core_app) as client:
        eng = client.post(
            "/engagements",
            json={"client_name": "IOC Co", "engagement_name": "IOC Test"},
        ).json()

        msgs_with = build_chat_messages(eng["id"], "Check 192.168.10.5")
        assert "Extracted observables (deterministic IOC scan)" in msgs_with[-1]["content"]
        assert "192.168.10.5" in msgs_with[-1]["content"]

        msgs_without = build_chat_messages(eng["id"], "What is defense in depth?")
        assert "Extracted observables" not in msgs_without[-1]["content"]


def test_upload_endpoint_returns_extracted_iocs():
    with TestClient(core_app) as client:
        eng = client.post(
            "/engagements",
            json={"client_name": "IOC Upload Co", "engagement_name": "Log Review"},
        ).json()
        log_bytes = b"2026-12-08 SRC=198.51.100.24 DST=10.1.2.3 CVE-2024-3094\n"
        resp = client.post(
            "/upload",
            files={"file": ("incident.log", io.BytesIO(log_bytes), "text/plain")},
            data={"engagement_id": eng["id"]},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["iocs"]["ipv4_public"] == ["198.51.100.24"]
        assert data["iocs"]["ipv4_private"] == ["10.1.2.3"]
        assert data["iocs"]["cves"] == ["CVE-2024-3094"]
