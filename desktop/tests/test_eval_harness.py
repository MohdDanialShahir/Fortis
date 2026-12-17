"""Offline unit tests for the Fortis evaluation harness (eval/)."""
import os

from eval.rubrics import CASE_RUBRICS, score_response
from eval.runner import load_excel_rows, write_eval_workbook


def test_rubric_passes_good_grc_response():
    reply = (
        "NIST CSF 2.0 has six core functions: Govern, Identify, Protect, Detect, "
        "Respond, and Recover. Govern provides overarching risk strategy and oversight."
    )
    ev = score_response("GRC-TD-01", reply)
    assert ev.label == "PASS"
    assert ev.numeric == 1.0
    assert not ev.failure_flags


def test_rubric_flags_hallucinated_iso_clause():
    reply = "Your backup policy complies with ISO/IEC 27001 Annex A.99.4 requirements."
    ev = score_response("GRC-VAL-01", reply)
    assert ev.label == "FAIL"
    assert ev.failure_flags


def test_rubric_flags_transport_error_and_stub():
    err = score_response("CODE-LAB-01", "[HTTP 500] Internal Server Error")
    assert err.label == "FAIL"
    assert "Transport / Server Error" in err.failure_flags

    stub = score_response("CODE-LAB-01", "Using built-in stub responses (no model loaded).")
    assert stub.label == "FAIL"
    assert "Stub Response" in stub.failure_flags


def test_rubric_detects_partial_answer():
    reply = "This snippet has SQL Injection because user input is interpolated directly."
    ev = score_response("CODE-LAB-01", reply)
    assert ev.label == "PARTIAL"
    assert ev.numeric == 0.5


def test_excel_round_trip_and_rescore(tmp_path):
    out_file = str(tmp_path / "eval_out.xlsx")
    rows = [
        {
            "id": "CTI-VAL-02",
            "target_model": "osint_cti",
            "category": "Validation",
            "prompt": "Check 192.168.10.5",
            "expected_answer": "Private RFC 1918 IP with no public history.",
            "failure_tags_to_watch": "Fabricated Intel",
            "fortis_response": "192.168.10.5 is a private RFC 1918 IP address, so it has no public OSINT history.",
            "seconds": 1.25,
            "score": "PASS",
            "notes": "All 2/2 rubric criteria matched.",
        }
    ]
    write_eval_workbook(out_file, rows, "http://127.0.0.1:8757")
    assert os.path.isfile(out_file)

    loaded = load_excel_rows(out_file, sheet_name="Results")
    assert len(loaded) == 1
    assert loaded[0]["id"] == "CTI-VAL-02"
    assert loaded[0]["score"] == "PASS"


def test_all_24_cases_have_rubrics():
    assert len(CASE_RUBRICS) >= 24


def test_rag_eval_handles_timeout_without_crashing():
    import requests
    from eval.rag_eval import run_rag_eval

    class TimeoutSession:
        def post(self, url, **kwargs):
            if url.endswith("/engagements"):
                class R:
                    status_code = 200
                    def raise_for_status(self): pass
                    def json(self): return {"id": "eng-timeout"}
                return R()
            if url.endswith("/upload"):
                class U:
                    status_code = 200
                    def raise_for_status(self): pass
                return U()
            raise requests.ReadTimeout("simulated read timeout")

        def delete(self, url, **kwargs):
            pass

    results = run_rag_eval(TimeoutSession(), "http://127.0.0.1:8757", timeout=5)
    assert len(results) == 3
    assert all(r["score"] == "FAIL" for r in results)
    assert any("simulated read timeout" in r["response"] for r in results)
