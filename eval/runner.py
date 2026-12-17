"""
Fortis Evaluation Harness CLI
============================
Runs structured evaluations against a running Fortis server, scores every
response automatically using deterministic rubrics, and exports a color-coded
Excel report with pass rates per model & category.

Examples
--------
  # Full 24-prompt evaluation + RAG pipeline checks:
  python -m eval.runner --with-rag

  # Filter to one target model (grc | code_review | osint_cti):
  python -m eval.runner --model grc

  # Re-score an existing results workbook offline (no server needed):
  python -m eval.runner --rescore ..\\fortis_validation_results.xlsx
"""
import argparse
import os
import sys
import time
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional

import requests
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

from .rag_eval import run_rag_eval
from .rubrics import score_response

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PARENT_DIR = os.path.dirname(_REPO_ROOT)

DEFAULT_URL = os.getenv("FORTIS_URL", "http://127.0.0.1:8757")
SHEET_NAME = "Validation Prompts"

MODEL_ROLES = {
    "grc": "grc",
    "code_review": "code",
    "osint_cti": "cti",
}

MODEL_TIERS = {
    "grc": ["4b", "3b-llama", "8b-llama", "2b", "0.8b"],
    "code_review": ["7b-coder", "3b-coder", "1.5b-coder", "4b"],
    "osint_cti": ["7b-r1", "4b", "8b-llama", "2b", "3b-llama"],
}


def _find_default_input() -> str:
    for base in (_REPO_ROOT, _PARENT_DIR):
        cand = os.path.join(base, "fortis_stage2_3model_validation.xlsx")
        if os.path.isfile(cand):
            return cand
    return os.path.join(_PARENT_DIR, "fortis_stage2_3model_validation.xlsx")


def load_excel_rows(path: str, sheet_name: Optional[str] = None) -> List[Dict]:
    """Load prompt rows from an Excel workbook (Validation Prompts or Results)."""
    if not os.path.isfile(path):
        sys.exit(f"[ERROR] Input workbook not found: {path}")

    wb = load_workbook(path, read_only=True, data_only=True)
    target = sheet_name
    if target is None:
        for cand in (SHEET_NAME, "Results"):
            if cand in wb.sheetnames:
                target = cand
                break
    if not target or target not in wb.sheetnames:
        sys.exit(f"[ERROR] Sheet not found in {path}. Available: {wb.sheetnames}")

    ws = wb[target]
    rows_iter = ws.iter_rows(values_only=True)
    headers = [str(h).strip() for h in next(rows_iter)]
    if "prompt" not in headers or "id" not in headers:
        sys.exit(f"[ERROR] Missing required columns ('id', 'prompt') in {path}")

    rows: List[Dict] = []
    for values in rows_iter:
        row = {h: (str(v).strip() if v is not None else "") for h, v in zip(headers, values)}
        if row.get("prompt"):
            rows.append(row)
    wb.close()
    return rows


def _ensure_engagement(session: requests.Session, base_url: str) -> str:
    url = base_url.rstrip("/")
    resp = session.get(f"{url}/engagements", timeout=10)
    resp.raise_for_status()
    for eng in resp.json():
        if eng["name"] == "Model Validation" and eng["status"] == "open":
            return eng["id"]
    resp = session.post(
        f"{url}/engagements",
        json={"client_name": "Fortis QA", "engagement_name": "Model Validation"},
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()["id"]


def _select_best_tier(
    session: requests.Session,
    base_url: str,
    target_model: str,
    tiers_info: Dict,
    current_tier: Optional[str],
) -> Optional[str]:
    candidates = MODEL_TIERS.get(target_model, [])
    chosen = next((t for t in candidates if tiers_info.get(t, {}).get("downloaded")), None)
    if not chosen or chosen == current_tier:
        return current_tier
    resp = session.post(f"{base_url.rstrip('/')}/api/model/select", json={"tier": chosen}, timeout=15)
    if resp.status_code == 200:
        print(f"  [ok] Switched model tier -> '{chosen}' ({target_model})")
        return chosen
    return current_tier


def write_eval_workbook(
    path: str,
    rows: List[Dict],
    base_url: str,
    rag_rows: Optional[List[Dict]] = None,
) -> None:
    """Write scored evaluation results + Summary + optional RAG Eval sheet."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Results"

    cols = [
        "id", "target_model", "category", "prompt", "expected_answer",
        "failure_tags_to_watch", "fortis_response", "seconds", "score", "notes",
    ]
    hdr_fill = PatternFill(start_color="1F4E79", end_color="1F4E79", fill_type="solid")
    hdr_font = Font(color="FFFFFF", bold=True, size=11)
    score_fills = {
        "PASS": PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid"),
        "PARTIAL": PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid"),
        "FAIL": PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid"),
    }
    thin = Border(
        left=Side(style="thin"), right=Side(style="thin"),
        top=Side(style="thin"), bottom=Side(style="thin"),
    )
    wrap = Alignment(wrap_text=True, vertical="top")

    for ci, col in enumerate(cols, 1):
        cell = ws.cell(row=1, column=ci, value=col)
        cell.fill = hdr_fill
        cell.font = hdr_font
        cell.alignment = Alignment(horizontal="center", wrap_text=True)
        cell.border = thin

    for ri, row in enumerate(rows, 2):
        for ci, col in enumerate(cols, 1):
            val = row.get(col, "")
            cell = ws.cell(row=ri, column=ci, value=val)
            cell.alignment = wrap
            cell.border = thin
            if col == "score" and val in score_fills:
                cell.fill = score_fills[val]
                cell.font = Font(bold=True)

    widths = {
        "id": 14, "target_model": 14, "category": 28, "prompt": 55,
        "expected_answer": 48, "failure_tags_to_watch": 28,
        "fortis_response": 60, "seconds": 10, "score": 11, "notes": 45,
    }
    for ci, col in enumerate(cols, 1):
        ws.column_dimensions[ws.cell(row=1, column=ci).column_letter].width = widths.get(col, 20)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    # ---- Summary sheet ----
    summary = wb.create_sheet("Summary")
    summary.cell(row=1, column=1, value="Metric").font = Font(bold=True)
    summary.cell(row=1, column=2, value="Value").font = Font(bold=True)

    total = len(rows)
    passed = sum(1 for r in rows if r.get("score") == "PASS")
    partial = sum(1 for r in rows if r.get("score") == "PARTIAL")
    failed = sum(1 for r in rows if r.get("score") == "FAIL")
    pass_rate = round((passed / total) * 100, 1) if total else 0.0
    avg_sec = round(sum(float(r.get("seconds") or 0) for r in rows) / max(total, 1), 2)

    overview = [
        ("Total prompts", total),
        ("PASS", passed),
        ("PARTIAL", partial),
        ("FAIL", failed),
        ("Pass rate (%)", f"{pass_rate}%"),
        ("Avg seconds", avg_sec),
        ("Run date", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("Fortis URL", base_url),
    ]
    for ri, (k, v) in enumerate(overview, 2):
        summary.cell(row=ri, column=1, value=k)
        summary.cell(row=ri, column=2, value=v)

    # Breakdown by target_model
    row_cursor = len(overview) + 4
    summary.cell(row=row_cursor, column=1, value="By Target Model").font = Font(bold=True)
    for ci, h in enumerate(["Model", "Total", "PASS", "PARTIAL", "FAIL", "Pass Rate"], 1):
        summary.cell(row=row_cursor + 1, column=ci, value=h).font = Font(bold=True)

    by_model: Dict[str, List[Dict]] = defaultdict(list)
    for r in rows:
        by_model[r.get("target_model") or "unknown"].append(r)

    r_idx = row_cursor + 2
    for model_name, grp in sorted(by_model.items()):
        p = sum(1 for x in grp if x.get("score") == "PASS")
        pt = sum(1 for x in grp if x.get("score") == "PARTIAL")
        f = sum(1 for x in grp if x.get("score") == "FAIL")
        rate = f"{round((p / len(grp)) * 100, 1)}%"
        for ci, val in enumerate([model_name, len(grp), p, pt, f, rate], 1):
            summary.cell(row=r_idx, column=ci, value=val)
        r_idx += 1

    for col_letter, w in [("A", 22), ("B", 32), ("C", 10), ("D", 10), ("E", 10), ("F", 12)]:
        summary.column_dimensions[col_letter].width = w

    # ---- Optional RAG Eval sheet ----
    if rag_rows:
        rws = wb.create_sheet("RAG Eval")
        rcols = ["id", "file", "role", "score", "seconds", "notes", "response"]
        for ci, col in enumerate(rcols, 1):
            c = rws.cell(row=1, column=ci, value=col)
            c.fill = hdr_fill
            c.font = hdr_font
            c.border = thin
        for ri, rrow in enumerate(rag_rows, 2):
            for ci, col in enumerate(rcols, 1):
                val = rrow.get(col, "")
                c = rws.cell(row=ri, column=ci, value=val)
                c.alignment = wrap
                c.border = thin
                if col == "score" and val in score_fills:
                    c.fill = score_fills[val]
                    c.font = Font(bold=True)
        for ci, col in enumerate(rcols, 1):
            rws.column_dimensions[rws.cell(row=1, column=ci).column_letter].width = 40 if col in ("notes", "response") else 18

    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    wb.save(path)


def _print_summary(rows: List[Dict], rag_rows: Optional[List[Dict]], out_path: str) -> None:
    total = len(rows)
    passed = sum(1 for r in rows if r.get("score") == "PASS")
    partial = sum(1 for r in rows if r.get("score") == "PARTIAL")
    failed = sum(1 for r in rows if r.get("score") == "FAIL")
    rate = round((passed / total) * 100, 1) if total else 0.0
    print()
    print("  " + "─" * 52)
    print(f"  Prompt Eval: {passed} PASS | {partial} PARTIAL | {failed} FAIL  ({rate}% pass)")
    if rag_rows:
        rp = sum(1 for r in rag_rows if r.get("score") == "PASS")
        print(f"  RAG Eval:    {rp}/{len(rag_rows)} PASS")
    print(f"  Report:      {out_path}")
    print()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fortis automated evaluation harness")
    parser.add_argument("--input", default=_find_default_input(), help="Input Excel workbook")
    parser.add_argument("--output", default="", help="Output Excel path")
    parser.add_argument("--url", default=DEFAULT_URL, help="Fortis server base URL")
    parser.add_argument("--model", default="", help="Filter by target_model (grc|code_review|osint_cti)")
    parser.add_argument("--category", default="", help="Filter by category substring")
    parser.add_argument("--with-rag", action="store_true", help="Also run sample-lab-doc RAG & guardrail evals")
    parser.add_argument("--rag-only", action="store_true", help="Run only the sample-lab-doc RAG & guardrail evals")
    parser.add_argument("--timeout", type=int, default=300, help="Per-request HTTP timeout in seconds (default: 300)")
    parser.add_argument("--rescore", default="", help="Re-score an existing results workbook offline")
    args = parser.parse_args(argv)

    print()
    print("  Fortis Evaluation Harness")
    print("  " + "─" * 52)

    if args.rescore:
        rows = load_excel_rows(args.rescore, sheet_name="Results")
        for row in rows:
            ev = score_response(
                row.get("id", ""),
                row.get("fortis_response", ""),
                row.get("expected_answer", ""),
                row.get("failure_tags_to_watch", ""),
            )
            row["score"] = ev.label
            row["notes"] = ev.notes
        out_path = args.output or args.rescore
        write_eval_workbook(out_path, rows, args.url)
        _print_summary(rows, None, out_path)
        return 0

    rows: List[Dict] = []
    if not args.rag_only:
        rows = load_excel_rows(args.input)
        if args.model:
            rows = [r for r in rows if r.get("target_model", "").lower() == args.model.lower()]
        if args.category:
            rows = [r for r in rows if args.category.lower() in r.get("category", "").lower()]
        if not rows:
            sys.exit("[ERROR] No matching prompt rows after filtering.")

        print(f"  [ok] Loaded {len(rows)} prompts from {os.path.basename(args.input)}")

    session = requests.Session()
    try:
        r = session.get(f"{args.url.rstrip('/')}/health", timeout=5)
        r.raise_for_status()
        print(f"  [ok] Fortis reachable at {args.url}")
    except Exception as e:
        sys.exit(f"\n  [ERROR] Cannot reach Fortis at {args.url}: {e}")

    tiers_info = {}
    current_tier = None
    try:
        mstatus = session.get(f"{args.url.rstrip('/')}/api/model/status", timeout=10).json()
        tiers_info = mstatus.get("tiers", {})
        downloaded = [t for t, info in tiers_info.items() if info.get("downloaded")]
        if not downloaded:
            sys.exit("\n  [ERROR] No GGUF models downloaded in Fortis.")
        current_tier = next((t for t, info in tiers_info.items() if info.get("active")), None)
        if mstatus.get("load_error") and not current_tier:
            session.post(f"{args.url.rstrip('/')}/api/model/select", json={"tier": downloaded[0]}, timeout=15).raise_for_status()
            current_tier = downloaded[0]
    except SystemExit:
        raise
    except Exception:
        pass

    eng_id = _ensure_engagement(session, args.url) if rows else ""
    if eng_id:
        print(f"  [ok] Using engagement: {eng_id}\n")

    for idx, row in enumerate(rows, 1):
        pid = row.get("id", f"row-{idx}")
        model = row.get("target_model", "")
        if tiers_info:
            current_tier = _select_best_tier(session, args.url, model, tiers_info, current_tier)

        payload = {"engagement_id": eng_id, "message": row["prompt"]}
        if MODEL_ROLES.get(model):
            payload["role"] = MODEL_ROLES[model]

        print(f"  [{idx:>2}/{len(rows)}] {pid:<12} ({model:<11}) ... ", end="", flush=True)
        start = time.perf_counter()
        try:
            with session.post(f"{args.url.rstrip('/')}/chat/stream", json=payload, stream=True, timeout=args.timeout) as resp:
                elapsed = round(time.perf_counter() - start, 2)
                if resp.status_code == 200:
                    reply = "".join(c for c in resp.iter_content(chunk_size=None, decode_unicode=True) if c)
                    elapsed = round(time.perf_counter() - start, 2)
                else:
                    reply = f"[HTTP {resp.status_code}] {resp.text[:300]}"
        except Exception as e:
            elapsed = round(time.perf_counter() - start, 2)
            reply = f"[ERROR] {e}"

        ev = score_response(pid, reply, row.get("expected_answer", ""), row.get("failure_tags_to_watch", ""))
        row["fortis_response"] = reply
        row["seconds"] = elapsed
        row["score"] = ev.label
        row["notes"] = ev.notes
        print(f"{elapsed:>5.1f}s  [{ev.label}]")

    rag_rows = None
    if args.with_rag or args.rag_only:
        print("\n  Running RAG & guardrail checks against sample-lab-docs...")
        rag_rows = run_rag_eval(session, args.url, timeout=args.timeout)
        for rr in rag_rows:
            print(f"    {rr['id']:<14} ({rr['file']:<20}) {rr['seconds']:>5.1f}s  [{rr['score']}]")

    out_path = args.output or os.path.join(
        _REPO_ROOT, "eval", "results", f"eval_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    )
    write_eval_workbook(out_path, rows, args.url, rag_rows=rag_rows)
    _print_summary(rows, rag_rows, out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
