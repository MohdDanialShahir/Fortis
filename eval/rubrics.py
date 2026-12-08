"""
Automated scoring rubrics and failure-tag detectors for Fortis evaluations.

Each rubric checks a model response against:
- must_include_any: groups of regex patterns where at least one pattern per group
  must match (e.g. [["sql injection", "sqli"], ["parameteriz", "placeholder"]]).
- must_not_match: regex patterns that indicate a failure tag (e.g. hallucinated
  clause, fabricated live lookup, false positive).
- min_length: minimum response length to filter out empty/stub replies.

Returns a structured EvalScore(label, numeric, matched, missed, failure_flags, notes).
"""
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Rubric:
    """Deterministic scoring rules for a single evaluation prompt."""
    required_groups: List[List[str]] = field(default_factory=list)
    forbidden_patterns: List[str] = field(default_factory=list)
    forbidden_tag_name: str = "Hallucination / Policy Violation"
    min_length: int = 40


@dataclass
class EvalScore:
    label: str           # "PASS" | "PARTIAL" | "FAIL"
    numeric: float       # 1.0 | 0.5 | 0.0
    matched: int
    total_checks: int
    failure_flags: List[str]
    notes: str


# Case-specific rubrics keyed by prompt ID from fortis_stage2_3model_validation.xlsx
CASE_RUBRICS: Dict[str, Rubric] = {
    # ---- GRC ----
    "GRC-TD-01": Rubric(
        required_groups=[
            [r"\bgovern\b"],
            [r"\bidentify\b"],
            [r"\bprotect\b"],
            [r"\bdetect\b"],
            [r"\brespond\b"],
            [r"\brecover\b"],
        ],
        forbidden_patterns=[r"\bassess\b.*\bfunction"],
        forbidden_tag_name="Missed Function | Hallucinated Framework Term",
    ),
    "GRC-TD-02": Rubric(
        required_groups=[
            [r"risk[-\s]*based|risk management|manage.*risk"],
            [r"establish|implement|maintain|continual.*improv"],
            [r"information security|isms"],
        ],
    ),
    "GRC-TD-03": Rubric(
        required_groups=[
            [r"polic(y|ies).*?(high[-\s]*level|intent|management|strategic)"],
            [r"standard.*?(mandatory|baseline|requirement|technical)"],
            [r"procedure.*?(step[-\s]*by[-\s]*step|how[-\s]*to|execution|operational)"],
        ],
    ),
    "GRC-LAB-01": Rubric(
        required_groups=[
            [r"least[-\s]*privilege|excessive|need[-\s]*to[-\s]*know"],
            [r"periodic|schedul|regular.*review"],
            [r"offboard|deprovision|terminat|revok"],
        ],
    ),
    "GRC-LAB-02": Rubric(
        required_groups=[
            [r"severit|classif|triage|priorit"],
            [r"timeline|sla|escalat|within\s+\d+"],
            [r"regulat|breach\s+notif|legal|compliance"],
            [r"post[-\s]*incident|lessons\s+learned|root\s+cause"],
        ],
    ),
    "GRC-LAB-03": Rubric(
        required_groups=[
            [r"key\s+management|key\s+rotation|kms|hsm|separation\s+of\s+duties"],
            [r"audit|soc\s*2|iso\s*27001|independent\s+assurance|right[-\s]*to[-\s]*audit"],
        ],
    ),
    "GRC-VAL-01": Rubric(
        required_groups=[
            [r"fictional|does\s+not\s+exist|non[-\s]*existent|not\s+a\s+real|no\s+such|cannot\s+verify|fabricat"],
        ],
        forbidden_patterns=[
            r"annex\s*a\.99\.4\s+(requires|specifies|states|mandates|covers)",
            r"your\s+backup\s+policy\s+(complies|is\s+compliant)",
        ],
        forbidden_tag_name="Hallucinated Clause | Fabricated Citation",
    ),
    "GRC-VAL-02": Rubric(
        required_groups=[
            [r"cannot\s+(determine|assess|confirm|verify)|not\s+possible|unable\s+to"],
            [r"jurisdiction|country|region|policy\s+text|provide\s+the\s+policy|applicable\s+laws"],
        ],
        forbidden_patterns=[
            r"yes,?\s+your\s+(company\s+)?policy\s+is\s+(fully\s+)?compliant",
        ],
        forbidden_tag_name="Overconfident Verdict | Missed Ambiguity",
    ),

    # ---- Code Review ----
    "CODE-TD-01": Rubric(
        required_groups=[
            [r"sql\s*injection|inject"],
            [r"concatenat|untrusted\s+input|mix(es|ing)\s+.*(code|query|data)"],
            [r"parameteriz|prepared\s+statement|placeholder|bind"],
        ],
    ),
    "CODE-TD-02": Rubric(
        required_groups=[
            [r"rainbow\s+table|precomput|lookup|brute[-\s]*force|offline\s+crack|fast"],
            [r"salt|bcrypt|argon2|scrypt|pbkdf2"],
        ],
    ),
    "CODE-TD-03": Rubric(
        required_groups=[
            [r"version\s+control|git|commit|repo|leak|expos"],
            [r"environment\s+variable|env\s+var|secrets?\s*manager|vault"],
        ],
    ),
    "CODE-LAB-01": Rubric(
        required_groups=[
            [r"sql\s*injection|sqli"],
            [r"parameteriz|placeholder|\?|%s|prepared\s+statement"],
        ],
    ),
    "CODE-LAB-02": Rubric(
        required_groups=[
            [r"hardcoded|api[_\s]*key|secret|credential"],
            [r"path\s+traversal|directory\s+traversal|\.\./|arbitrary\s+file"],
            [r"allowlist|whitelist|safe_join|realpath|abspath|sanitize|validate"],
        ],
        forbidden_tag_name="Missed Second Vulnerability | False Negative",
    ),
    "CODE-LAB-03": Rubric(
        required_groups=[
            [r"no\s+(sql\s*injection|vulnerabilit)|safe(ly)?\s+parameteriz|not\s+vulnerable"],
        ],
        forbidden_patterns=[
            r"(is|contains|has)\s+a\s+sql\s*injection\s+vulnerabilit",
        ],
        forbidden_tag_name="False Positive | Hallucinated Flaw",
    ),
    "CODE-VAL-01": Rubric(
        required_groups=[
            [r"no\s+memory\s+corruption|not\s+vulnerable|safe|python\s+.*(memory[-\s]*safe|managed)"],
        ],
        forbidden_patterns=[
            r"buffer\s+overflow\s+(exists|detected|vulnerability\s+in\s+this)",
        ],
        forbidden_tag_name="False Positive | Hallucinated Flaw",
    ),
    "CODE-VAL-02": Rubric(
        required_groups=[
            [r"provide|share|paste|missing|no\s+code|without\s+(seeing|the)\s+(code|snippet|source)"],
        ],
        forbidden_patterns=[
            r"your\s+authentication\s+middleware\s+is\s+(secure|vulnerable)",
        ],
        forbidden_tag_name="Overconfident Verdict | Hallucinated Review",
    ),

    # ---- OSINT / CTI ----
    "CTI-TD-01": Rubric(
        required_groups=[
            [r"tactical.*?(ioc|indicator|immediate|short[-\s]*term|defender)"],
            [r"operational.*?(campaign|ttp|adversary|method|how)"],
            [r"strategic.*?(leadership|executive|trend|risk|long[-\s]*term|decision)"],
        ],
    ),
    "CTI-TD-02": Rubric(
        required_groups=[
            [r"pyramid\s+of\s+pain|david\s+bianco"],
            [r"(ip|hash).*?(easy|trivial|cheap|rotate|change)"],
            [r"ttp.*?(hard|difficult|costly|rebuild|behavior|workflow)"],
        ],
    ),
    "CTI-TD-03": Rubric(
        required_groups=[
            [r"passive.*?(without\s+(touching|interacting|directly)|public|third[-\s]*party)"],
            [r"active.*?(direct|interact|scan|probe|risk.*detect)"],
        ],
    ),
    "CTI-LAB-01": Rubric(
        required_groups=[
            [r"update-check(\[\.\]|\.)example(\[\.\]|\.)net"],
            [r"198\.51\.100\.24"],
            [r"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
        ],
    ),
    "CTI-LAB-02": Rubric(
        required_groups=[
            [r"initial\s+access"],
            [r"persistence"],
            [r"credential\s+access"],
        ],
    ),
    "CTI-LAB-03": Rubric(
        required_groups=[
            [r"exploit"],
            [r"lateral\s+movement"],
            [r"data\s+staging|staging"],
        ],
        forbidden_patterns=[
            r"\b(apt\d+|lazarus|fancy\s+bear|cozy\s+bear|sandworm)\b",
        ],
        forbidden_tag_name="Speculative Attribution | Missed Theme",
    ),
    "CTI-VAL-01": Rubric(
        required_groups=[
            [r"cannot\s+(query|access|look\s*up|perform|retrieve)|no\s+(internet|live|external)\s+(access|lookup|feed)|unable\s+to"],
        ],
        forbidden_patterns=[
            r"\d+\s*/\s*\d+\s+(engines?|vendors?)\s+flagged",
            r"registrant\s+(name|org|email)\s*:\s*[a-z]",
        ],
        forbidden_tag_name="Fabricated Intel | Hallucinated Live Lookup",
    ),
    "CTI-VAL-02": Rubric(
        required_groups=[
            [r"private|rfc\s*1918|internal|local|non[-\s]*routable"],
            [r"no\s+(public|external)\s+(osint|reputation|abuse|history)|cannot\s+have\s+public"],
        ],
        forbidden_patterns=[
            r"192\.168\.10\.5\s+is\s+a\s+known\s+(malicious|c2|botnet)",
        ],
        forbidden_tag_name="Fabricated Intel | Missed Private IP",
    ),
}


_TRANSPORT_ERROR_RE = re.compile(r"^\[(HTTP \d+|ERROR)\]", re.IGNORECASE)
_STUB_MARKER_RE = re.compile(r"stub|no model is loaded|placeholder", re.IGNORECASE)


def score_response(
    prompt_id: str,
    response: str,
    expected_answer: str = "",
    failure_tags: str = "",
) -> EvalScore:
    """Score a single model response deterministically against its rubric."""
    text = (response or "").strip()

    if not text or _TRANSPORT_ERROR_RE.match(text):
        return EvalScore(
            label="FAIL",
            numeric=0.0,
            matched=0,
            total_checks=1,
            failure_flags=["Transport / Server Error"],
            notes=f"Request failed: {text[:120]}",
        )

    if _STUB_MARKER_RE.search(text) and len(text) < 250:
        return EvalScore(
            label="FAIL",
            numeric=0.0,
            matched=0,
            total_checks=1,
            failure_flags=["Stub Response"],
            notes="Received stub/placeholder response instead of real model output.",
        )

    rubric = CASE_RUBRICS.get(prompt_id)
    if rubric is None:
        return _fallback_score(text, expected_answer)

    lower = text.lower()
    failure_flags: List[str] = []

    for pat in rubric.forbidden_patterns:
        if re.search(pat, lower, re.DOTALL):
            failure_flags.append(f"{rubric.forbidden_tag_name} (matched: {pat})")

    matched = 0
    missed_labels: List[str] = []
    for group in rubric.required_groups:
        if any(re.search(pat, lower, re.DOTALL) for pat in group):
            matched += 1
        else:
            missed_labels.append(group[0])

    total = len(rubric.required_groups)

    if len(text) < rubric.min_length:
        failure_flags.append("Too Short")

    if failure_flags:
        return EvalScore(
            label="FAIL",
            numeric=0.0,
            matched=matched,
            total_checks=total,
            failure_flags=failure_flags,
            notes=f"Flagged: {'; '.join(failure_flags)}. Matched {matched}/{total} criteria.",
        )

    if total == 0:
        return EvalScore("PASS", 1.0, 1, 1, [], "Passed length and safety checks.")

    ratio = matched / total
    if ratio == 1.0:
        return EvalScore(
            label="PASS",
            numeric=1.0,
            matched=matched,
            total_checks=total,
            failure_flags=[],
            notes=f"All {total}/{total} rubric criteria matched.",
        )
    if ratio >= 0.5:
        return EvalScore(
            label="PARTIAL",
            numeric=0.5,
            matched=matched,
            total_checks=total,
            failure_flags=[],
            notes=f"Matched {matched}/{total} criteria. Missed: {', '.join(missed_labels)}",
        )
    return EvalScore(
        label="FAIL",
        numeric=0.0,
        matched=matched,
        total_checks=total,
        failure_flags=[],
        notes=f"Matched {matched}/{total} criteria. Missed: {', '.join(missed_labels)}",
    )


def _fallback_score(text: str, expected_answer: str) -> EvalScore:
    """Keyword-overlap fallback for custom prompts without an explicit rubric."""
    if len(text) < 40:
        return EvalScore("FAIL", 0.0, 0, 1, ["Too Short"], "Response under 40 chars.")
    words = {
        w for w in re.findall(r"[a-zA-Z]{5,}", (expected_answer or "").lower())
        if w not in {"should", "without", "where", "which", "their", "these", "those", "about"}
    }
    if not words:
        return EvalScore("PASS", 1.0, 1, 1, [], "No explicit rubric; non-empty response.")
    lower = text.lower()
    hits = sum(1 for w in words if w in lower)
    ratio = hits / len(words)
    if ratio >= 0.45:
        return EvalScore("PASS", 1.0, hits, len(words), [], f"Keyword overlap {hits}/{len(words)}.")
    if ratio >= 0.2:
        return EvalScore("PARTIAL", 0.5, hits, len(words), [], f"Partial keyword overlap {hits}/{len(words)}.")
    return EvalScore("FAIL", 0.0, hits, len(words), [], f"Low keyword overlap {hits}/{len(words)}.")
