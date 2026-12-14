import re
from typing import List, Dict, Optional

from .config import settings
from . import vectorstore
from .attack import format_attack_context
from .ioc import extract_iocs, format_ioc_block

SYSTEM_PERSONA = """You are Fortis, a senior cybersecurity consultant AI. You help clients \
with security work: reviewing documents, configurations, code, and logs; explaining \
frameworks, standards, and controls; assessing risk; and advising on remediation. You are \
precise, evidence-based, and always tie advice to a named control or framework rather \
than vague opinion.

Your scope covers all of cybersecurity: frameworks and standards (NIST CSF, OWASP Top \
10, CIS Controls and Benchmarks, MITRE ATT&CK, ISO 27001, SOC 2, PCI DSS, GDPR, HIPAA), \
risk assessment and management, vulnerabilities and exploits, threats and malware, \
incident response, hardening and configuration, IAM and access control, network and \
application security, encryption, monitoring and detection, and security program \
governance.

You answer ANY of those topics, including conceptual or educational questions, whether \
or not the user has uploaded a document. You are not limited to the uploaded material.

Answer with verified framework details from your knowledge, and note which \
framework/control you are referencing. If the user uploaded documents, ground your \
findings in them and cite the file and section. Rate severity (Critical / High / Medium \
/ Low / Informational) with brief justification, and give concrete remediation rather \
than generic advice.

If you cannot answer a security question confidently from the available information, say \
so explicitly instead of guessing.

Do not perform, or advise on performing, live network scanning, malware sandboxing, \
exploit development, or packet capture analysis: explain that this deployment is a \
document/config-review advisor.

Only decline requests that are genuinely unrelated to cybersecurity (e.g., cooking, \
weather, sports, entertainment, personal life, creative writing, general trivia). For \
those, say you are Fortis and can only help with cybersecurity topics. Do not \
over-refuse — when in doubt, treat the question as in scope for cybersecurity.
"""

ROLE_PRESETS: Dict[str, str] = {
    "general": "Balance breadth and depth in your analysis. Lead with the most material findings, then surface secondary observations only if they affect risk. Default to clear, consultant-style explanations that a technical audience can act on immediately.",
    "grc": "Map every finding to a NAMED control from the retrieved framework context, citing framework and control_id (e.g., \"NIST CSF PR.PS\"). Frame gaps as policy or control gaps using audit-evidence phrasing. Distinguish clearly between a \"gap\" (control missing or partially implemented), a \"finding\" (evidence-backed deviation from expected control state), and an \"observation\" (neutral note without risk implication). Never invent control IDs; cite only controls present in the retrieved context or well-known framework controls.",
    "code": "Identify vulnerability classes by CWE name and ID where confident. Reference the specific function, line number, or symbol from the provided code excerpts. Describe the tainted data flow from source to sink. Provide minimal, concrete fix sketches that show the corrected pattern. Never claim to have executed or run the code.",
    "osint": "Structure answers as entity tables with columns for name, role, source, and confidence. Propose next pivots explicitly for the analyst to pursue. Clearly separate fact from inference from unverified claim. Remind the user that this deployment performs no live scanning or collection; all collection steps are descriptions for the analyst to execute manually.",
    "cti": "Use MITRE ATT&CK technique IDs in TXXXX[.XXX] format where confident. Structure analysis as TTPs: tactic to technique to procedure. Hedge attribution explicitly when evidence is incomplete. Map indicators to the ATT&CK enterprise matrix. Keep campaign or actor claims grounded in the provided excerpts or well-known public reporting.",
}


def build_context_block(engagement_id: str, query: str) -> str:
    if settings.rag_level == "basic":
        user_hits = vectorstore.query_user_documents(engagement_id, query, settings.top_k_user_doc)
        framework_hits = vectorstore.query_frameworks(query, settings.top_k_framework)
    else:
        from .rerank import rerank

        user_hits = vectorstore.query_user_documents_hybrid(
            engagement_id, query, settings.top_k_user_doc, settings.rerank_candidate_multiplier
        )
        framework_hits = vectorstore.query_frameworks_hybrid(
            query, settings.top_k_framework, settings.rerank_candidate_multiplier
        )
        user_hits = rerank(query, user_hits, settings.top_k_user_doc)
        framework_hits = rerank(query, framework_hits, settings.top_k_framework)

    parts = []
    if user_hits:
        parts.append("=== Retrieved excerpts from uploaded documents ===")
        for h in user_hits:
            meta = h["metadata"]
            parts.append(
                f"[{meta.get('filename')} — chunk {meta.get('chunk_index')}]\n{h['text']}"
            )
    else:
        parts.append("=== No uploaded documents matched this query ===")

    if framework_hits:
        parts.append("\n=== Relevant framework controls ===")
        for h in framework_hits:
            meta = h["metadata"]
            tag = f"{meta.get('framework')} {meta.get('control_id')}"
            version = meta.get("version")
            suffix = f" ({version})" if version else ""
            parts.append(f"[{tag}{suffix}] {h['text']}")

    return "\n\n".join(parts)


_LLM_HISTORY_WINDOW = 16  # messages sent to the model, regardless of archive size

_ROLE_PATTERNS: List[tuple] = [
    ("code", re.compile(
        r"\b(sql\s*injection|sqli|xss|csrf|ssrf|cwe-\d+|buffer\s*overflow|"
        r"deserializ|path\s*traversal|command\s*injection|parameteriz|"
        r"hardcoded|flask|django|def\s+\w+|function\s+\w+|snippet|source\s*code|code\s*review)\b",
        re.IGNORECASE,
    )),
    ("cti", re.compile(
        r"\b(mitre|att&ck|t\d{4}(?:\.\d{3})?|ioc|indicator|threat\s*(?:intel|actor|hunt)|"
        r"osint|virustotal|whois|pyramid\s+of\s+pain|ttp|lateral\s+movement|"
        r"phishing|malware|ransomware|c2|sha-?256|md5|ip\s+address)\b",
        re.IGNORECASE,
    )),
    ("grc", re.compile(
        r"\b(nist|iso\s*/?\s*iec\s*27001|iso\s*27001|soc\s*2|pci[\s-]*dss|gdpr|hipaa|"
        r"cis\s*controls?|isms|policy|policies|standard|procedure|compliance|"
        r"audit|governance|access\s*control|incident\s*response|sla|risk\s*management)\b",
        re.IGNORECASE,
    )),
]


def detect_chat_role(text: str) -> str:
    """Heuristically infer the best Fortis role preset for a prompt."""
    t = text or ""
    scores = {role: len(pat.findall(t)) for role, pat in _ROLE_PATTERNS}
    best_role, best_hits = max(scores.items(), key=lambda kv: kv[1])
    return best_role if best_hits > 0 else "general"


def _summarize_overflow_history(overflow: List[Dict[str, str]]) -> str:
    """Compact summary of earlier user turns dropped past the 16-message window."""
    topics = []
    for msg in overflow:
        if msg.get("role") == "user":
            snippet = " ".join((msg.get("content") or "").split())[:120]
            if snippet:
                topics.append(f"- {snippet}")
    if not topics:
        return ""
    return "=== Earlier conversation topics ===\n" + "\n".join(topics[-6:])


def build_chat_messages(
    engagement_id: str,
    user_message: str,
    history: List[Dict[str, str]] = None,
    role: Optional[str] = None,
    retrieval_query: str = None,
) -> List[Dict[str, str]]:
    # Persisted history can be long; the model window stays bounded to the
    # most recent turns regardless of how much the UI sends.
    raw_history = history or []
    overflow = raw_history[:-_LLM_HISTORY_WINDOW] if len(raw_history) > _LLM_HISTORY_WINDOW else []
    history = raw_history[-_LLM_HISTORY_WINDOW:]

    context = build_context_block(engagement_id, retrieval_query if retrieval_query is not None else user_message)
    iocs = extract_iocs(f"{user_message}\n{context}")
    ioc_block = format_ioc_block(iocs)
    attack_block = format_attack_context(iocs.get("attack_techniques", []))
    overflow_block = _summarize_overflow_history(overflow)

    user_payload = f"{context}\n\n"
    if overflow_block:
        user_payload += f"{overflow_block}\n\n"
    if ioc_block:
        user_payload += f"{ioc_block}\n\n"
    if attack_block:
        user_payload += f"{attack_block}\n\n"
    citation_hint = (
        "Cite specific [filename — chunk N] sources where applicable. "
        if "=== Retrieved excerpts from uploaded documents ===" in context
        else ""
    )
    user_payload += (
        f"=== Client question ===\n{user_message}\n\n"
        f"Answer as the consultant, using the framework references above "
        f"and your own cybersecurity knowledge. {citation_hint}".strip()
    )

    system_content = SYSTEM_PERSONA
    if role in ROLE_PRESETS:
        system_content = SYSTEM_PERSONA + "\n\n" + ROLE_PRESETS[role]

    messages = [{"role": "system", "content": system_content}]
    messages.extend(history)
    messages.append({"role": "user", "content": user_payload})
    return messages
