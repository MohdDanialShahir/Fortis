"""
Deterministic, offline IOC (Indicator of Compromise) extractor.

Extracts observables from text (chat prompts, logs, incident notes, uploaded
documents) using stdlib regex + ipaddress validation:
  - IPv4 addresses (classified as public vs. private/RFC 1918/loopback)
  - URLs & domains (handles defanged forms like hxxp:// and [.])
  - File hashes (SHA-256, SHA-1, MD5)
  - CVE identifiers (CVE-YYYY-NNNN+)
  - Email addresses
  - MITRE ATT&CK technique IDs (TXXXX[.XXX])

Zero network calls, zero external dependencies.
"""
import ipaddress
import re
from typing import Dict, List

_REFANG_BRACKETS_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}")
_REFANG_SCHEME_RE = re.compile(r"\bhxxps?://", re.IGNORECASE)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\.)){3}\d{1,3}\b")
_URL_RE = re.compile(r"\b(?:https?|hxxps?)://[^\s<>\"'()]+", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]{1,63}(?:\[\.\]|\(\.\)|\.))+[a-zA-Z]{2,24}\b"
)

# Common file extensions / code suffixes that look like TLDs but are not domains
_NON_DOMAIN_TLDS = frozenset({
    "py", "js", "ts", "json", "txt", "md", "yml", "yaml", "xml", "csv",
    "xlsx", "docx", "pptx", "pdf", "log", "conf", "cfg", "ini", "env",
    "gguf", "bin", "exe", "dll", "sh", "ps1", "bat", "sql", "html", "css",
    "png", "jpg", "jpeg", "svg", "ico", "zip", "tar", "gz", "sqlite3",
    "get", "post", "put", "delete", "args", "headers", "cursor", "execute",
    "encode", "hexdigest", "strip", "split", "lower", "upper", "format",
})


def _refang(value: str) -> str:
    v = _REFANG_BRACKETS_RE.sub(".", value)
    v = _REFANG_SCHEME_RE.sub(lambda m: "https://" if "s" in m.group(0).lower() else "http://", v)
    return v.rstrip(".,;:)]}'\"")


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


_NON_PUBLIC_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def _is_internal_ipv4(addr: ipaddress.IPv4Address) -> bool:
    return any(addr in net for net in _NON_PUBLIC_V4_NETS)


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Extract and categorize IOCs from *text* deterministically."""
    if not text:
        return {}

    urls: List[str] = []
    for m in _URL_RE.findall(text):
        urls.append(_refang(m))

    ipv4_public: List[str] = []
    ipv4_private: List[str] = []
    for m in _IPV4_RE.findall(text):
        candidate = _refang(m)
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if addr.version == 4:
            if _is_internal_ipv4(addr):
                ipv4_private.append(str(addr))
            else:
                ipv4_public.append(str(addr))

    sha256 = [h.lower() for h in _SHA256_RE.findall(text)]
    sha1 = [h.lower() for h in _SHA1_RE.findall(text) if not any(h.lower() in s for s in sha256)]
    md5 = [h.lower() for h in _MD5_RE.findall(text) if not any(h.lower() in s for s in sha256 + sha1)]

    cves = [c.upper() for c in _CVE_RE.findall(text)]
    emails = _EMAIL_RE.findall(text)
    attack_ids = _ATTACK_RE.findall(text)

    # Extract domains (excluding emails, URLs already captured, and code/file suffixes)
    url_hosts = set()
    for u in urls:
        host = u.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        url_hosts.add(host)

    email_hosts = {e.split("@", 1)[-1].lower() for e in emails}

    domains: List[str] = []
    for m in _DOMAIN_RE.findall(text):
        clean = _refang(m).lower()
        tld = clean.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_TLDS:
            continue
        if clean in email_hosts:
            continue
        if any(clean == h for h in url_hosts):
            # Still include the domain if it was defanged or standalone
            domains.append(clean)
            continue
        # Skip obvious Python/JS dotted attribute chains like request.args.get
        if len(clean.split(".")) >= 2 and not clean[0].isdigit():
            domains.append(clean)

    result = {
        "urls": _dedupe(urls),
        "domains": _dedupe(domains),
        "ipv4_public": _dedupe(ipv4_public),
        "ipv4_private": _dedupe(ipv4_private),
        "sha256": _dedupe(sha256),
        "sha1": _dedupe(sha1),
        "md5": _dedupe(md5),
        "cves": _dedupe(cves),
        "emails": _dedupe(emails),
        "attack_techniques": _dedupe(attack_ids),
    }
    return {k: v for k, v in result.items() if v}


def format_ioc_block(iocs: Dict[str, List[str]]) -> str:
    """Format extracted IOCs into a concise context block for the LLM."""
    if not iocs:
        return ""
    lines = ["=== Extracted observables (deterministic IOC scan) ==="]
    labels = [
        ("urls", "URLs"),
        ("domains", "Domains"),
        ("ipv4_public", "Public IPv4"),
        ("ipv4_private", "Private/Internal IPv4 (RFC 1918 / non-routable; no public OSINT)"),
        ("sha256", "SHA-256"),
        ("sha1", "SHA-1"),
        ("md5", "MD5"),
        ("cves", "CVEs"),
        ("emails", "Emails"),
        ("attack_techniques", "MITRE ATT&CK IDs"),
    ]
    for key, label in labels:
        vals = iocs.get(key)
        if vals:
            lines.append(f"- {label}: {', '.join(vals)}")
    return "\n".join(lines)
