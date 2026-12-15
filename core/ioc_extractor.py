import re
from typing import Dict, List

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL_RE = re.compile(r"https?://[^\s<>'\"`]+", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Deterministically extract common SOC Indicators of Compromise (IOCs) from text."""
    if not text:
        return {}

    iocs: Dict[str, List[str]] = {
        "IPv4": list(dict.fromkeys(_IPV4_RE.findall(text))),
        "URLs": list(dict.fromkeys(_URL_RE.findall(text))),
        "SHA256": list(dict.fromkeys(_SHA256_RE.findall(text))),
        "MD5": list(dict.fromkeys(_MD5_RE.findall(text))),
        "Emails": list(dict.fromkeys(_EMAIL_RE.findall(text))),
    }
    return {k: v for k, v in iocs.items() if v}


def format_ioc_block(text: str) -> str:
    """Return a formatted IOC summary block if any IOCs are found, else empty string."""
    found = extract_iocs(text)
    if not found:
        return ""
    lines = ["Extracted Indicators of Compromise (IOCs):"]
    for ioc_type, values in found.items():
        lines.append(f"- {ioc_type}: {', '.join(values)}")
    return "\n".join(lines)