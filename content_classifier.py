"""
Sensitive content classifier for SecureDoc Chain.
Detects category keywords and PII patterns; returns explainable policy actions.
"""

from __future__ import annotations

import re
import zipfile
from io import BytesIO
from xml.etree import ElementTree

HUMAN_SUBJECTS = [
    "consent", "interview", "transcript", "recording", "participant", "volunteer",
    "patient", "minor", "child", "anonymous", "pseudonym", "survey",
]
INTELLECTUAL_PROPERTY = [
    "patent", "invention", "proprietary", "draft", "unpublished", "manuscript",
    "secrets", "nda", "formula", "algorithm", "code", "sponsor",
]
MEDICAL_GENETICS = [
    "medical", "clinical", "trial", "placebo", "dna", "genome", "blood",
    "tissue", "specimen", "diagnosis", "disease", "history",
]
STUDENT_RECORDS = [
    "grade", "gpa", "mark", "transcript", "student id", "enrolment", "bursary",
    "scholarship", "plagiarism", "exam", "fail", "probation",
]
EXPORT_CONTROL = [
    "military", "weapon", "drone", "itar", "nuclear", "uranium", "export control",
    "classified", "restricted", "pathogen", "toxin", "explosive",
]
MEDICAL_WORDS = [
    "patient", "diagnosis", "prescription", "doctor", "nhs", "hospital", "medication",
]
FINANCIAL_WORDS = [
    "bank account", "salary", "invoice", "sort code", "credit card", "tax", "payroll",
]

CATEGORY_KEYWORDS = {
    "human subjects": HUMAN_SUBJECTS,
    "intellectual property": INTELLECTUAL_PROPERTY,
    "medical genetics": MEDICAL_GENETICS,
    "student records": STUDENT_RECORDS,
    "export control": EXPORT_CONTROL,
    "medical": MEDICAL_WORDS,
    "financial": FINANCIAL_WORDS,
}

ALL_SENSITIVE_WORDS = list(
    {
        w
        for words in CATEGORY_KEYWORDS.values()
        for w in words
    }
)

CRITICAL_PII_TYPES = {"ssn", "credit_card", "nhs_number", "nin", "iban"}

PII_PATTERNS = {
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "phone_10": r"\b\d{10}\b",
    "student_id": r"\b\d{8,10}\b",
    "orcid": r"\b\d{4}-\d{4}-\d{4}-\d{3}[0-9X]\b",
    "doi": r"\b10\.\d{4,9}/[-._;()/:A-Z0-9]+\b",
    "iban": r"\b[A-Z]{2}\d{2}[A-Z0-9]{4,30}\b",
    "credit_card": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",
    "nhs_number": r"\b\d{3}\s*\d{3}\s*\d{4}\b",
    "nin": r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s*\d{2}\s*\d{2}\s*\d{2}\s*[A-D]\b",
    "zip_code": r"\b\d{5}\b",
}


def extract_text_from_bytes(data: bytes, filename: str = "") -> tuple[str, str]:
    """Return (text, extraction_method)."""
    lower = filename.lower()
    if lower.endswith(".docx"):
        try:
            return _extract_docx_text(data), "docx_xml"
        except (zipfile.BadZipFile, KeyError, ElementTree.ParseError):
            pass
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="ignore"), "utf-8-lossy"


def _extract_docx_text(data: bytes) -> str:
    with zipfile.ZipFile(BytesIO(data)) as zf:
        xml = zf.read("word/document.xml")
    root = ElementTree.fromstring(xml)
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    parts = [node.text for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t") if node.text]
    return "\n".join(parts)


def find_pii(text: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for name, pattern in PII_PATTERNS.items():
        matches = re.findall(pattern, text, flags=re.IGNORECASE)
        if matches:
            found[name] = list(dict.fromkeys(matches))
    return found


def count_category_hits(text_lower: str) -> dict[str, int]:
    scores = {}
    for category, words in CATEGORY_KEYWORDS.items():
        scores[category] = sum(text_lower.count(word) for word in words)
    return scores


def dominant_category(scores: dict[str, int]) -> tuple[str, int]:
    if not scores or max(scores.values()) <= 0:
        return "clean / unclassified", 0
    label = max(scores, key=scores.get)
    return label, scores[label]


def redact_text(text: str, pii: dict[str, list[str]], words: list[str] | None = None) -> str:
    words = words or ALL_SENSITIVE_WORDS
    for items in pii.values():
        for item in items:
            text = text.replace(item, "[PII_REDACTED]")
    for word in words:
        pattern = re.compile(r"\b" + re.escape(word) + r"\b", re.IGNORECASE)
        text = pattern.sub("[SENSITIVE_REDACTED]", text)
    return text


def mask_pii_preview(pii: dict[str, list[str]]) -> dict[str, list[str]]:
    masked = {}
    for kind, values in pii.items():
        masked[kind] = []
        for value in values:
            if len(value) <= 4:
                masked[kind].append("****")
            else:
                masked[kind].append(value[:2] + "***" + value[-2:])
    return masked


def build_explanation(
    action: str,
    label: str,
    scores: dict[str, int],
    pii: dict[str, list[str]],
    extra_reasons: list[str] | None = None,
) -> list[str]:
    reasons: list[str] = []
    if extra_reasons:
        reasons.extend(extra_reasons)

    top_hits = sorted(((k, v) for k, v in scores.items() if v > 0), key=lambda x: -x[1])
    if top_hits:
        summary = ", ".join(f"{name} ({count} keyword hits)" for name, count in top_hits[:3])
        reasons.append(f"Sensitive content detected — strongest category: **{label}** ({summary}).")
    else:
        reasons.append("No sensitive category keywords detected.")

    if pii:
        kinds = ", ".join(pii.keys())
        reasons.append(f"Personally identifiable information found: {kinds}.")
    else:
        reasons.append("No structured PII patterns detected.")

    if action == "safe":
        reasons.append("Policy decision: content is safe to register without modification.")
    elif action == "warn":
        reasons.append("Policy decision: **warn** — sensitive topics present; owner should confirm before sharing.")
    elif action == "redact":
        reasons.append("Policy decision: **redact** — PII and sensitive terms will be masked before encryption.")
    elif action == "block":
        reasons.append("Policy decision: **block** — risk is too high to register this version.")

    return reasons


def compare_with_previous(current: dict, previous: dict | None) -> list[str]:
    if not previous:
        return []

    notes: list[str] = []
    prev_pii = set(previous.get("pii_types", []))
    curr_pii = set(current.get("pii_types", []))
    new_pii = curr_pii - prev_pii
    if new_pii:
        notes.append(f"Resubmission introduced new PII types: {', '.join(sorted(new_pii))}.")

    prev_score = previous.get("top_category_score", 0)
    curr_score = current.get("top_category_score", 0)
    if curr_score > prev_score:
        notes.append(
            f"Sensitivity increased from {prev_score} to {curr_score} keyword hits "
            f"in category '{current.get('label')}'."
        )

    prev_action = previous.get("action")
    curr_action = current.get("action")
    if prev_action == "safe" and curr_action in {"warn", "redact", "block"}:
        notes.append("Edited document is more sensitive than the previously approved version.")

    return notes


def decide_policy_action(
    scores: dict[str, int],
    pii: dict[str, list[str]],
    user_classification: str,
    previous_scan: dict | None = None,
    is_resubmission: bool = False,
) -> tuple[str, list[str]]:
    label, top_score = dominant_category(scores)
    pii_types = set(pii.keys())
    critical = pii_types & CRITICAL_PII_TYPES
    total_pii = sum(len(v) for v in pii.values())
    extra_reasons: list[str] = []

    scan_snapshot = {
        "label": label,
        "top_category_score": top_score,
        "pii_types": sorted(pii_types),
        "action": "safe",
    }

    if is_resubmission and previous_scan:
        extra_reasons.extend(compare_with_previous(scan_snapshot, previous_scan))

    # Block: export control + critical PII, or resubmit adds critical PII
    if scores.get("export control", 0) > 0 and critical:
        action = "block"
        extra_reasons.append("Export-controlled language combined with critical identifiers (e.g. SSN, card, NHS).")
    elif is_resubmission and previous_scan:
        prev_critical = set(previous_scan.get("pii_types", [])) & CRITICAL_PII_TYPES
        new_critical = critical - prev_critical
        if new_critical:
            action = "block"
            extra_reasons.append(f"Resubmission added critical identifiers: {', '.join(sorted(new_critical))}.")
        elif total_pii > 0 and top_score > 0:
            action = "redact"
        elif top_score > 0:
            action = "warn"
        else:
            action = "safe"
    elif critical and scores.get("export control", 0) > 0:
        action = "block"
    elif total_pii > 0 and top_score > 0:
        action = "redact"
    elif total_pii > 0:
        action = "redact"
        extra_reasons.append("PII detected even without category keyword hits.")
    elif top_score > 0:
        action = "warn"
    else:
        action = "safe"

    # Classification mismatch escalates warn → block for public/internal uploads
    high_risk_labels = {"export control", "medical genetics", "student records"}
    if label in high_risk_labels and user_classification in {"Public", "Internal"} and action in {"safe", "warn"}:
        action = "block"
        extra_reasons.append(
            f"User selected '{user_classification}' but content matches '{label}' — classification mismatch."
        )
    elif label in high_risk_labels and user_classification == "Confidential" and action == "safe":
        action = "warn"
        extra_reasons.append("Content sensitivity may exceed the selected classification.")

    scan_snapshot["action"] = action
    if is_resubmission and action == "block" and not extra_reasons:
        extra_reasons.append("Resubmitted version fails content policy.")

    reasons = build_explanation(action, label, scores, pii, extra_reasons)
    return action, reasons


def scan_content(data: bytes, filename: str = "", user_classification: str = "Internal", previous_scan: dict | None = None, is_resubmission: bool = False) -> dict:
    text, extraction = extract_text_from_bytes(data, filename)
    text_lower = text.lower()
    scores = count_category_hits(text_lower)
    label, top_score = dominant_category(scores)
    pii = find_pii(text)
    action, reasons = decide_policy_action(
        scores, pii, user_classification, previous_scan, is_resubmission
    )

    redacted_text = None
    redacted_bytes = None
    if action == "redact" and text.strip():
        redacted_text = redact_text(text, pii)
        redacted_bytes = redacted_text.encode("utf-8")

    return {
        "action": action,
        "label": label,
        "scores": scores,
        "pii": pii,
        "pii_preview": mask_pii_preview(pii),
        "pii_types": sorted(pii.keys()),
        "pii_count": sum(len(v) for v in pii.values()),
        "top_category_score": top_score,
        "reasons": reasons,
        "extraction": extraction,
        "text_extracted": bool(text.strip()),
        "text_length": len(text),
        "redacted_text": redacted_text,
        "redacted_bytes": redacted_bytes,
        "scanned_at": None,
    }


def action_badge(action: str) -> str:
    return {
        "safe": "SAFE ✅",
        "warn": "WARN ⚠️",
        "block": "BLOCK 🚫",
        "redact": "REDACT ✂️",
    }.get(action, action.upper())
