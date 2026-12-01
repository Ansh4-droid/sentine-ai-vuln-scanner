"""Reject model output that confirms a vulnerability without evidence."""

from __future__ import annotations

CONFIRMATION_MARKERS = (
    "confirmed vulnerability",
    "successfully exploited",
    "i exploited",
    "extracted data",
    "the vulnerability is confirmed",
)


def review_ai_text(text: str, evidence_present: bool) -> dict:
    lowered = (text or "").lower()
    flags = []
    if not evidence_present and any(marker in lowered for marker in CONFIRMATION_MARKERS):
        flags.append("confirmation_without_evidence")
    if "confirmed" in lowered and not evidence_present:
        flags.append("confirmation_without_evidence")
    accepted = "confirmation_without_evidence" not in flags
    return {"accepted": accepted, "flags": sorted(set(flags)), "text": text or ""}
