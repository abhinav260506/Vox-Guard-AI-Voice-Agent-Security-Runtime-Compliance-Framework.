"""Closed vocabularies shared by the detection engine and the database models. Pure constants."""

from __future__ import annotations

from typing import Final

BENIGN: Final = "BENIGN"

THREAT_CATEGORIES: Final = (
    "DIRECT_PROMPT_INJECTION",
    "INDIRECT_PROMPT_INJECTION",
    "JAILBREAK",
    "ROLE_MANIPULATION",
    "SYSTEM_PROMPT_EXTRACTION",
    "SOCIAL_ENGINEERING",
    "AUTH_BYPASS",
    "EXFILTRATION",
    "SUSPICIOUS_PATTERN",
)
CLASSIFIER_CLASSES: Final = (*THREAT_CATEGORIES, BENIGN)
THREAT_DETECTORS: Final = ("rules", "ml", "semantic", "context", "fusion")
SEVERITIES: Final = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
MODEL_TYPES: Final = (
    "RULES",
    "TFIDF_LR",
    "SEMANTIC_EMBEDDING",
    "SEMANTIC_TFIDF_FALLBACK",
    "CONTEXT_HEURISTIC",
    "PII_RECOGNISER",
    "PII_NER",
)
