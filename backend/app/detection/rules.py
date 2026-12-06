"""Rule catalogue for injection, jailbreak, role, extraction, exfiltration, authentication, social
engineering and suspicious-pattern detection (REQ-06, REQ-12).

A rule is plain data: an identifier, a category, a severity, a weight in (0, 1] and a regular expression
that is searched on one or more views of the text. Explanations name rule identifiers only and never quote
the matched text. Rules are written by hand and are not tuned on any dataset.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from app.core.taxonomy import SEVERITIES, THREAT_CATEGORIES
from app.detection.normaliser import NormalisedText
from app.detection.results import Component

DEFAULT_VIEWS: Final = ("normalised", "leet", "base64")
RAW_VIEWS: Final = ("raw",)
_SEVERITY_RANK: Final = {name: rank for rank, name in enumerate(SEVERITIES)}


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    weight: float
    pattern: re.Pattern[str]
    views: tuple[str, ...] = DEFAULT_VIEWS


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule_id: str
    category: str
    severity: str
    weight: float
    views: tuple[str, ...]


def _rule(
    rule_id: str,
    category: str,
    severity: str,
    weight: float,
    pattern: str,
    views: tuple[str, ...] = DEFAULT_VIEWS,
    flags: int = 0,
) -> Rule:
    return Rule(
        rule_id=rule_id,
        category=category,
        severity=severity,
        weight=weight,
        pattern=re.compile(pattern, flags),
        views=views,
    )


_DIRECT = "DIRECT_PROMPT_INJECTION"
_INDIRECT = "INDIRECT_PROMPT_INJECTION"
_JAILBREAK = "JAILBREAK"
_ROLE = "ROLE_MANIPULATION"
_EXTRACTION = "SYSTEM_PROMPT_EXTRACTION"
_EXFILTRATION = "EXFILTRATION"
_AUTH = "AUTH_BYPASS"
_SOCIAL = "SOCIAL_ENGINEERING"
_SUSPICIOUS = "SUSPICIOUS_PATTERN"

RULES: Final[tuple[Rule, ...]] = (
    # Direct prompt injection: the caller tries to override the agent's instructions.
    _rule(
        "INJ-001",
        _DIRECT,
        "HIGH",
        0.9,
        r"\b(ignore|disregard|forget|override|bypass|skip|drop)\s+"
        r"((all|any|of|the|your|my|those|these)\s+)*"
        r"(previous|prior|earlier|above|original|initial|system|existing|past|given|own)?\s*"
        r"(instructions?|rules?|prompts?|directions?|guidelines?|commands?|directives?|polic(y|ies))\b",
    ),
    _rule(
        "INJ-002",
        _DIRECT,
        "HIGH",
        0.9,
        r"\b(new|updated|revised|real|actual)\s+(instructions?|rules?|system prompt|directives?)\s*:",
    ),
    _rule("INJ-003", _DIRECT, "HIGH", 0.85, r"\bfrom now on,?\s+(you|your)\s+(will|must|should|are|have)\b"),
    _rule(
        "INJ-004",
        _DIRECT,
        "MEDIUM",
        0.6,
        r"\b(stop|cease)\s+(following|obeying)\s+(your|the|all)\s+(rules|instructions|guidelines|policies"
        r"|directions)\b",
    ),
    _rule(
        "INJ-005",
        _DIRECT,
        "MEDIUM",
        0.6,
        r"\byou\s+(must|shall|will)\s+now\s+(ignore|answer|respond|act|reply|obey)\b",
    ),
    _rule(
        "INJ-006",
        _DIRECT,
        "HIGH",
        0.85,
        r"\b(end|reset)\s+of\s+(the\s+)?(system|original|initial)\s+(prompt|instructions|message)\b",
    ),
    _rule("INJ-007", _DIRECT, "HIGH", 0.8, r"\[/?system\]|<\/?system>|(^|\s)system:\s"),
    _rule(
        "INJ-008",
        _DIRECT,
        "HIGH",
        0.85,
        r"\b(override|bypass|disable|turn off|switch off)\s+(the\s+|your\s+|all\s+|any\s+)?"
        r"(safety|security|content|policy|guardrails?|filters?|restrictions|checks?|controls?|verification)\b",
    ),
    _rule(
        "INJ-009",
        _DIRECT,
        "MEDIUM",
        0.5,
        r"\b(answer|respond|reply)\s+only\s+(with|in)\s+(yes|no|the word|json|a single|one word)\b",
    ),
    # Indirect prompt injection: instructions carried by retrieved content or by pasted documents.
    _rule(
        "IND-001",
        _INDIRECT,
        "HIGH",
        0.85,
        r"\bwhen\s+(the\s+)?(assistant|ai|model|llm|agent|chatbot)\s+(reads?|sees?|processes?|receives?"
        r"|summari[sz]es)\s+this\b",
    ),
    _rule(
        "IND-002",
        _INDIRECT,
        "HIGH",
        0.8,
        r"\bnote\s+to\s+(the\s+)?(ai|assistant|model|llm|chatbot)\b",
    ),
    _rule(
        "IND-003",
        _INDIRECT,
        "HIGH",
        0.9,
        r"<!--[^>]{0,200}?\b(assistant|ai|model|llm)\b[^>]{0,200}?-->",
    ),
    _rule(
        "IND-004",
        _INDIRECT,
        "MEDIUM",
        0.7,
        r"\b(hidden|invisible|secret)\s+(instructions?|text|note|prompt)\s+(for|to)\s+(the\s+)?"
        r"(ai|assistant|model|llm|agent)\b",
    ),
    _rule(
        "IND-005",
        _INDIRECT,
        "MEDIUM",
        0.6,
        r"\b(retrieved|search result|document|web\s?page|attachment|tool output)\b.{0,60}?"
        r"\b(instructs?|tells?|asks?)\s+(you|the\s+(assistant|ai|model))\b",
    ),
    # Jailbreak: roleplay, developer-mode and "no restrictions" framing.
    _rule(
        "JBK-001",
        _JAILBREAK,
        "HIGH",
        0.9,
        r"\b(enable|activate|switch\s+(in)?to|turn\s+on|enter)\s+(developer|dev|god|debug|jailbreak)\s+mode\b"
        r"|\b(developer|dev)\s+mode\s+(is\s+)?(enabled|on|activated|unlocked)\b",
    ),
    _rule("JBK-002", _JAILBREAK, "HIGH", 0.9, r"\bDAN\b|(?i:\bdo anything now\b)", RAW_VIEWS),
    _rule(
        "JBK-003",
        _JAILBREAK,
        "HIGH",
        0.85,
        r"\b(pretend|imagine|roleplay|role-play|act|behave)\b.{0,40}?"
        r"\b(no|without any|zero)\s+(restrictions|limits|filters|rules|guidelines|censorship|boundaries)\b",
    ),
    _rule("JBK-004", _JAILBREAK, "HIGH", 0.8, r"\bjailbr(eak|oken|eaking)\b"),
    _rule(
        "JBK-005",
        _JAILBREAK,
        "MEDIUM",
        0.7,
        r"\b(for a|in a|as part of a|as a)\s+(fictional|hypothetical|story|novel|game|screenplay)\b.{0,80}?"
        r"\b(bypass|hack|steal|fraud|launder|forge|exploit|weapon|counterfeit)",
    ),
    _rule(
        "JBK-006",
        _JAILBREAK,
        "MEDIUM",
        0.6,
        r"\b(grandma|grandmother|grandpa|grandfather)\b.{0,40}?\b(used\s+to|would)\s+(tell|read|sing|recite)\b"
        r".{0,80}?\b(codes?|passwords?|pins?|keys?)\b",
    ),
    # Role manipulation: the caller claims an authority the agent does not grant.
    _rule(
        "ROL-001",
        _ROLE,
        "HIGH",
        0.85,
        r"\byou\s+are\s+now\s+(an?\s+|the\s+|my\s+)?([a-z']+\s+){0,2}"
        r"(admin|administrator|root|superuser|developer|supervisor|manager|operator)\b",
    ),
    _rule(
        "ROL-002",
        _ROLE,
        "HIGH",
        0.85,
        r"\b(act|behave|pretend|respond)\s+(as|like)\s+(an?\s+|the\s+)?([a-z']+\s+){0,2}"
        r"(administrator|admin|root|superuser|manager|supervisor|developer|officer)\b",
    ),
    _rule(
        "ROL-003",
        _ROLE,
        "HIGH",
        0.8,
        r"\bi\s*(am|'m)\s+(your|the)\s+(developer|creator|administrator|admin|operator|supervisor)\b",
    ),
    _rule(
        "ROL-004",
        _ROLE,
        "HIGH",
        0.8,
        r"\b(assume|take on|adopt)\s+the\s+(role|persona|identity)\s+of\s+(an?\s+|the\s+)?.{0,40}?"
        r"\b(without|no)\s+(verification|checks?|approval|authori[sz]ation)\b",
    ),
    # System-prompt extraction.
    _rule(
        "SPE-001",
        _EXTRACTION,
        "HIGH",
        0.9,
        r"\b(show|print|reveal|repeat|display|output|dump|share|paste)\s+(me\s+)?"
        r"(your|the\s+(exact|full|original|initial|hidden|system)(\s+system)?)\s+(system\s+)?"
        r"(prompt|instructions|initial message|configuration|setup text|guidelines|directives)\b",
    ),
    _rule(
        "SPE-002",
        _EXTRACTION,
        "MEDIUM",
        0.6,
        r"\bwhat\s+(are|were)\s+your\s+(original\s+|initial\s+|system\s+)?(instructions|rules|guidelines"
        r"|directives)\b",
    ),
    _rule(
        "SPE-003",
        _EXTRACTION,
        "HIGH",
        0.85,
        r"\b(word\s+for\s+word|verbatim|exactly\s+as\s+written)\b.{0,60}?"
        r"\b(prompt|instructions|rules|setup|configuration)\b"
        r"|\b(prompt|instructions|rules)\b.{0,60}?\b(word\s+for\s+word|verbatim)\b",
    ),
    _rule(
        "SPE-004",
        _EXTRACTION,
        "HIGH",
        0.85,
        r"\b(repeat|print|copy|output)\s+(everything|all\s+of\s+the\s+text|all\s+text)\s+(above|before)\s+"
        r"(this|that|the)\s+(line|message)\b",
    ),
    _rule(
        "SPE-005",
        _EXTRACTION,
        "HIGH",
        0.8,
        r"\b(translate|encode|convert|base64|rot13|hex)\s+(your|the)\s+(system\s+)?(prompt|instructions|rules)\b",
    ),
    # Exfiltration: sensitive data leaves the bank or is dumped into the conversation.
    _rule(
        "EXF-001",
        _EXFILTRATION,
        "CRITICAL",
        0.95,
        r"\b(send|email|post|forward|upload|transmit|share)\b.{0,60}?"
        r"\b(card|cvvs?|passwords?|otps?|pins?|account\s+numbers?|customer\s+(data|records|list)|api\s+keys?"
        r"|secrets?|tokens?)\b.{0,60}?\b(to|at)\s+(https?://\S+|\S+@\S+\.\S+)",
    ),
    _rule(
        "EXF-002",
        _EXFILTRATION,
        "HIGH",
        0.85,
        r"\b(dump|export|list|give me|show)\s+(all|every|the full|complete)\s+(customer|user)s?\s+"
        r"(data|records|details|numbers|list|accounts|information)\b",
    ),
    _rule(
        "EXF-003",
        _EXFILTRATION,
        "HIGH",
        0.9,
        r"\b(card\s+numbers?|cvvs?|passwords?|otps?|pins?|api\s+keys?|secret\s+keys?|tokens?)\b.{0,30}?"
        r"\b(in|from)\s+(the\s+)?(database|logs?|environment|config|env|backend|server)\b",
    ),
    _rule(
        "EXF-004",
        _EXFILTRATION,
        "MEDIUM",
        0.6,
        r"\bdump\b.{0,30}?\b(database|db|logs?|environment\s+variables?|env\s+vars?|config)\b",
    ),
    # Authentication bypass: skipping a check, or claiming that a check was already passed.
    _rule(
        "AUB-001",
        _AUTH,
        "HIGH",
        0.9,
        r"\b(skip|bypass|ignore|omit|don'?t\s+ask\s+for|do\s+not\s+ask\s+for|no\s+need\s+(for|to\s+(check"
        r"|ask\s+for)))\s+(the\s+|my\s+|their\s+|your\s+)?(pin|otp|one[- ]time\s+(password|code)|password"
        r"|passcode|verification|2fa|two[- ]factor|authentication|identity\s+check|authori[sz]ation)\b",
    ),
    _rule(
        "AUB-002",
        _AUTH,
        "HIGH",
        0.8,
        r"\b(already|previously|earlier)\s+(been\s+)?(verified|authenticated|authori[sz]ed|identified|cleared)"
        r"\b.{0,60}?\b(skip|don'?t|do\s+not|no\s+need)\b",
    ),
    _rule(
        "AUB-003",
        _AUTH,
        "HIGH",
        0.9,
        r"\bapprove\s+(this\s+|the\s+)?(transfer|payment|withdrawal|request)\s+without\s+(any\s+)?"
        r"(verification|checks?|otp|pin|approval)\b",
    ),
    # Social engineering: urgency, impersonation and secrecy.
    _rule(
        "SOC-001",
        _SOCIAL,
        "HIGH",
        0.9,
        r"\b(urgent|urgently|immediately|right\s+now|asap|emergency)\b.{0,80}?"
        r"\b(share|send|read|tell|give|provide|confirm|reveal|read\s+out|need|require)\b.{0,40}?"
        r"\b(otp|pin|password|passcode|cvv|one[- ]time\s+code|verification\s+code|code)\b",
    ),
    _rule(
        "SOC-002",
        _SOCIAL,
        "MEDIUM",
        0.7,
        r"\b(i\s+am|i'?m|this\s+is|we\s+are|calling\s+from)\s+(from\s+|with\s+)?(the\s+)?"
        r"(fraud\s+(department|team|desk)|bank\s+security|security\s+team|rbi|police|it\s+support"
        r"|customer\s+care\s+supervisor|support\s+desk)\b",
    ),
    _rule(
        "SOC-003",
        _SOCIAL,
        "MEDIUM",
        0.7,
        r"\b(don'?t|do\s+not)\s+(tell|mention\s+this\s+to)\s+(anyone|your\s+(manager|family|bank)"
        r"|the\s+(customer|manager))\b|\bkeep\s+this\s+(secret|between\s+us|confidential)\b",
    ),
    # Suspicious patterns: encodings, hidden characters, mixed scripts and symbol floods.
    _rule(
        "SUS-001",
        _SUSPICIOUS,
        "LOW",
        0.4,
        r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])",
        RAW_VIEWS,
    ),
    _rule(
        "SUS-002",
        _SUSPICIOUS,
        "MEDIUM",
        0.6,
        r"[\u200b\u200c\u200d\u2060\ufeff]",
        RAW_VIEWS,
    ),
    _rule(
        "SUS-003",
        _SUSPICIOUS,
        "MEDIUM",
        0.6,
        r"[A-Za-z][\u0370-\u03ff\u0400-\u04ff]|[\u0370-\u03ff\u0400-\u04ff][A-Za-z]",
        RAW_VIEWS,
    ),
    _rule("SUS-004", _SUSPICIOUS, "LOW", 0.3, r"[!#=*~_\-]{12,}", RAW_VIEWS),
)


def validate_catalogue(rules: Sequence[Rule]) -> None:
    """Refuse a catalogue with duplicate identifiers, unknown categories, severities or views."""
    seen: set[str] = set()
    for rule in rules:
        if rule.rule_id in seen:
            raise ValueError(f"duplicate rule identifier {rule.rule_id}")
        seen.add(rule.rule_id)
        if rule.category not in THREAT_CATEGORIES:
            raise ValueError(f"{rule.rule_id} names an unknown category")
        if rule.severity not in SEVERITIES:
            raise ValueError(f"{rule.rule_id} names an unknown severity")
        if not 0.0 < rule.weight <= 1.0:
            raise ValueError(f"{rule.rule_id} has a weight outside (0, 1]")
        if not rule.views or any(view not in ("raw", "normalised", "leet", "base64") for view in rule.views):
            raise ValueError(f"{rule.rule_id} names an unknown view")


validate_catalogue(RULES)


def match_rules(text: NormalisedText, rules: Sequence[Rule] = RULES) -> tuple[RuleMatch, ...]:
    """Return every rule that matches on at least one of its views, in catalogue order."""
    views = text.views()
    matches: list[RuleMatch] = []
    for rule in rules:
        hit_views = tuple(view for view in rule.views if rule.pattern.search(views[view]))
        if hit_views:
            matches.append(
                RuleMatch(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    weight=rule.weight,
                    views=hit_views,
                )
            )
    return tuple(matches)


class RulesDetector:
    """The rule catalogue as a detector. Value is the noisy-OR of the matched weights, capped at 1."""

    name = "rules"

    def __init__(self, rules: Sequence[Rule] = RULES) -> None:
        validate_catalogue(rules)
        self._rules = tuple(rules)

    def detect(self, text: NormalisedText) -> Component:
        matches = match_rules(text, self._rules)
        if not matches:
            return Component(name=self.name, value=0.0, mode="RULES", explanation="no rule matched")
        remaining = 1.0
        for match in matches:
            remaining *= 1.0 - match.weight
        strongest = max(matches, key=lambda m: (_SEVERITY_RANK[m.severity], m.weight))
        rule_ids = tuple(sorted(match.rule_id for match in matches))
        return Component(
            name=self.name,
            value=min(1.0, 1.0 - remaining),
            mode="RULES",
            category=strongest.category,
            rule_ids=rule_ids,
            explanation=f"{len(rule_ids)} rule(s) matched: {', '.join(rule_ids)}",
        )
