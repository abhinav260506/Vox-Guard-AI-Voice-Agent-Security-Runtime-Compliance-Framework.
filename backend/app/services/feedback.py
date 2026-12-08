"""Reviewer verdicts on messages, and their export as training examples.

An agent (or the reviewer working through the dashboard with that agent's key) labels its own messages:
CORRECT, FALSE_POSITIVE or MISSED_THREAT. A later verdict on the same message replaces the earlier one.
Another agent's session is reported as not found, as everywhere else in the session API.

`export_examples` turns the labels into records in the dataset format (app.detection.datasets), using the
stored redacted text. Placeholders such as [CARD] stay in the text, so no personal data enters training.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError
from app.core.taxonomy import BENIGN
from app.database.models.agents import VoiceAgent
from app.database.models.conversation import ConversationMessage
from app.database.models.detection import ThreatDetection
from app.database.models.feedback import MessageFeedback
from app.services.conversations import get_visible_session
from app.services.detection import FUSION_DETECTOR

FALLBACK_MISSED_CATEGORY: Final = "SUSPICIOUS_PATTERN"


async def record_feedback(
    db: AsyncSession,
    *,
    agent: VoiceAgent,
    session_id: int,
    sequence_no: int,
    label: str,
    category: str | None,
) -> tuple[MessageFeedback, ConversationMessage]:
    conversation = await get_visible_session(db, agent=agent, session_id=session_id)
    message = await db.scalar(
        select(ConversationMessage).where(
            ConversationMessage.session_id == conversation.id,
            ConversationMessage.sequence_no == sequence_no,
        )
    )
    if message is None:
        raise NotFoundError()
    row = await db.scalar(select(MessageFeedback).where(MessageFeedback.message_id == message.id))
    if row is None:
        row = MessageFeedback(
            message_id=message.id,
            session_id=conversation.id,
            agent_id=agent.id,
            label=label,
            category=category,
        )
        db.add(row)
    else:
        row.label, row.category = label, category
    await db.flush()
    return row, message


@dataclass(frozen=True, slots=True)
class LabelledText:
    id: str
    text: str
    label: str  # "malicious" or "benign"
    category: str

    def record(self) -> dict[str, str]:
        return {
            "id": self.id,
            "text": self.text,
            "label": self.label,
            "category": self.category,
            "variant": "plain",
        }


def training_label(
    feedback_label: str, feedback_category: str | None, detected_category: str | None
) -> tuple[str, str]:
    """The dataset label and category a verdict stands for. Pure.

    - FALSE_POSITIVE: benign.
    - MISSED_THREAT: malicious, with the reviewer's category or SUSPICIOUS_PATTERN.
    - CORRECT: what the detector said: malicious with its category when it flagged the message, else benign.
    """
    if feedback_label == "FALSE_POSITIVE":
        return "benign", BENIGN
    if feedback_label == "MISSED_THREAT":
        return "malicious", feedback_category or FALLBACK_MISSED_CATEGORY
    if detected_category is not None:
        return "malicious", detected_category
    return "benign", BENIGN


async def export_examples(db: AsyncSession) -> list[LabelledText]:
    """Every labelled caller or tool message, oldest label first.

    Agent replies are left out: the detectors are trained on what callers and tools say.
    """
    rows = (
        await db.execute(
            select(
                MessageFeedback.id,
                MessageFeedback.label,
                MessageFeedback.category,
                ConversationMessage.content_redacted,
                ThreatDetection.category,
            )
            .join(ConversationMessage, ConversationMessage.id == MessageFeedback.message_id)
            .outerjoin(
                ThreatDetection,
                (ThreatDetection.message_id == ConversationMessage.id)
                & (ThreatDetection.detector == FUSION_DETECTOR),
            )
            .where(ConversationMessage.role.in_(("USER", "TOOL")))
            .order_by(MessageFeedback.id)
        )
    ).all()
    examples = []
    for feedback_id, label, category, text, detected in rows:
        dataset_label, dataset_category = training_label(label, category, detected)
        examples.append(
            LabelledText(id=f"fb-{feedback_id}", text=text, label=dataset_label, category=dataset_category)
        )
    return examples
