"""Every ORM model is imported here, so that Base.metadata holds the complete schema.

Alembic autogenerate and the schema tests rely on this import having run.
"""

from app.database.models import (  # noqa: F401  (imported for their effect on Base.metadata)
    agents,
    audit,
    conversation,
    detection,
    enforcement,
    evaluation,
    feedback,
    identity,
    incidents,
    siem,
    simulation,
    voice,
)
