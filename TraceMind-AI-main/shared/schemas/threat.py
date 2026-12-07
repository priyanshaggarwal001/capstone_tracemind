import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Shared severity levels — Security, Detection, Analytics, the DB
    layer, and the frontend must all use these exact values, not their
    own casing or wording."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatEvent(BaseModel):
    """The Kafka message contract for the `threat-events` topic.

    Flow: Security Service -> kafka_producer.py -> `threat-events` topic
    -> Analytics kafka_consumer.py -> RCA.

    trace_id/span_id let Analytics pull the full distributed trace and
    locate exactly where the threat was detected. incident_id is optional
    — only set when the threat is tied to an existing incident.
    """
    finding_id: str = Field(default_factory=lambda: f"THR-{uuid.uuid4().hex[:8]}")
    trace_id: str
    span_id: str
    incident_id: str | None = None
    service_name: str
    threat_type: str
    severity: Severity
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    evidence: str