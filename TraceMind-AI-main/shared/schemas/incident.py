import uuid
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from shared.schemas.threat import Severity


class ProblemType(str, Enum):
    """What kind of failure the detection service found."""
    HTTP_500 = "HTTP_500"
    HTTP_502 = "HTTP_502"
    HTTP_503 = "HTTP_503"
    UNHANDLED_EXCEPTION = "UNHANDLED_EXCEPTION"
    DB_TIMEOUT = "DB_TIMEOUT"
    CONNECTION_FAILURE = "CONNECTION_FAILURE"
    LATENCY_ANOMALY = "LATENCY_ANOMALY"


class IncidentEvent(BaseModel):
    """Kafka message contract for the `incident-events` topic.

    Flow: Detection service -> kafka_producer.py -> `incident-events` topic
    -> Analytics kafka_consumer.py -> RCA.

    trace_id is how Analytics pulls the full distributed trace, and also how
    it matches threat events to incidents (threats leave incident_id empty).
    The last four fields are optional because not every problem has them,
    e.g. a connection failure has no status code.
    """
    incident_id: str = Field(default_factory=lambda: f"INC-{uuid.uuid4().hex[:8]}")
    trace_id: str
    span_id: str
    service_name: str
    problem_type: ProblemType
    severity: Severity
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    evidence: str
    http_status_code: int | None = None
    endpoint: str | None = None
    duration_ms: float | None = None
    baseline_duration_ms: float | None = None