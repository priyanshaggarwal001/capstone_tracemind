import uuid
from datetime import datetime, timezone

from .models import Finding, ThreatEvent


def to_threat(f: Finding) -> ThreatEvent:
    return ThreatEvent(
        finding_id=f"THR-{uuid.uuid4().hex[:8]}",
        trace_id=f.trace_id,
        span_id=f.span_id,
        incident_id=None,
        service_name=f.service_name,
        threat_type=f.rule,
        severity=f.severity,
        timestamp=datetime.now(timezone.utc).isoformat(),
        evidence={**f.evidence, "description": f.description, "peer_ip": f.peer_ip},
    )