from typing import Any, Optional
from pydantic import BaseModel


class ParsedSpan(BaseModel):
    trace_id: str
    span_id: str
    parent_span_id: Optional[str] = None
    service_name: str
    name: str
    kind: int                      # 2 = SERVER
    start_time_ns: int
    end_time_ns: int
    duration_ms: float
    status_code: int               # OTel status: 0 unset, 1 ok, 2 error

    http_method: Optional[str] = None
    http_status_code: Optional[int] = None
    http_target: Optional[str] = None
    http_route: Optional[str] = None

    peer_ip: Optional[str] = None
    peer_port: Optional[int] = None
    host_port: Optional[int] = None

    attributes: dict[str, Any] = {}
    
class Finding(BaseModel):
    rule: str                      # port_scan, traffic_spike, unusual_port, high_failure_rate
    severity: str                  # LOW / MEDIUM / HIGH / CRITICAL
    service_name: str
    trace_id: str
    span_id: str
    peer_ip: Optional[str] = None
    description: str
    evidence: dict[str, Any] = {}

class ThreatEvent(BaseModel):
    finding_id: str                # THR-xxxxxxxx
    trace_id: str
    span_id: str
    incident_id: Optional[str] = None   # security never fills this
    service_name: str
    threat_type: str
    severity: str                  # LOW / MEDIUM / HIGH / CRITICAL
    timestamp: str                 # ISO 8601, UTC
    evidence: dict[str, Any] = {}