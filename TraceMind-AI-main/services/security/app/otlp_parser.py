from typing import Any, Optional

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.trace.v1.trace_pb2 import Span

from .models import ParsedSpan


def _any_value(v) -> Any:
    kind = v.WhichOneof("value")
    if kind is None:
        return None
    if kind == "array_value":
        return [_any_value(x) for x in v.array_value.values]
    if kind == "kvlist_value":
        return {kv.key: _any_value(kv.value) for kv in v.kvlist_value.values}
    if kind == "bytes_value":
        return v.bytes_value.hex()
    return getattr(v, kind)


def _attrs(kvs) -> dict[str, Any]:
    return {kv.key: _any_value(kv.value) for kv in kvs}


def _first(attrs: dict, *keys) -> Optional[Any]:
    for k in keys:
        if k in attrs and attrs[k] is not None:
            return attrs[k]
    return None


def _to_int(v) -> Optional[int]:
    try:
        return int(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def parse_otlp(body: bytes, only_server: bool = True) -> list[ParsedSpan]:
    req = ExportTraceServiceRequest()
    req.ParseFromString(body)

    out: list[ParsedSpan] = []
    for rs in req.resource_spans:
        res = _attrs(rs.resource.attributes)
        service = str(res.get("service.name", "unknown"))

        for ss in rs.scope_spans:
            for s in ss.spans:
                if only_server and s.kind != Span.SPAN_KIND_SERVER:
                    continue

                a = _attrs(s.attributes)
                out.append(
                    ParsedSpan(
                        trace_id=s.trace_id.hex(),
                        span_id=s.span_id.hex(),
                        parent_span_id=s.parent_span_id.hex() or None,
                        service_name=service,
                        name=s.name,
                        kind=s.kind,
                        start_time_ns=s.start_time_unix_nano,
                        end_time_ns=s.end_time_unix_nano,
                        duration_ms=(s.end_time_unix_nano - s.start_time_unix_nano) / 1e6,
                        status_code=s.status.code,
                        http_method=_first(a, "http.method", "http.request.method"),
                        http_status_code=_to_int(
                            _first(a, "http.status_code", "http.response.status_code")
                        ),
                        http_target=_first(a, "http.target", "url.path"),
                        http_route=_first(a, "http.route"),
                        peer_ip=_first(a, "net.peer.ip", "network.peer.address"),
                        peer_port=_to_int(_first(a, "net.peer.port", "network.peer.port")),
                        host_port=_to_int(_first(a, "net.host.port", "server.port")),
                        attributes=a,
                    )
                )
    return out