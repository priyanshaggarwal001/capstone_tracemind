from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)

from . import config

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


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


def _ts(ns: int) -> datetime:
    return EPOCH + timedelta(microseconds=ns // 1000)


def _path(attrs: dict) -> Optional[str]:
    target = _first(attrs, "http.target", "url.path")
    if target:
        return str(target).split("?")[0]
    url = _first(attrs, "http.url", "url.full")
    return urlparse(str(url)).path if url else None


def parse_otlp(body: bytes) -> list[dict]:
    req = ExportTraceServiceRequest()
    req.ParseFromString(body)

    rows: list[dict] = []
    ignored: set[tuple[str, str]] = set()   # (trace_id, span_id)

    for rs in req.resource_spans:
        service = str(_attrs(rs.resource.attributes).get("service.name", "unknown"))
        for ss in rs.scope_spans:
            for s in ss.spans:
                a = _attrs(s.attributes)
                trace_id = s.trace_id.hex()
                span_id = s.span_id.hex()

                if _path(a) in config.IGNORE_PATHS:
                    ignored.add((trace_id, span_id))
                    continue

                rows.append({
                    "trace_id": trace_id,
                    "span_id": span_id,
                    "parent_span_id": s.parent_span_id.hex() or None,
                    "service_name": service,
                    "name": s.name,
                    "kind": s.kind,
                    "start_time": _ts(s.start_time_unix_nano),
                    "end_time": _ts(s.end_time_unix_nano),
                    "duration_ms": (s.end_time_unix_nano - s.start_time_unix_nano) / 1e6,
                    "status_code": s.status.code,
                    "http_method": _first(a, "http.method", "http.request.method"),
                    "http_status_code": _to_int(_first(a, "http.status_code", "http.response.status_code")),
                    "http_target": _first(a, "http.target", "url.path"),
                    "http_route": _first(a, "http.route"),
                    "peer_ip": _first(a, "net.peer.ip", "network.peer.address"),
                    "peer_port": _to_int(_first(a, "net.peer.port", "network.peer.port")),
                    "host_port": _to_int(_first(a, "net.host.port", "server.port")),
                    "attributes": a,
                })

    # Internal send/receive spans have no path, so drop children of ignored spans.
    changed = True
    while changed and ignored:
        changed = False
        kept = []
        for r in rows:
            if (r["trace_id"], r["parent_span_id"]) in ignored:
                ignored.add((r["trace_id"], r["span_id"]))
                changed = True
            else:
                kept.append(r)
        rows = kept

    return rows