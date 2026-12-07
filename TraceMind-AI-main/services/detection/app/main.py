import gzip
import logging
import os

import httpx
from fastapi import FastAPI, Request, Response

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("detection")

app = FastAPI(title="TraceMind Detection Service", version="1.0.0")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://gateway:8000")


def attributes(span):
    return {item.key: item.value.string_value for item in span.attributes}


async def report_findings(findings):
    if not findings:
        return
    async with httpx.AsyncClient(timeout=5) as client:
        for finding in findings:
            await client.post(f"{GATEWAY_URL}/api/telemetry/spans", json=finding["span"])
            if finding["incident"]:
                await client.post(f"{GATEWAY_URL}/api/incidents", json=finding["incident"])


@app.get("/health")
def health():
    return {"status": "healthy", "service": "detection"}


@app.post("/v1/traces")
async def detect(request: Request):
    body = await request.body()
    if request.headers.get("content-encoding", "").lower() == "gzip":
        body = gzip.decompress(body)

    try:
        export = ExportTraceServiceRequest()
        export.ParseFromString(body)
    except Exception:
        log.exception("failed to parse OTLP trace request")
        return Response(status_code=400)

    findings = []
    for resource_spans in export.resource_spans:
        service_name = "unknown"
        for resource_attribute in resource_spans.resource.attributes:
            if resource_attribute.key == "service.name":
                service_name = resource_attribute.value.string_value
        for scope_spans in resource_spans.scope_spans:
            for span in scope_spans.spans:
                duration_ms = (span.end_time_unix_nano - span.start_time_unix_nano) / 1_000_000
                status = "error" if span.status.code == 2 else "ok"
                attrs = attributes(span)
                span_record = {
                    "traceId": span.trace_id.hex()[:32],
                    "service": service_name,
                    "operation": span.name,
                    "durationMs": round(duration_ms, 3),
                    "status": status,
                }

                incident = None
                if duration_ms >= 500 or status == "error":
                    severity = "HIGH" if duration_ms >= 1500 or status == "error" else "MEDIUM"
                    incident_id = f"TM-{span.trace_id.hex()[:6].upper()}"
                    incident = {
                        "id": incident_id,
                        "title": f"{service_name} latency or error detected",
                        "severity": severity,
                        "status": "OPEN",
                        "service": service_name,
                        "source": "OTLP anomaly detection",
                        "summary": f"{span.name} took {duration_ms:.1f} ms and returned {status} status.",
                        "impact": "Correlated requests may be delayed or failing.",
                        "rootCause": "Under investigation: correlated span duration or error status exceeded the detection threshold.",
                        "recommendation": "Inspect the trace, downstream dependencies, saturation, and recent deployments.",
                        "services": [service_name],
                        "traceCount": 1,
                    }

                findings.append({"span": span_record, "incident": incident})

    await report_findings(findings)
    return Response(content=b"", media_type="application/x-protobuf", status_code=200)
