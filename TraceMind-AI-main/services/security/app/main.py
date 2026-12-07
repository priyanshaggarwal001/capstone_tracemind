import gzip
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from . import config
from .analyzer import Analyzer
from .kafka_producer import ThreatPublisher
from .otlp_parser import parse_otlp

logging.basicConfig(
    level=config.LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("security")

analyzer = Analyzer()
publisher = ThreatPublisher()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await publisher.start()
    yield
    await publisher.stop()


app = FastAPI(title="TraceMind Security Service", lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "ok", "service": config.SERVICE_NAME}


@app.post("/v1/traces")
async def receive_traces(request: Request):
    body = await request.body()
    if request.headers.get("content-encoding", "").lower() == "gzip":
        body = gzip.decompress(body)

    try:
        spans = parse_otlp(body, only_server=config.ONLY_SERVER_SPANS)
    except Exception:
        log.exception("failed to parse OTLP payload")
        return Response(status_code=400)

    log.debug("received %d server spans", len(spans))

    for t in analyzer.analyze(spans):
        log.warning(
            "THREAT %s %s sev=%s svc=%s trace=%s %s",
            t.finding_id, t.threat_type, t.severity, t.service_name,
            t.trace_id[:8], t.evidence.get("description"),
        )
        await publisher.publish(t)

    return Response(content=b"", media_type="application/x-protobuf", status_code=200)