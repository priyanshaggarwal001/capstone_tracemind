import gzip
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from . import config
from .collector import store_spans
from .db import init_db
from .parser import parse_otlp

logging.basicConfig(
    level=config.LOG_LEVEL,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("telemetry")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(title="TraceMind Telemetry Service", lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "ok", "service": config.SERVICE_NAME}


@app.post("/v1/traces")
async def receive_traces(request: Request):
    body = await request.body()
    if request.headers.get("content-encoding", "").lower() == "gzip":
        body = gzip.decompress(body)

    try:
        spans = parse_otlp(body)
    except Exception:
        log.exception("failed to parse OTLP payload")
        return Response(status_code=400)

    try:
        n = await store_spans(spans)
    except Exception:
        log.exception("failed to store spans")
        return Response(status_code=503)  # collector retries on 503

    log.info("stored %d spans", n)
    return Response(content=b"", media_type="application/x-protobuf", status_code=200)