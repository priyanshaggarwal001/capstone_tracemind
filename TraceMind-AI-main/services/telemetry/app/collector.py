from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from . import config
from .db import SessionLocal
from .models import Span

TRACE_UPSERT = text("""
INSERT INTO traces (trace_id, start_time, end_time, duration_ms, span_count, error_count, services)
SELECT trace_id,
       min(start_time),
       max(end_time),
       EXTRACT(EPOCH FROM (max(end_time) - min(start_time))) * 1000,
       count(*),
       count(*) FILTER (WHERE status_code = 2 OR http_status_code >= 500),
       array_agg(DISTINCT service_name)
FROM spans
WHERE trace_id = ANY(:ids)
GROUP BY trace_id
ON CONFLICT (trace_id) DO UPDATE SET
    start_time = EXCLUDED.start_time,
    end_time = EXCLUDED.end_time,
    duration_ms = EXCLUDED.duration_ms,
    span_count = EXCLUDED.span_count,
    error_count = EXCLUDED.error_count,
    services = EXCLUDED.services
""")


async def store_spans(spans: list[dict]) -> int:
    if not spans:
        return 0
    async with SessionLocal() as session:
        async with session.begin():
            for i in range(0, len(spans), config.INSERT_CHUNK):
                chunk = spans[i:i + config.INSERT_CHUNK]
                await session.execute(pg_insert(Span).values(chunk).on_conflict_do_nothing())
            ids = sorted({s["trace_id"] for s in spans})
            await session.execute(TRACE_UPSERT, {"ids": ids})
    return len(spans)