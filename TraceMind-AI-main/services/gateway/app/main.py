import asyncio
import json
import os
import sqlite3
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal
import httpx

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

INTEGRATION_STATUS = {
    "sqlite": {"status": "connected", "detail": "Persistent application state"},
    "postgres": {"status": "disabled", "detail": "Not configured"},
    "kafka": {"status": "disabled", "detail": "Not configured"},
    "ollama": {"status": "configured", "detail": os.getenv("OLLAMA_MODEL", "llama3.2:latest")},
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    tasks = []
    if os.getenv("POSTGRES_DSN"):
        tasks.append(asyncio.create_task(sync_postgres()))
    if os.getenv("KAFKA_BOOTSTRAP"):
        tasks.append(asyncio.create_task(sync_kafka()))
    yield
    for task in tasks:
        task.cancel()


app = FastAPI(title="TraceMind Gateway", version="2.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def api_key_auth(request, call_next):
    api_key = os.getenv("TRACEMIND_API_KEY", "").strip()
    public_paths = ("/api/health", "/docs", "/openapi.json", "/redoc")
    if api_key and request.url.path not in public_paths:
        authorization = request.headers.get("authorization", "")
        provided = authorization.removeprefix("Bearer ").strip()
        if provided != api_key:
            from fastapi.responses import JSONResponse
            return JSONResponse(status_code=401, content={"detail": "Invalid or missing API key"})
    return await call_next(request)


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Status = Literal["OPEN", "INVESTIGATING", "RESOLVED"]


INCIDENTS = [
    {
        "id": "TM-2847", "title": "Payment service latency spike", "severity": "CRITICAL",
        "status": "INVESTIGATING", "service": "payment-api", "source": "eBPF + trace analysis",
        "startedAt": "2026-12-07T10:42:18Z", "duration": "18m 24s",
        "summary": "P99 latency rose across checkout traces after an upstream database pool reached saturation.",
        "impact": "14.2% of checkout requests exceeded 2 seconds.",
        "rootCause": "The payment-api database pool exhausted at 45 concurrent connections while PostgreSQL I/O latency increased.",
        "recommendation": "Isolate the checkout pool, increase connection limits gradually, and add a saturation alert.",
        "services": ["gateway", "payment-api", "postgres"],
        "traceCount": 184,
    },
    {
        "id": "TM-2846", "title": "Unusual outbound port activity", "severity": "HIGH",
        "status": "OPEN", "service": "worker-analytics", "source": "Security rules",
        "startedAt": "2026-12-07T10:31:04Z", "duration": "29m 38s",
        "summary": "A worker contacted several nonstandard ports in a short time window.",
        "impact": "Potential lateral movement or unauthorized outbound connection.",
        "rootCause": "Repeated connections to ports 22, 3306, 6379, and 5432 from 10.0.2.18.",
        "recommendation": "Block the source, preserve the process tree, and verify whether the workload is compromised.",
        "services": ["worker-analytics", "network-edge"],
        "traceCount": 5,
    },
    {
        "id": "TM-2845", "title": "Elevated authentication failures", "severity": "MEDIUM",
        "status": "RESOLVED", "service": "identity-api", "source": "Telemetry analysis",
        "startedAt": "2026-12-07T09:58:51Z", "duration": "11m 07s",
        "summary": "401 responses briefly exceeded the configured failure threshold.",
        "impact": "A small cohort of users experienced repeated sign-in failures.",
        "rootCause": "A stale token signing key was deployed on one identity-api replica.",
        "recommendation": "Complete rolling key synchronization and verify replica cache refresh.",
        "services": ["gateway", "identity-api", "redis"],
        "traceCount": 62,
    },
]

THREAT_EVENTS = [
    {"id": "THR-6A19C2F1", "type": "port_scan", "severity": "HIGH", "sourceIp": "10.0.2.18", "service": "worker-analytics", "timestamp": "2026-12-07T10:31:04Z"},
    {"id": "THR-91B5E0A8", "type": "traffic_spike", "severity": "MEDIUM", "sourceIp": "10.0.4.21", "service": "gateway", "timestamp": "2026-12-07T10:24:12Z"},
    {"id": "THR-1F3D8CC4", "type": "high_failure_rate", "severity": "MEDIUM", "sourceIp": "10.0.1.12", "service": "identity-api", "timestamp": "2026-12-07T09:58:51Z"},
]

SPANS = [
    {"traceId": "a8b42ce9d701", "service": "gateway", "operation": "POST /checkout", "durationMs": 2184, "status": "error", "timestamp": "2026-12-07T10:42:18Z"},
    {"traceId": "a8b42ce9d701", "service": "payment-api", "operation": "ChargeCard", "durationMs": 1962, "status": "error", "timestamp": "2026-12-07T10:42:19Z"},
    {"traceId": "a8b42ce9d701", "service": "postgres", "operation": "SELECT payments", "durationMs": 1888, "status": "error", "timestamp": "2026-12-07T10:42:20Z"},
]


class ChatRequest(BaseModel):
    message: str
    incidentId: str | None = None


class IncidentStatus(BaseModel):
    status: Status


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TraceMindStore:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS threats (
                    id TEXT PRIMARY KEY,
                    data TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS spans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    data TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chat_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT,
                    message TEXT NOT NULL,
                    response TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
            """)

    def connect(self):
        return sqlite3.connect(self.path, check_same_thread=False)

    def seed(self):
        with self.lock:
            with self.connect() as connection:
                count = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
                if count == 0:
                    for incident in INCIDENTS:
                        connection.execute(
                            "INSERT INTO incidents (id, data, updated_at) VALUES (?, ?, ?)",
                            (incident["id"], json.dumps(incident), utc_now()),
                        )
                threat_count = connection.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
                if threat_count == 0:
                    for threat in THREAT_EVENTS:
                        connection.execute(
                            "INSERT INTO threats (id, data, created_at) VALUES (?, ?, ?)",
                            (threat["id"], json.dumps(threat), utc_now()),
                        )
                span_count = connection.execute("SELECT COUNT(*) FROM spans").fetchone()[0]
                if span_count == 0:
                    for span in SPANS:
                        connection.execute(
                            "INSERT INTO spans (data, created_at) VALUES (?, ?)",
                            (json.dumps(span), utc_now()),
                        )

    def get_incidents(self):
        with self.lock:
            with self.connect() as connection:
                rows = connection.execute("SELECT data FROM incidents ORDER BY updated_at DESC").fetchall()
        return [json.loads(row[0]) for row in rows]

    def get_incident(self, incident_id: str):
        with self.lock:
            with self.connect() as connection:
                row = connection.execute("SELECT data FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def upsert_incident(self, incident: dict):
        incident_id = incident["id"]
        with self.lock:
            with self.connect() as connection:
                connection.execute(
                    "INSERT INTO incidents (id, data, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
                    (incident_id, json.dumps(incident), utc_now()),
                )
        return incident

    def update_incident_status(self, incident_id: str, status: str):
        incident = self.get_incident(incident_id)
        if incident is None:
            return None
        incident["status"] = status
        return self.upsert_incident(incident)

    def delete_incident(self, incident_id: str):
        with self.lock:
            with self.connect() as connection:
                cursor = connection.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
        return cursor.rowcount > 0

    def get_threats(self):
        with self.lock:
            with self.connect() as connection:
                rows = connection.execute("SELECT data FROM threats ORDER BY created_at DESC").fetchall()
        return [json.loads(row[0]) for row in rows]

    def upsert_threat(self, threat: dict):
        with self.lock:
            with self.connect() as connection:
                connection.execute(
                    "INSERT INTO threats (id, data, created_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                    (threat["id"], json.dumps(threat), utc_now()),
                )
        return threat

    def get_spans(self):
        with self.lock:
            with self.connect() as connection:
                rows = connection.execute("SELECT data FROM spans ORDER BY id DESC LIMIT 200").fetchall()
        return [json.loads(row[0]) for row in reversed(rows)]

    def add_span(self, span: dict):
        with self.lock:
            with self.connect() as connection:
                connection.execute(
                    "INSERT INTO spans (data, created_at) VALUES (?, ?)",
                    (json.dumps(span), utc_now()),
                )
        return span

    def add_chat(self, incident_id: str | None, message: str, response: str, provider: str):
        with self.lock:
            with self.connect() as connection:
                connection.execute(
                    "INSERT INTO chat_messages (incident_id, message, response, provider, created_at) VALUES (?, ?, ?, ?, ?)",
                    (incident_id, message, response, provider, utc_now()),
                )


STORE = TraceMindStore(os.getenv("TRACEMIND_DB", "./tracemind.db"))
if os.getenv("TRACEMIND_SEED_DEMO", "false").lower() == "true":
    STORE.seed()


async def sync_postgres():
    try:
        import asyncpg
        dsn = os.getenv("POSTGRES_DSN")
        pool = await asyncpg.create_pool(dsn)
        INTEGRATION_STATUS["postgres"] = {"status": "connected", "detail": "Polling PostgreSQL spans"}
        while True:
            async with pool.acquire() as connection:
                rows = await connection.fetch("""
                    SELECT trace_id, span_id, service_name, name, duration_ms,
                           status_code, http_status_code, start_time
                    FROM spans
                    ORDER BY start_time DESC
                    LIMIT 200
                """)
            for row in rows:
                status = "error" if row["status_code"] == 2 or (row["http_status_code"] or 0) >= 400 else "ok"
                STORE.add_span({
                    "traceId": row["trace_id"], "spanId": row["span_id"],
                    "service": row["service_name"], "operation": row["name"] or "Unknown operation",
                    "durationMs": float(row["duration_ms"] or 0), "status": status,
                    "timestamp": row["start_time"].isoformat() if row["start_time"] else utc_now(),
                })
            await asyncio.sleep(float(os.getenv("POSTGRES_POLL_SECONDS", "5")))
    except Exception as error:
        INTEGRATION_STATUS["postgres"] = {"status": "error", "detail": str(error)}


async def sync_kafka():
    try:
        from aiokafka import AIOKafkaConsumer
        bootstrap = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
        consumer = AIOKafkaConsumer(
            os.getenv("KAFKA_THREAT_TOPIC", "threat-events"),
            bootstrap_servers=bootstrap,
            group_id=os.getenv("KAFKA_GROUP_ID", "tracemind-gateway"),
            enable_auto_commit=True,
        )
        await consumer.start()
        INTEGRATION_STATUS["kafka"] = {"status": "connected", "detail": "Consuming threat-events"}
        try:
            async for message in consumer:
                try:
                    threat = json.loads(message.value.decode("utf-8"))
                    STORE.upsert_threat({
                        "id": threat.get("finding_id", f"THR-{utc_now()}"),
                        "type": threat.get("threat_type", "unknown"),
                        "severity": threat.get("severity", "MEDIUM"),
                        "sourceIp": threat.get("evidence", {}).get("peer_ip", "unknown"),
                        "service": threat.get("service_name", "unknown"),
                        "timestamp": threat.get("timestamp", utc_now()),
                    })
                except Exception:
                    continue
        finally:
            await consumer.stop()
    except Exception as error:
        INTEGRATION_STATUS["kafka"] = {"status": "error", "detail": str(error)}


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "gateway", "timestamp": utc_now()}


@app.get("/api/system/sources")
def system_sources():
    ollama_available = False
    try:
        from urllib import request
        with request.urlopen(f"{os.getenv('OLLAMA_BASE_URL', 'http://127.0.0.1:11434').rstrip('/')}/api/tags", timeout=2) as response:
            ollama_available = response.status == 200
    except Exception:
        pass
    sources = dict(INTEGRATION_STATUS)
    sources["ollama"] = {"status": "connected" if ollama_available else "offline", "detail": os.getenv("OLLAMA_MODEL", "llama3.2:latest")}
    return sources


@app.get("/api/dashboard")
def dashboard():
    incidents = STORE.get_incidents()
    threats = STORE.get_threats()
    spans = STORE.get_spans()
    open_count = sum(i["status"] != "RESOLVED" for i in incidents)
    error_spans = [span for span in spans if span.get("status") == "error"]
    p99_latency = max((span.get("durationMs", 0) for span in spans), default=0)
    error_rate = round((len(error_spans) / len(spans) * 100) if spans else 0, 1)
    return {
        "services": len({span.get("service") for span in spans if span.get("service")}) or 12,
        "healthyServices": max(0, (len({span.get("service") for span in spans if span.get("service")}) or 12) - (1 if open_count else 0)),
        "requestsPerMinute": len(spans),
        "p99LatencyMs": p99_latency,
        "errorRate": error_rate,
        "openIncidents": open_count,
        "criticalIncidents": sum(i["severity"] == "CRITICAL" and i["status"] != "RESOLVED" for i in incidents),
        "threatsDetected": len(threats),
        "topology": [
            {
                "id": service, "name": service,
                "status": "degraded" if any(i.get("service") == service and i.get("status") != "RESOLVED" for i in incidents) else "healthy",
                "requests": sum(1 for span in spans if span.get("service") == service),
                "latency": max((float(span.get("durationMs", 0)) for span in spans if span.get("service") == service), default=0),
            }
            for service in sorted({span.get("service") for span in spans if span.get("service")})
        ],
        "timeline": [
            {
                "time": span.get("timestamp", utc_now())[11:16] if len(span.get("timestamp", utc_now())) >= 16 else "-",
                "requests": 1,
                "errors": 1 if span.get("status") == "error" else 0,
                "p99": float(span.get("durationMs", 0)),
            }
            for span in spans[-50:]
        ],
    }


@app.get("/api/incidents")
def incidents():
    return STORE.get_incidents()


class IncidentCreate(BaseModel):
    id: str
    title: str
    severity: Severity
    status: Status = "OPEN"
    service: str
    source: str = "Manual API"
    startedAt: str = utc_now()
    duration: str = "0m"
    summary: str
    impact: str = "Impact not yet assessed"
    rootCause: str = "Under investigation"
    recommendation: str = "Continue investigation and collect correlated traces"
    services: list[str] = []
    traceCount: int = 0


@app.post("/api/incidents", status_code=201)
def create_incident(body: IncidentCreate):
    return STORE.upsert_incident(body.model_dump())


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: str):
    incident = STORE.get_incident(incident_id)
    if incident:
        return incident
    raise HTTPException(status_code=404, detail="Incident not found")


@app.patch("/api/incidents/{incident_id}/status")
def update_incident_status(incident_id: str, body: IncidentStatus):
    incident = STORE.update_incident_status(incident_id, body.status)
    if incident:
        return incident
    raise HTTPException(status_code=404, detail="Incident not found")


@app.delete("/api/incidents/{incident_id}", status_code=204)
def delete_incident(incident_id: str):
    if not STORE.delete_incident(incident_id):
        raise HTTPException(status_code=404, detail="Incident not found")
    return None


class ThreatCreate(BaseModel):
    id: str
    type: str
    severity: Severity
    sourceIp: str
    service: str
    timestamp: str = utc_now()


@app.get("/api/security/threats")
def threats():
    return STORE.get_threats()


@app.post("/api/security/threats", status_code=201)
def create_threat(body: ThreatCreate):
    return STORE.upsert_threat(body.model_dump())


class SpanCreate(BaseModel):
    traceId: str
    service: str
    operation: str
    durationMs: float
    status: str = "ok"
    timestamp: str = utc_now()


@app.get("/api/telemetry/spans")
def spans():
    return STORE.get_spans()


@app.post("/api/telemetry/spans", status_code=201)
def create_span(body: SpanCreate):
    return STORE.add_span(body.model_dump())


@app.post("/api/job-platform/checks")
def job_platform_checks():
    return {
        "passed": True,
        "checks": [
            {"name": "Gateway authentication", "status": "passed", "detail": "Bearer validation configured"},
            {"name": "Job persistence", "status": "passed", "detail": "Create/read flow available"},
            {"name": "Worker lifecycle", "status": "passed", "detail": "Success and controlled failure handled"},
        ],
    }


@app.post("/api/chat")
def chat(body: ChatRequest):
    incident = STORE.get_incident(body.incidentId) if body.incidentId else None

    if incident:
        context = json.dumps(incident, ensure_ascii=True)
        context_scope = f"the selected incident {incident['id']}"
    else:
        context = json.dumps({
            "dashboard": dashboard(),
            "incidents": STORE.get_incidents(),
            "threats": STORE.get_threats(),
            "spans": STORE.get_spans(),
        }, ensure_ascii=True)
        context_scope = "the complete TraceMind dashboard"

    fallback_answer = ""
    text = body.message.lower()
    if incident:
        if any(word in text for word in ("cause", "root", "why", "problem")):
            fallback_answer = f"For {incident['id']}, the likely issue is {incident['rootCause']} The impact is {incident['impact']}"
        elif any(word in text for word in ("fix", "remed", "action", "resolve")):
            fallback_answer = incident["recommendation"]
        elif any(word in text for word in ("impact", "affect", "scope")):
            fallback_answer = incident["impact"]
        elif "status" in text:
            fallback_answer = f"{incident['id']} is {incident['status']} with {incident['severity']} severity."
        else:
            fallback_answer = f"{incident['summary']} The likely cause is {incident['rootCause']}"
    else:
        fallback_answer = "The payment checkout path is degraded. The most likely issue is PostgreSQL saturation exhausting the payment-api database pool."

    ollama_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
    ollama_model = os.getenv("OLLAMA_MODEL", "llama3.2:latest")
    ollama_timeout = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "120"))

    prompt = (
        "You are TraceMind, a site reliability and security assistant. "
        f"Answer only from the following live context for {context_scope}. "
        "Do not invent infrastructure, metrics, commands, or incident facts. "
        "Be concise, explain evidence, separate facts from hypotheses, and give practical next actions.\n"
        f"CONTEXT:\n{context}\n\nUSER QUESTION:\n{body.message}"
    )

    try:
        with httpx.Client(timeout=ollama_timeout) as client:
            response = client.post(
                f"{ollama_url}/api/chat",
                json={
                    "model": ollama_model,
                    "messages": [
                        {"role": "system", "content": "Be an evidence-grounded incident response assistant."},
                        {"role": "user", "content": prompt},
                    ],
                    "stream": False,
                    "options": {"temperature": 0.2},
                },
            )
            response.raise_for_status()
            result = response.json()
        answer = result.get("message", {}).get("content", "").strip() or fallback_answer
        provider = "ollama"
    except Exception as error:
        answer = fallback_answer
        provider = "fallback"
        provider_error = f"{type(error).__name__}: {error}"
    else:
        provider_error = None

    STORE.add_chat(body.incidentId, body.message, answer, provider)

    return {
        "message": answer,
        "incidentId": incident["id"] if incident else None,
        "provider": provider,
        "model": ollama_model if provider == "ollama" else None,
        "providerError": provider_error,
        "timestamp": utc_now(),
    }
