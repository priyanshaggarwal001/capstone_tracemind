# TraceMind Run and Test Guide

## Prerequisites

- macOS
- Python 3.13+
- Node.js 25+
- Docker Desktop
- Ollama

## Local Run

```bash
cd /Users/priyansh/Desktop/TraceMind-AI-main-2
source .venv/bin/activate
```

Start Ollama:

```bash
ollama serve
ollama pull llama3.2:latest
```

Start the gateway:

```bash
cd TraceMind-AI-main/services/gateway
PYTHONPATH=. /Users/priyansh/Desktop/TraceMind-AI-main-2/.venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 8020
```

Start the frontend in another terminal:

```bash
cd /Users/priyansh/Desktop/TraceMind-AI-main-2/tracemind-ai-frontend-master
npm install
npm run dev -- --port 5173
```

Open:

- Dashboard: `http://127.0.0.1:5173`
- Gateway health: `http://127.0.0.1:8020/api/health`
- Gateway API docs: `http://127.0.0.1:8020/docs`

## Docker Run

Start Docker Desktop first.

```bash
cd /Users/priyansh/Desktop/TraceMind-AI-main-2/TraceMind-AI-main
docker compose up -d --build
```

Open:

- Dashboard: `http://127.0.0.1:3000`
- Gateway: `http://127.0.0.1:8020`
- Security: `http://127.0.0.1:8010/health`
- Telemetry: `http://127.0.0.1:8011/health`
- Detection: `http://127.0.0.1:8012/health`

Stop all containers:

```bash
docker compose down
```

Remove stored container data:

```bash
docker compose down -v
```

## Automated Tests

```bash
cd /Users/priyansh/Desktop/TraceMind-AI-main-2
source .venv/bin/activate
.venv/bin/python -m pytest TraceMind-AI-main/tests/test_gateway.py TraceMind-AI-main/tests/detection/test_service.py -q
```

## Frontend Build Test

```bash
cd /Users/priyansh/Desktop/TraceMind-AI-main-2/tracemind-ai-frontend-master
npm run build
```

## Docker Configuration Test

```bash
cd /Users/priyansh/Desktop/TraceMind-AI-main-2/TraceMind-AI-main
docker compose config
```

## API Smoke Tests

Gateway health:

```bash
curl -fsS http://127.0.0.1:8020/api/health
```

Dashboard data:

```bash
curl -fsS http://127.0.0.1:8020/api/dashboard
```

Source status:

```bash
curl -fsS http://127.0.0.1:8020/api/system/sources
```

Create a span:

```bash
curl -fsS -X POST http://127.0.0.1:8020/api/telemetry/spans \
  -H 'Content-Type: application/json' \
  -d '{"traceId":"test-trace","service":"orders-api","operation":"POST /orders","durationMs":640,"status":"error"}'
```

Create an incident:

```bash
curl -fsS -X POST http://127.0.0.1:8020/api/incidents \
  -H 'Content-Type: application/json' \
  -d '{"id":"TM-TEST","title":"Test incident","severity":"HIGH","status":"OPEN","service":"orders-api","summary":"Created for validation","rootCause":"Testing","recommendation":"Resolve and verify"}'
```

Update an incident:

```bash
curl -fsS -X PATCH http://127.0.0.1:8020/api/incidents/TM-TEST/status \
  -H 'Content-Type: application/json' \
  -d '{"status":"RESOLVED"}'
```

Delete an incident:

```bash
curl -i -X DELETE http://127.0.0.1:8020/api/incidents/TM-TEST
```

## Ollama Test

```bash
curl -fsS http://127.0.0.1:11434/api/tags
```

Test TraceMind chat:

```bash
curl -fsS -X POST http://127.0.0.1:8020/api/chat \
  -H 'Content-Type: application/json' \
  -d '{"message":"Explain the root cause and recommend the next action","incidentId":"TM-2847"}'
```

A successful Ollama response includes:

```json
{"provider":"ollama","model":"llama3.2:latest"}
```

## Demo Flow

1. Open `http://127.0.0.1:5173`.
2. Review the overview metrics and live topology.
3. Open the incidents page.
4. Select `TM-2847`.
5. Review the summary, impact, root cause, and recommendation.
6. Change the incident status to `INVESTIGATING` or `RESOLVED`.
7. Open the TraceMind Assistant.
8. Ask about the root cause, impact, or remediation.
9. Open correlated traces.
10. Open threat detection.
