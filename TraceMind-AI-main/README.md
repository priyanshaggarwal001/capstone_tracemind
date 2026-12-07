# TraceMind AI

TraceMind is a distributed systems observability platform for correlating telemetry, detecting security anomalies, explaining incidents, and guiding remediation.

## Demo stack

The gateway provides a complete supervisor-ready dashboard API. The existing telemetry, security, Kafka, PostgreSQL, and OpenTelemetry collector services remain available for infrastructure and ingestion workloads.

## Start

```bash
docker compose up -d --build
```

Open `http://localhost:3000` for the dashboard.

## Services

- Dashboard: `http://localhost:3000`
- Gateway API: `http://localhost:8020/api/health`
- Gateway documentation: `http://localhost:8020/docs`
- Security service: `http://localhost:8010/health`
- Telemetry service: `http://localhost:8011/health`
- OpenTelemetry collector: `localhost:4317`

## API

- `GET /api/dashboard`
- `GET /api/incidents`
- `GET /api/incidents/{id}`
- `PATCH /api/incidents/{id}/status`
- `GET /api/security/threats`
- `GET /api/telemetry/spans`
- `POST /api/chat`
