import os

SERVICE_NAME = os.getenv("SERVICE_NAME", "security")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# Only parse SERVER-kind spans (they carry the caller's net.peer.ip).
ONLY_SERVER_SPANS = os.getenv("ONLY_SERVER_SPANS", "true").lower() == "true"

# Kafka settings, unused until Phase 5.
KAFKA_BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP", "kafka:9092")
THREAT_TOPIC = os.getenv("THREAT_TOPIC", "threat-events")

# ---- Phase 3: rule settings ----
WINDOW_SECONDS = int(os.getenv("WINDOW_SECONDS", "10"))
COOLDOWN_SECONDS = int(os.getenv("COOLDOWN_SECONDS", "60"))  # don't repeat same finding

PORT_SCAN_MIN_PORTS = int(os.getenv("PORT_SCAN_MIN_PORTS", "5"))
TRAFFIC_SPIKE_THRESHOLD = int(os.getenv("TRAFFIC_SPIKE_THRESHOLD", "200"))  # requests per window per IP
FAILURE_MIN_REQUESTS = int(os.getenv("FAILURE_MIN_REQUESTS", "20"))
FAILURE_RATE_THRESHOLD = float(os.getenv("FAILURE_RATE_THRESHOLD", "0.5"))

ALLOWED_PORTS = {int(p) for p in os.getenv("ALLOWED_PORTS", "8000").split(",")}
IGNORE_PEERS = {p for p in os.getenv("IGNORE_PEERS", "127.0.0.1").split(",") if p}
IGNORE_PATHS = {p for p in os.getenv("IGNORE_PATHS", "/health").split(",") if p}