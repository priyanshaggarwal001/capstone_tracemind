import os

SERVICE_NAME = os.getenv("SERVICE_NAME", "telemetry")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+asyncpg://tracemind:tracemind@postgres:5432/tracemind",
)

IGNORE_PATHS = {p for p in os.getenv("IGNORE_PATHS", "/health").split(",") if p}
INSERT_CHUNK = int(os.getenv("INSERT_CHUNK", "500"))