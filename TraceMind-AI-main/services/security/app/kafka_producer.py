import asyncio
import logging
from typing import Optional

from aiokafka import AIOKafkaProducer

from . import config
from .models import ThreatEvent

log = logging.getLogger("security.kafka")


class ThreatPublisher:
    def __init__(self):
        self.producer: Optional[AIOKafkaProducer] = None

    async def start(self, attempts: int = 15, delay: float = 3.0):
        for i in range(1, attempts + 1):
            try:
                p = AIOKafkaProducer(bootstrap_servers=config.KAFKA_BOOTSTRAP)
                await p.start()
                self.producer = p
                log.info("kafka producer connected to %s", config.KAFKA_BOOTSTRAP)
                return
            except Exception as e:
                log.warning("kafka not ready (%d/%d): %s", i, attempts, e)
                await asyncio.sleep(delay)
        log.error("could not connect to kafka; threats will be dropped until restart")

    async def stop(self):
        if self.producer:
            await self.producer.stop()

    async def publish(self, threat: ThreatEvent):
        if self.producer is None:
            log.error("kafka unavailable, dropped %s", threat.finding_id)
            return
        try:
            await self.producer.send_and_wait(
                config.THREAT_TOPIC,
                key=threat.trace_id.encode(),
                value=threat.model_dump_json().encode(),
            )
            log.info("published %s to %s", threat.finding_id, config.THREAT_TOPIC)
        except Exception:
            log.exception("failed to publish %s", threat.finding_id)