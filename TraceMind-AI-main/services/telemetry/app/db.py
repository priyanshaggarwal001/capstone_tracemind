import asyncio
import logging

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from . import config
from .models import Base

log = logging.getLogger("telemetry.db")

engine = create_async_engine(config.DATABASE_URL, pool_pre_ping=True)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


async def init_db(attempts: int = 20, delay: float = 3.0):
    for i in range(1, attempts + 1):
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            log.info("database ready, tables created")
            return
        except Exception as e:
            log.warning("database not ready (%d/%d): %s", i, attempts, e)
            await asyncio.sleep(delay)
    raise RuntimeError("could not connect to database")