from datetime import datetime
from typing import Any, Optional

from sqlalchemy import DateTime, Float, Index, Integer, String
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Span(Base):
    __tablename__ = "spans"

    trace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    span_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    parent_span_id: Mapped[Optional[str]] = mapped_column(String(16))
    service_name: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(512))
    kind: Mapped[int] = mapped_column(Integer)          # 1 internal, 2 server, 3 client
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[float] = mapped_column(Float)
    status_code: Mapped[int] = mapped_column(Integer)   # OTel: 0 unset, 1 ok, 2 error
    http_method: Mapped[Optional[str]] = mapped_column(String(16))
    http_status_code: Mapped[Optional[int]] = mapped_column(Integer)
    http_target: Mapped[Optional[str]] = mapped_column(String(1024))
    http_route: Mapped[Optional[str]] = mapped_column(String(512))
    peer_ip: Mapped[Optional[str]] = mapped_column(String(64))
    peer_port: Mapped[Optional[int]] = mapped_column(Integer)
    host_port: Mapped[Optional[int]] = mapped_column(Integer)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB)

    __table_args__ = (
        Index("ix_spans_service_time", "service_name", "start_time"),
    )


class Trace(Base):
    __tablename__ = "traces"

    trace_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    start_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    end_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[float] = mapped_column(Float)
    span_count: Mapped[int] = mapped_column(Integer)
    error_count: Mapped[int] = mapped_column(Integer)
    services: Mapped[list[str]] = mapped_column(ARRAY(String))