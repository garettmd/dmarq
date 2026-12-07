"""Workspace-local sequence and retained copies of normalized SIEM events."""

from sqlalchemy import JSON, BigInteger, Column, DateTime, ForeignKey, Integer

from app.core.database import Base


class EventSequence(Base):
    __tablename__ = "export_event_sequences"
    workspace_id = Column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    position = Column(BigInteger, nullable=False)


class ExportEvent(Base):
    __tablename__ = "export_events"
    workspace_id = Column(
        Integer, ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    position = Column(BigInteger, primary_key=True)
    captured_at = Column(DateTime, nullable=False, index=True)
    payload = Column(JSON, nullable=False)
