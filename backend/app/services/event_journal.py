"""Commit-ordered, workspace-scoped replay on SQLite and PostgreSQL."""

import base64
import binascii
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.export_event import EventSequence, ExportEvent


def append(db: Session, workspace_id: int, payload: dict) -> None:
    # Unlike an identity column, concurrent writers cannot reserve a position
    # and then commit out of order. The row lock is held until outer commit.
    position = db.execute(
        text("""
        INSERT INTO export_event_sequences (workspace_id, position) VALUES (:ws, 1)
        ON CONFLICT (workspace_id) DO UPDATE SET position = export_event_sequences.position + 1
        RETURNING position
    """),
        {"ws": workspace_id},
    ).scalar_one()
    db.add(
        ExportEvent(
            workspace_id=workspace_id,
            position=position,
            captured_at=datetime.utcnow(),
            payload=payload,
        )
    )


def _cutoff():
    return datetime.utcnow() - timedelta(days=get_settings().DMARQ_EVENT_RETENTION_DAYS)


def purge(db: Session) -> None:
    db.execute(delete(ExportEvent).where(ExportEvent.captured_at < _cutoff()))
    db.commit()


def _cursor(workspace_id: int, position: int) -> str:
    data = f"1/{workspace_id}/{position}".encode()
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _position(cursor: str, workspace_id: int) -> int:
    # This is a bookmark, never an authorization credential. The caller's
    # authenticated workspace constrains every query, including expired cursors.
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        position = int(raw.split(b"/")[2])
        if position >= 0 and cursor == _cursor(workspace_id, position):
            return position
    except (ValueError, IndexError, binascii.Error):
        pass
    raise HTTPException(400, "Invalid event cursor")


def read_page(db: Session, workspace_id: int, cursor: str | None = None, limit: int = 100) -> dict:
    if not get_settings().DMARQ_EVENT_FEED_ENABLED:
        raise HTTPException(404, "Event replay is disabled")
    position = _position(cursor, workspace_id) if cursor else None
    head = (
        db.scalar(select(EventSequence.position).where(EventSequence.workspace_id == workspace_id))
        or 0
    )
    if position is not None and position > head:
        raise HTTPException(400, "Event cursor is ahead of this workspace")
    retained = select(ExportEvent).where(
        ExportEvent.workspace_id == workspace_id,
        ExportEvent.position <= head,
        ExportEvent.captured_at >= _cutoff(),
    )
    query = retained.order_by(ExportEvent.position)
    if position is not None:
        query = query.where(ExportEvent.position > position)
    rows = db.scalars(query.limit(limit)).all()
    if position is not None and position < head and (not rows or rows[0].position != position + 1):
        # Jump to the first surviving position after this gap.
        restart = rows[0].position - 1 if rows else head
        raise HTTPException(
            410,
            {
                "message": "Event cursor expired",
                "restart_cursor": _cursor(workspace_id, restart),
            },
        )
    # A deployment clock adjustment can put an expired row between two live
    # rows. Return the intact prefix so the next poll sees the gap as a 410.
    for index, row in enumerate(rows):
        if row.position != rows[0].position + index:
            rows = rows[:index]
            break
    next_position = rows[-1].position if rows else head
    return {
        "events": [row.payload for row in rows],
        "next_cursor": _cursor(workspace_id, next_position),
    }
