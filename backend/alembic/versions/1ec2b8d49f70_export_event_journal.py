"""Add workspace event replay and commit-ordered sequence allocation."""

import sqlalchemy as sa
from alembic import op

revision = "1ec2b8d49f70"
down_revision = "fd3e4f5a6b7c"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "export_event_sequences",
        sa.Column(
            "workspace_id",
            sa.Integer,
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("position", sa.BigInteger, nullable=False),
    )
    op.create_table(
        "export_events",
        sa.Column(
            "workspace_id",
            sa.Integer,
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("position", sa.BigInteger, primary_key=True),
        sa.Column("captured_at", sa.DateTime, nullable=False),
        sa.Column("payload", sa.JSON, nullable=False),
    )
    op.create_index("ix_export_events_captured_at", "export_events", ["captured_at"])


def downgrade():
    op.drop_table("export_events")
    op.drop_table("export_event_sequences")
