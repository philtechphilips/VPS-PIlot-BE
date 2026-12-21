"""server moves: everything a server runs, moved to another one; servers.public_ip

Revision ID: 3f6a2d8c5b17
Revises: 9b3e5c7d1a42
Create Date: 2026-12-21 12:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '3f6a2d8c5b17'
down_revision: str | Sequence[str] | None = '9b3e5c7d1a42'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("servers", sa.Column("public_ip", sa.String(length=45), nullable=True))
    op.create_table(
        "server_moves",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("source_server_id", sa.String(length=32), nullable=False),
        sa.Column("target_server_id", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("step", sa.String(length=16), nullable=False),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.Column("created_by", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.TIMESTAMP(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("switched_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("finished_at", sa.TIMESTAMP(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["source_server_id"], ["servers.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["target_server_id"], ["servers.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "server_moves_source_server_id_idx", "server_moves", ["source_server_id"]
    )
    op.create_index(
        "server_moves_target_server_id_idx", "server_moves", ["target_server_id"]
    )


def downgrade() -> None:
    op.drop_index("server_moves_target_server_id_idx", table_name="server_moves")
    op.drop_index("server_moves_source_server_id_idx", table_name="server_moves")
    op.drop_table("server_moves")
    op.drop_column("servers", "public_ip")
