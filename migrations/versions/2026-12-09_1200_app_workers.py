"""workers: long-running processes beside Docker apps

Revision ID: 9b3e5c7d1a42
Revises: 4c8e1a6d9f20
Create Date: 2026-12-09 12:00:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = '9b3e5c7d1a42'
down_revision: str | Sequence[str] | None = '4c8e1a6d9f20'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("applications", sa.Column("workers", sa.JSON(), nullable=True))
    op.execute("UPDATE applications SET workers = '[]'")
    with op.batch_alter_table("applications") as batch:
        batch.alter_column("workers", existing_type=sa.JSON(), nullable=False)


def downgrade() -> None:
    op.drop_column("applications", "workers")
