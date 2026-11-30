"""Create durable Agent Firewall state and nonce tables.

Revision ID: 20261130_01
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "20261130_01"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ola_firewall_state",
        sa.Column("namespace", sa.String(length=32), nullable=False),
        sa.Column("item_key", sa.String(length=256), nullable=False),
        sa.Column("value_json", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("namespace", "item_key", name="pk_ola_firewall_state"),
        sa.CheckConstraint("length(namespace) > 0", name="ck_ola_firewall_state_namespace_nonempty"),
        sa.CheckConstraint("length(item_key) > 0", name="ck_ola_firewall_state_key_nonempty"),
    )
    op.create_index("ix_ola_firewall_state_namespace", "ola_firewall_state", ["namespace"], unique=False)
    op.create_table(
        "ola_firewall_consumed_nonce",
        sa.Column("nonce", sa.String(length=36), nullable=False),
        sa.PrimaryKeyConstraint("nonce", name="pk_ola_firewall_consumed_nonce"),
        sa.CheckConstraint("length(nonce) = 36", name="ck_ola_firewall_nonce_uuid_length"),
    )


def downgrade() -> None:
    op.drop_table("ola_firewall_consumed_nonce")
    op.drop_index("ix_ola_firewall_state_namespace", table_name="ola_firewall_state")
    op.drop_table("ola_firewall_state")
