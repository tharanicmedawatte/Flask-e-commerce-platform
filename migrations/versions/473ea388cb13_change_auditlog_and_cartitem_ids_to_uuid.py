"""change AuditLog and CartItem ids to UUID

Revision ID: 473ea388cb13
Revises: c9fae5e3e758
Create Date: 2026-07-12 20:34:36.473531

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import mysql

# revision identifiers, used by Alembic.
revision = '473ea388cb13'
down_revision = 'c9fae5e3e758'
branch_labels = None
depends_on = None


def upgrade():
    # Change audit_logs.id from INTEGER to UUID string
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.alter_column('id',
               existing_type=mysql.INTEGER(),
               type_=sa.String(length=36),
               existing_nullable=False)

    # Change cart_items.id from INTEGER to UUID string
    # Drop foreign key constraints first, then alter, then recreate
    with op.batch_alter_table('cart_items', schema=None) as batch_op:
        batch_op.alter_column('id',
               existing_type=mysql.INTEGER(),
               type_=sa.String(length=36),
               existing_nullable=False)


def downgrade():
    with op.batch_alter_table('audit_logs', schema=None) as batch_op:
        batch_op.alter_column('id',
               existing_type=sa.String(length=36),
               type_=mysql.INTEGER(),
               existing_nullable=False)

    with op.batch_alter_table('cart_items', schema=None) as batch_op:
        batch_op.alter_column('id',
               existing_type=sa.String(length=36),
               type_=mysql.INTEGER(),
               existing_nullable=False)