"""Feedback without an account: nullable reporter, the disputed score and a report count.

Revision ID: 0002_public_feedback
Revises: 0001_baseline
"""
import sqlalchemy as sa

from alembic import op

revision = '0002_public_feedback'
down_revision = '0001_baseline'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A pre-Alembic database built from the current models is stamped as the baseline with these already there.
    present = {c['name'] for c in sa.inspect(op.get_bind()).get_columns('analysis_feedback')}
    with op.batch_alter_table('analysis_feedback') as batch:
        batch.alter_column('user_id', existing_type=sa.Integer(), nullable=True)
        if 'risk' not in present:
            batch.add_column(sa.Column('risk', sa.Integer(), nullable=True))
        if 'votes' not in present:
            batch.add_column(sa.Column('votes', sa.Integer(), nullable=False, server_default='1'))


def downgrade() -> None:
    op.execute('DELETE FROM analysis_feedback WHERE user_id IS NULL')
    with op.batch_alter_table('analysis_feedback') as batch:
        batch.drop_column('votes')
        batch.drop_column('risk')
        batch.alter_column('user_id', existing_type=sa.Integer(), nullable=False)
