"""add audit immutability triggers

Revision ID: c7a1f3b92e10
Revises: 883d0de16beb
Create Date: 2026-12-10 19:08:00.000000

"""
from alembic import op

# revision identifiers, used by Alembic.
revision = 'c7a1f3b92e10'
down_revision = '883d0de16beb'
branch_labels = None
depends_on = None


def upgrade():
    dialect = op.get_bind().dialect.name
    if dialect == 'sqlite':
        op.execute(
            "CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_logs "
            "BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"
        )
        op.execute(
            "CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_logs "
            "BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END"
        )
    elif dialect == 'postgresql':
        op.execute(
            "CREATE OR REPLACE FUNCTION trustvault_reject_audit_mutation() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'audit log is append-only'; END; $$ LANGUAGE plpgsql"
        )
        op.execute("DROP TRIGGER IF EXISTS audit_no_mutation ON audit_logs")
        op.execute(
            "CREATE TRIGGER audit_no_mutation BEFORE UPDATE OR DELETE ON audit_logs "
            "FOR EACH ROW EXECUTE FUNCTION trustvault_reject_audit_mutation()"
        )


def downgrade():
    dialect = op.get_bind().dialect.name
    if dialect == 'sqlite':
        op.execute("DROP TRIGGER IF EXISTS audit_no_update")
        op.execute("DROP TRIGGER IF EXISTS audit_no_delete")
    elif dialect == 'postgresql':
        op.execute("DROP TRIGGER IF EXISTS audit_no_mutation ON audit_logs")
        op.execute("DROP FUNCTION IF EXISTS trustvault_reject_audit_mutation()")
