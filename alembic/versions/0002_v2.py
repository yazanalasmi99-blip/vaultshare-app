"""v2 tables"""
from alembic import op

revision = "0002_v2"
down_revision = "0001_initial_schema"


def upgrade():
    op.execute("CREATE TABLE accounts (id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL)")
    op.execute("""CREATE TABLE secret_notes (id SERIAL PRIMARY KEY, owner_id INT NOT NULL REFERENCES accounts(id),
        token_hash TEXT UNIQUE NOT NULL, ciphertext TEXT NOT NULL, wrapped_key TEXT NOT NULL, key_id TEXT NOT NULL,
        passphrase_hash TEXT, failed_attempts INT NOT NULL DEFAULT 0, expires_at TIMESTAMPTZ NOT NULL,
        consumed_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ)""")
    op.execute("""CREATE TABLE audit_log (id SERIAL PRIMARY KEY, event TEXT NOT NULL, note_id INT REFERENCES secret_notes(id),
        actor_id INT REFERENCES accounts(id), created_at TIMESTAMPTZ NOT NULL DEFAULT now())""")


def downgrade():
    op.execute("DROP TABLE audit_log, secret_notes, accounts")
