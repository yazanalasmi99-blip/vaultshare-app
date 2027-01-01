from contextlib import asynccontextmanager
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import psycopg

DATABASE_URL = os.getenv("DATABASE_URL")
raw_key = os.getenv("MASTER_KEY")
if not raw_key:
    raw_key = Fernet.generate_key().decode()
fernet = Fernet(raw_key.encode())


def get_conn():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL)


@asynccontextmanager
async def lifespan(app: FastAPI):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS notes (
                    token_hash TEXT PRIMARY KEY,
                    ciphertext TEXT NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    consumed BOOLEAN NOT NULL DEFAULT FALSE
                )
                """
            )
        conn.commit()
    yield


app = FastAPI(title="VaultShare MVP", lifespan=lifespan)


class CreateNoteRequest(BaseModel):
    secret: str = Field(..., min_length=1, max_length=5000)
    expires_in_minutes: int = Field(default=60, ge=1, le=10080)


@app.get("/health")
def health():
    return {"status": "ok", "service": "vaultshare-mvp"}


@app.post("/api/notes")
def create_note(payload: CreateNoteRequest):
    token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    ciphertext = fernet.encrypt(payload.secret.encode()).decode()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=payload.expires_in_minutes)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO notes (token_hash, ciphertext, expires_at, consumed)
                VALUES (%s, %s, %s, FALSE)
                """,
                (token_hash, ciphertext, expires_at),
            )
        conn.commit()

    return {
        "token": token,
        "reveal_endpoint": f"/api/notes/{token}/reveal",
        "expires_at": expires_at.isoformat(),
    }


@app.post("/api/notes/{token}/reveal")
def reveal_note(token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = datetime.now(timezone.utc)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT ciphertext, expires_at, consumed
                FROM notes
                WHERE token_hash = %s
                FOR UPDATE
                """,
                (token_hash,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Invalid, expired, or already used link")

            ciphertext, expires_at, consumed = row
            if consumed or now > expires_at:
                cur.execute(
                    "UPDATE notes SET consumed = TRUE WHERE token_hash = %s",
                    (token_hash,),
                )
                conn.commit()
                raise HTTPException(status_code=404, detail="Invalid, expired, or already used link")

            cur.execute(
                "UPDATE notes SET consumed = TRUE WHERE token_hash = %s",
                (token_hash,),
            )
        conn.commit()

    plaintext = fernet.decrypt(ciphertext.encode()).decode()
    return {"secret": plaintext}
