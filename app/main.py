import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="VaultShare MVP")

raw_key = os.getenv("MASTER_KEY")
if not raw_key:
    raw_key = Fernet.generate_key().decode()
fernet = Fernet(raw_key.encode())

NOTES_STORE: dict[str, dict] = {}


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

    NOTES_STORE[token_hash] = {
        "ciphertext": ciphertext,
        "expires_at": expires_at,
        "consumed": False,
    }
    return {
        "token": token,
        "reveal_endpoint": f"/api/notes/{token}/reveal",
        "expires_at": expires_at.isoformat(),
    }


@app.post("/api/notes/{token}/reveal")
def reveal_note(token: str):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    note = NOTES_STORE.get(token_hash)

    if not note or note["consumed"]:
        raise HTTPException(status_code=404, detail="Invalid, expired, or already used link.")

    if datetime.now(timezone.utc) > note["expires_at"]:
        note["consumed"] = True
        raise HTTPException(status_code=404, detail="Invalid, expired, or already used link.")

    note["consumed"] = True
    plaintext = fernet.decrypt(note["ciphertext"].encode()).decode()
    return {"secret": plaintext}
