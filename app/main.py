from collections import defaultdict
from contextlib import asynccontextmanager
import hashlib
import hmac
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from cryptography.fernet import Fernet
from fastapi import Cookie, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
import psycopg

from app.classifier import SensitivityClassifier

DATABASE_URL = os.getenv("DATABASE_URL")
SESSION_SECRET = os.getenv("SESSION_SECRET", secrets.token_urlsafe(32))

MASTER_KEY_ID = os.getenv("MASTER_KEY_ID", "v1")
raw_key = os.getenv("MASTER_KEY")
if not raw_key:
    raw_key = Fernet.generate_key().decode()
fernet = Fernet(raw_key.encode())

COOKIE_NAME = "vaultshare_session"
classifier = SensitivityClassifier()

_rate_buckets: dict[str, list[float]] = defaultdict(list)
RATE_LIMIT_MAX = 30
RATE_LIMIT_WINDOW_SEC = 60.0


def check_rate_limit(request: Request, bucket: str) -> None:
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    key = f"{bucket}:{client_ip}"
    timestamps = [t for t in _rate_buckets[key] if now - t < RATE_LIMIT_WINDOW_SEC]
    if len(timestamps) >= RATE_LIMIT_MAX:
        raise HTTPException(status_code=429, detail="Too many requests")
    timestamps.append(now)
    _rate_buckets[key] = timestamps


def get_conn():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1).hex()
    return f"scrypt${salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt, digest = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1).hex()
        return hmac.compare_digest(calc, digest)
    except Exception:
        return False


def sign_session(user_id: int) -> str:
    payload = str(user_id).encode()
    sig = hmac.new(SESSION_SECRET.encode(), payload, hashlib.sha256).hexdigest()
    return f"{user_id}.{sig}"


def parse_session(cookie_val: Optional[str]) -> Optional[int]:
    if not cookie_val or "." not in cookie_val:
        return None
    user_part, sig = cookie_val.split(".", 1)
    if not user_part.isdigit():
        return None
    expected = hmac.new(SESSION_SECRET.encode(), user_part.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return int(user_part)


def log_audit(cur, event_type: str, token_hash: Optional[str], actor_user_id: Optional[int]):
    cur.execute(
        """
        INSERT INTO audit_events (event_type, token_hash, actor_user_id)
        VALUES (%s, %s, %s)
        """,
        (event_type, token_hash, actor_user_id),
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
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
            cur.execute("ALTER TABLE notes ADD COLUMN IF NOT EXISTS owner_id INTEGER REFERENCES users(id)")
            cur.execute("ALTER TABLE notes ADD COLUMN IF NOT EXISTS key_id TEXT NOT NULL DEFAULT 'v1'")
            cur.execute("ALTER TABLE notes ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ")
            cur.execute("ALTER TABLE notes ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id BIGSERIAL PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    token_hash TEXT,
                    actor_user_id INTEGER REFERENCES users(id),
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
        conn.commit()
    yield


app = FastAPI(title="VaultShare", lifespan=lifespan)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Robots-Tag"] = "noindex"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return response


class AuthRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)


class CreateNoteRequest(BaseModel):
    secret: str = Field(..., min_length=1, max_length=5000)
    expires_in_minutes: int = Field(default=60, ge=10, le=10080)


class ClassifyRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)


@app.get("/health")
def health():
    return {"status": "ok", "service": "vaultshare"}


@app.post("/api/auth/register")
def register(payload: AuthRequest, response: Response):
    email = payload.email.strip().lower()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE email = %s", (email,))
            if cur.fetchone():
                raise HTTPException(status_code=409, detail="Email already registered")
            cur.execute(
                "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id",
                (email, hash_password(payload.password)),
            )
            user_id = cur.fetchone()[0]
            log_audit(cur, "user_registered", None, user_id)
        conn.commit()

    response.set_cookie(
        key=COOKIE_NAME,
        value=sign_session(user_id),
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=86400,
    )
    return {"id": user_id, "email": email}


@app.post("/api/auth/login")
def login(payload: AuthRequest, response: Response):
    email = payload.email.strip().lower()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, password_hash FROM users WHERE email = %s", (email,))
            row = cur.fetchone()
            if not row or not verify_password(payload.password, row[1]):
                raise HTTPException(status_code=401, detail="Invalid credentials")
            user_id = row[0]
            log_audit(cur, "user_login", None, user_id)
        conn.commit()

    response.set_cookie(
        key=COOKIE_NAME,
        value=sign_session(user_id),
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=86400,
    )
    return {"id": user_id, "email": email}


@app.post("/api/classify")
def classify(payload: ClassifyRequest):
    return classifier.predict(payload.text)


@app.get("/n/{token}", response_class=HTMLResponse)
def reveal_page(token: str):
    return f"""
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>VaultShare Reveal</title></head>
      <body>
        <h3>One-time secret link</h3>
        <p>Click Reveal to view this note once. Chat previews will not consume it.</p>
        <button id="btn">Reveal</button>
        <pre id="out"></pre>
        <script>
          document.getElementById("btn").onclick = async () => {{
            const res = await fetch("/api/notes/{token}/reveal", {{ method: "POST" }});
            const data = await res.json();
            document.getElementById("out").textContent = res.ok ? data.secret : data.detail;
          }};
        </script>
      </body>
    </html>
    """


@app.post("/api/notes")
def create_note(
    request: Request,
    payload: CreateNoteRequest,
    vaultshare_session: Optional[str] = Cookie(default=None),
):
    check_rate_limit(request, "notes")
    owner_id = parse_session(vaultshare_session)
    token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    ciphertext = fernet.encrypt(payload.secret.encode()).decode()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=payload.expires_in_minutes)
    advice = classifier.predict(payload.secret)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO notes (token_hash, ciphertext, expires_at, consumed, owner_id, key_id)
                VALUES (%s, %s, %s, FALSE, %s, %s)
                """,
                (token_hash, ciphertext, expires_at, owner_id, MASTER_KEY_ID),
            )
            log_audit(cur, "note_created", token_hash, owner_id)
        conn.commit()

    return {
        "token": token,
        "reveal_url": f"/n/{token}",
        "reveal_endpoint": f"/api/notes/{token}/reveal",
        "expires_at": expires_at.isoformat(),
        "advisory": advice,
    }


@app.post("/api/notes/{token}/revoke")
def revoke_note(
    token: str,
    vaultshare_session: Optional[str] = Cookie(default=None),
):
    owner_id = parse_session(vaultshare_session)
    if not owner_id:
        raise HTTPException(status_code=401, detail="Authentication required")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = datetime.now(timezone.utc)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT owner_id, consumed, revoked_at
                FROM notes
                WHERE token_hash = %s
                FOR UPDATE
                """,
                (token_hash,),
            )
            row = cur.fetchone()
            if not row or row[0] != owner_id:
                raise HTTPException(status_code=404, detail="Note not found")
            if row[1] or row[2] is not None:
                raise HTTPException(status_code=400, detail="Note already consumed or revoked")
            cur.execute(
                "UPDATE notes SET revoked_at = %s, consumed = TRUE WHERE token_hash = %s",
                (now, token_hash),
            )
            log_audit(cur, "note_revoked", token_hash, owner_id)
        conn.commit()

    return {"status": "revoked"}


@app.post("/api/notes/{token}/reveal")
def reveal_note(request: Request, token: str):
    check_rate_limit(request, "reveal")
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = datetime.now(timezone.utc)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT ciphertext, expires_at, consumed, revoked_at
                FROM notes
                WHERE token_hash = %s
                FOR UPDATE
                """,
                (token_hash,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Invalid, expired, or already used link")

            ciphertext, expires_at, consumed, revoked_at = row
            if consumed or revoked_at is not None or now > expires_at:
                cur.execute(
                    "UPDATE notes SET consumed = TRUE WHERE token_hash = %s",
                    (token_hash,),
                )
                log_audit(cur, "note_reveal_rejected", token_hash, None)
                conn.commit()
                raise HTTPException(status_code=404, detail="Invalid, expired, or already used link")

            cur.execute(
                "UPDATE notes SET consumed = TRUE, consumed_at = %s WHERE token_hash = %s",
                (now, token_hash),
            )
            log_audit(cur, "note_revealed", token_hash, None)
        conn.commit()

    plaintext = fernet.decrypt(ciphertext.encode()).decode()
    return {"secret": plaintext}
