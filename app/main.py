import hashlib, hmac, os, secrets, time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg
from cryptography.fernet import Fernet
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.classifier import SensitivityClassifier

# Fail at startup if a secret is missing: a random key would silently lose notes.
DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_SECRET = os.environ["SESSION_SECRET"].encode()
KEY_ID = os.getenv("MASTER_KEY_ID", "v1")
master = Fernet(os.environ["MASTER_KEY"].encode())
classifier = SensitivityClassifier()
app = FastAPI(title="VaultShare", docs_url=None, redoc_url=None)
STATIC = Path(__file__).parent / "static"
GONE = "Invalid, expired, or already used link"
hits: dict = defaultdict(list)


def db():
    return psycopg.connect(DATABASE_URL)


def limit(request: Request):
    key = (request.client.host if request.client else "?", request.url.path)
    now = time.monotonic()
    hits[key] = [t for t in hits[key] if now - t < 60]
    if len(hits[key]) >= 20:
        raise HTTPException(429, "Too many requests")
    hits[key].append(now)


def mac(value: str) -> str:
    return hmac.new(SESSION_SECRET, value.encode(), hashlib.sha256).hexdigest()


def scrypt(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1).hex()


def check(password: str, stored: str) -> bool:
    return hmac.compare_digest(scrypt(password, stored.split("$")[0]), stored)


def current_user(request: Request) -> int:
    try:
        uid, exp, sig = request.cookies["session"].split(".")
        if hmac.compare_digest(sig, mac(f"{uid}.{exp}")) and int(exp) > time.time():
            return int(uid)
    except (KeyError, ValueError, TypeError):
        pass
    raise HTTPException(401, "Login required")


def csrf_user(request: Request, uid: int = Depends(current_user)) -> int:
    expected = mac("csrf" + request.cookies["session"])
    if not hmac.compare_digest(request.headers.get("x-csrf-token", "").encode(), expected.encode()):
        raise HTTPException(403, "Bad CSRF token")
    return uid


def start_session(response: Response, uid: int) -> dict:
    value = f"{uid}.{int(time.time()) + 86400}"
    cookie = f"{value}.{mac(value)}"
    response.set_cookie("session", cookie, httponly=True, secure=True, samesite="strict", max_age=86400)
    return {"csrf": mac("csrf" + cookie)}


def audit(cur, event, note_id=None, actor=None):
    cur.execute("INSERT INTO audit_log (event, note_id, actor_id) VALUES (%s,%s,%s)", (event, note_id, actor))


@app.middleware("http")
async def headers(request, call_next):
    response = await call_next(request)
    response.headers.update({
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow", "X-Content-Type-Options": "nosniff",
    })
    return response


class Auth(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=255)


class Note(BaseModel):
    secret: str = Field(min_length=1, max_length=5000)
    expires_in_minutes: int = Field(60, ge=10, le=10080)
    passphrase: str = Field("", max_length=255)


class Reveal(BaseModel):
    token: str = Field(min_length=10, max_length=100)
    passphrase: str = Field("", max_length=255)


class Text(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")


@app.get("/n")
def reveal_page():
    return FileResponse(STATIC / "reveal.html")


@app.get("/static/{name}")
def static(name: str):
    if name not in ("app.js", "reveal.js"):
        raise HTTPException(404)
    return FileResponse(STATIC / name)


@app.get("/health")
def health():
    with db() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok", "database": "ok"}


@app.post("/api/auth/register", dependencies=[Depends(limit)])
def register(body: Auth, response: Response):
    try:
        with db() as conn, conn.cursor() as cur:
            cur.execute("INSERT INTO accounts (email, password_hash) VALUES (%s,%s) RETURNING id",
                        (body.email.strip().lower(), scrypt(body.password)))
            uid = cur.fetchone()[0]
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "Email already registered")
    return start_session(response, uid)


@app.post("/api/auth/login", dependencies=[Depends(limit)])
def login(body: Auth, response: Response):
    with db() as conn:
        row = conn.execute("SELECT id, password_hash FROM accounts WHERE email=%s",
                           (body.email.strip().lower(),)).fetchone()
    if not row or not check(body.password, row[1]):
        raise HTTPException(401, "Invalid credentials")
    return start_session(response, row[0])


@app.post("/api/classify", dependencies=[Depends(limit)])
def classify(body: Text):
    return classifier.predict(body.text)


@app.post("/api/notes", dependencies=[Depends(limit)])
def create(body: Note, uid: int = Depends(csrf_user)):
    token, data_key = secrets.token_urlsafe(32), Fernet.generate_key()
    expires = datetime.now(timezone.utc) + timedelta(minutes=body.expires_in_minutes)
    with db() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO secret_notes (owner_id, token_hash, ciphertext, wrapped_key, key_id, passphrase_hash, expires_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (uid, hashlib.sha256(token.encode()).hexdigest(), Fernet(data_key).encrypt(body.secret.encode()).decode(),
             master.encrypt(data_key).decode(), KEY_ID, scrypt(body.passphrase) if body.passphrase else None, expires))
        audit(cur, "created", cur.fetchone()[0], uid)
    # The token sits after '#', which browsers never send, so it stays out of server logs.
    return {"link": f"/n#{token}", "expires_at": expires.isoformat()}


@app.post("/api/reveal", dependencies=[Depends(limit)])
def reveal(body: Reveal):
    secret, error = None, (404, GONE)
    with db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, ciphertext, wrapped_key, passphrase_hash, failed_attempts FROM secret_notes"
            " WHERE token_hash=%s AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > now() FOR UPDATE",
            (hashlib.sha256(body.token.encode()).hexdigest(),))
        row = cur.fetchone()
        if row:
            note_id, ciphertext, wrapped, phash, failed = row
            if phash and not check(body.passphrase, phash):
                error = (403, "Wrong passphrase")
                cur.execute("UPDATE secret_notes SET failed_attempts=failed_attempts+1,"
                            " revoked_at=CASE WHEN %s >= 4 THEN now() END WHERE id=%s", (failed, note_id))
                audit(cur, "wrong_passphrase", note_id)
            else:
                secret = Fernet(master.decrypt(wrapped.encode())).decrypt(ciphertext.encode()).decode()
                cur.execute("UPDATE secret_notes SET consumed_at=now(), ciphertext='', wrapped_key='' WHERE id=%s", (note_id,))
                audit(cur, "revealed", note_id)
    if secret is None:
        raise HTTPException(*error)
    return {"secret": secret}


@app.get("/api/notes")
def mine(uid: int = Depends(current_user)):
    with db() as conn:
        rows = conn.execute(
            "SELECT id, CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN consumed_at IS NOT NULL THEN 'read'"
            " WHEN expires_at <= now() THEN 'expired' ELSE 'active' END, expires_at"
            " FROM secret_notes WHERE owner_id=%s ORDER BY id DESC LIMIT 50", (uid,)).fetchall()
    return [{"id": i, "status": s, "expires_at": e.isoformat()} for i, s, e in rows]


@app.post("/api/notes/{note_id}/revoke")
def revoke(note_id: int, uid: int = Depends(csrf_user)):
    with db() as conn, conn.cursor() as cur:
        cur.execute("UPDATE secret_notes SET revoked_at=now(), ciphertext='', wrapped_key=''"
                    " WHERE id=%s AND owner_id=%s AND consumed_at IS NULL AND revoked_at IS NULL", (note_id, uid))
        if not cur.rowcount:
            raise HTTPException(404, "Note not found")
        audit(cur, "revoked", note_id, uid)
    return {"status": "revoked"}
