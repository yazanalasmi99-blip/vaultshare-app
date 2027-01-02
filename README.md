# VaultShare
Live: https://vaultshare-app.onrender.com

One-time secret notes. FastAPI, PostgreSQL (Neon), Alembic.

## Run
Env: `DATABASE_URL`, `SESSION_SECRET`, `MASTER_KEY` (Fernet key).
`alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips='*'`

## Security
- Envelope encryption: a data key per note, wrapped by the master key. Ciphertext and key are erased on read or revoke.
- The link token is in the URL fragment and stored only as SHA-256.
- One-time reveal uses `SELECT ... FOR UPDATE`. Optional passphrase; 5 wrong tries revoke the note.
- Session cookie (HttpOnly, Secure, SameSite=Strict), CSRF token, CSP, no-referrer, noindex.

## Classifier (advisory only)
Character TF-IDF + Logistic Regression, 3 classes, synthetic training data.
On 15 hand-written examples: model 8/15, regex baseline 12/15. **The model does not beat the baseline.**
Reproduce: `python -m app.classifier`

## Known limits
- The server sees the plaintext while encrypting and decrypting.
- No master key rotation tool. Rate limit is in memory, per instance.
- Expired notes stay encrypted in the database (no cleanup job).
- Notes created by the previous version no longer open.
