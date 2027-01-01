# VaultShare (MVP)

One-time encrypted secret sharing service built with FastAPI.

## Features
- Health check endpoint (`/health`)
- Create encrypted one-time notes (`POST /api/notes`) with SHA-256 hashed tokens
- One-time redemption (`POST /api/notes/{token}/reveal`) with generic errors for invalid/expired/used links

## Environment Variables
See `.env.example`:
- `DATABASE_URL`
- `SESSION_SECRET`
- `MASTER_KEY`

## Notes
- Cold starts on free hosting may take around a minute.
- Current MVP stores notes in memory; PostgreSQL persistence and CI tests are next.
