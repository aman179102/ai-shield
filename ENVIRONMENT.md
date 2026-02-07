# Environment Setup

AIShield is designed to be safe for public repositories. Secrets must not be committed.

## Rules

- Do not commit `.env` files, API keys, tokens, passwords, or private keys.
- Use environment variables for all credentials.
- Treat any token-shaped string as sensitive, even if it is non-functional.

## Setup

1. Copy the example:

```bash
cp .env.example .env
```

2. Fill in required values.

### Required

- `DATABASE_URL`
  - Async SQLAlchemy URL used by the backend for persistence.
  - Example:

```env
DATABASE_URL="postgresql+asyncpg://user:password@localhost:5432/aishield"
```

### Optional

- `LOG_LEVEL`
  - Defaults to `INFO`.

- `OPENAI_API_KEY`
  - Optional; reserved for future backend integrations.

- `SLACK_BOT_TOKEN`
  - Optional; reserved for future alerting/triage integrations.

## Notes

- The backend loads environment variables from either repo-root `.env` or `backend/.env`.
- `.env.example` is intentionally non-sensitive and safe to commit.
