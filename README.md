# AIShield

## 🔐 Environment Setup

- Copy the example file:

```bash
cp .env.example .env
```

- Fill in values in `.env`.

- Do not commit `.env`.

  - This repository ignores `.env` and `.env.*` by default.
  - Treat any key/token/password as a secret and keep it in environment variables.

### Required variables

- `DATABASE_URL`

### Optional variables

- `LOG_LEVEL`
- `OPENAI_API_KEY`
- `SLACK_BOT_TOKEN`
