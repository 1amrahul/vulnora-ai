# Installation

## Requirements

- Python 3.12 or newer
- 2 GB free disk space for artefacts
- Optional: Docker and Docker Compose
- Optional: Ollama for local models

## Local install

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows
source .venv/bin/activate     # Linux / macOS
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`. Keep `VULNORA_ALLOW_PRIVATE_NETWORKS=false` unless the target is an
isolated lab that you control.

## Start

```bash
uvicorn app.main:app --reload          # http://127.0.0.1:8000/docs
streamlit run dashboard/app.py         # http://127.0.0.1:8501
```

On Windows, use the virtual environment interpreter directly:

```bash
.venv/Scripts/python.exe -m uvicorn app.main:app --reload
.venv/Scripts/python.exe -m streamlit run dashboard/app.py
```

## Local model

```bash
ollama pull llama3.1
ollama serve
```

Set `VULNORA_OLLAMA_MODEL=llama3.1` and `VULNORA_AI_MODE=local`. If the model is
not running, AI endpoints return `503` with a clear message; the rest of the
platform keeps working.

## Cloud model

Use any OpenAI-compatible endpoint:

```env
VULNORA_AI_MODE=cloud
VULNORA_CLOUD_BASE_URL=https://api.example.com/v1
VULNORA_CLOUD_API_KEY=...
VULNORA_CLOUD_MODEL=...
VULNORA_AI_REDACT_BEFORE_CLOUD=true
```

Never commit `.env`. The AI layer redacts credential patterns, cookies,
authorization headers and email addresses before a cloud request.

## Docker

```bash
docker compose up --build              # API + dashboard
docker compose --profile ai up         # add Ollama
docker compose --profile lab up        # add the vulnerable lab targets
```

The API is published on `127.0.0.1:8000` and the dashboard on `127.0.0.1:8501`.
Assessment data is stored in the `vulnora-data` volume.

## Database and migrations

SQLite is created automatically on first start. To use Alembic later:

```bash
alembic revision --autogenerate -m "change"
alembic upgrade head
```

For PostgreSQL, set `VULNORA_DATABASE_URL` and install a driver:

```bash
pip install "psycopg[binary]"
```

## Lab targets

Start the local targets in `lab/` and try the flow on them, not on public sites:

```bash
uvicorn lab.vulnerable_web.app:app --port 8080
uvicorn lab.vulnerable_llm.app:app --port 8081
```

Create the project with `allow_private_networks=true` for these lab targets.
