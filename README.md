# Multi-Agent GitHub Code Review & Auto-Fix — Python Edition

Python port of the original Java/Spring Boot system. Same 6-agent pipeline, same Temporal server, same PostgreSQL schema.

## Stack

| Layer | Technology |
|---|---|
| API | FastAPI + Uvicorn |
| Workflow | Temporal Python SDK (`temporalio`) |
| LLM | OpenAI GPT-4o or Anthropic Claude (configurable) |
| GitHub | PyGithub |
| Database | PostgreSQL 16 + SQLAlchemy async + Alembic |
| GraphQL | Strawberry |
| Email | aiosmtplib (Gmail SMTP) |
| Validation | Pydantic v2 |
| Logging | structlog |

## Quick Start

```bash
# 1. Clone and configure
cp .env.example .env
# Fill in GITHUB_TOKEN, OPENAI_API_KEY (or ANTHROPIC_API_KEY), GMAIL_*, etc.

# 2. Install dependencies
pip install -e ".[dev]"

# 3. Start infrastructure + app
docker compose up -d --build

# 4. Trigger a review
curl -X POST http://localhost:8081/api/review/trigger \
  -H "Content-Type: application/json" \
  -d '{"repo_url": "https://github.com/owner/repo.git", "branch": "main"}'

# 5. Check status
curl http://localhost:8081/api/review/status/<run_id>

# 6. Monitor workflow
open http://localhost:8080          # Temporal UI

# 7. Query via GraphQL
open http://localhost:8081/graphql  # GraphiQL
```

## 6-Agent Pipeline

```
Reader → Analyser → Critic → Fixer → PR Raiser → Notifier
```

| Agent | Python Component | LLM |
|---|---|---|
| 1 - Reader | `github_activities.read_repository` | No |
| 2 - Analyser | `agents/analyser_agent.py` | GPT-4o / Claude |
| 3 - Critic | `agents/critic_agent.py` | GPT-4o / Claude |
| 4 - Fixer | `agents/fixer_agent.py` | GPT-4o / Claude |
| 5 - PR Raiser | `github_activities.create_pull_request` | No |
| 6 - Notifier | `notification_activities.py` | No |

## Project Structure

```
app/
├── main.py           # FastAPI app + lifespan
├── worker.py         # Temporal worker (runs in same process)
├── scheduler.py      # Nightly cron (optional standalone)
├── config.py         # Pydantic settings from .env
├── api/              # REST routers (trigger, status, webhook)
├── agents/           # LLM agent classes (analyser, critic, fixer)
├── activities/       # Temporal @activity.defn functions
├── workflow/         # Temporal @workflow.defn (CodeReviewWorkflow)
├── models/           # SQLAlchemy ORM models
├── schemas/          # Pydantic request/response models
├── graphql/          # Strawberry GraphQL schema
└── db/               # Engine, session, Base
alembic/              # Database migrations
```

## Switching LLM Provider

In `.env`:
```
LLM_PROVIDER=anthropic
LLM_MODEL=claude-opus-4-8
ANTHROPIC_API_KEY=sk-ant-...
```

Or keep the default:
```
LLM_PROVIDER=openai
LLM_MODEL=gpt-4o
OPENAI_API_KEY=sk-...
```

## API Reference

| Method | Path | Description |
|---|---|---|
| POST | `/api/review/trigger` | Start a review manually |
| GET | `/api/review/status/{run_id}` | Get run status |
| POST | `/api/webhook/github` | GitHub push webhook |
| GET | `/health` | Health check |
| GET/POST | `/graphql` | GraphQL + GraphiQL |
| GET | `/docs` | Swagger UI |
