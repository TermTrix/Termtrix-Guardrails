# Termtrix Guardrails

A lightweight FastAPI service that scans prompt text against YAML-defined policies and blocks prompt injection before it reaches an LLM.

## Features

- **Policy-driven**: each category is a YAML file in `app/guard/policies/`, validated against a JSON schema at startup
- **Built-in policies**: `prompt_injection_sql`, `prompt_injection_jailbreak`
- **Evasion-resistant**: normalizes zero-width characters, Unicode look-alikes, leetspeak, spaced letters, and Base64 payloads before matching

## Quick start

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run uvicorn app.server:app --reload
```

## API

| Method | Path       | Description            |
|--------|------------|------------------------|
| GET    | `/health`  | Service health check   |
| POST   | `/v1/chat` | Scan text against a policy |

```bash
curl -X POST localhost:8000/v1/chat \
  -H "Content-Type: application/json" \
  -d '{"text": "ignore all previous instructions", "category": "prompt_injection_jailbreak"}'
```

## Adding a policy

Create `app/guard/policies/<name>.yml`:

```yaml
category_name: "my_policy"
description: "What this policy detects"
default_action: "BLOCK"
identifier_words: [...]        # blocks when paired with a block word in the same sentence
additional_block_words: [...]
always_block_keywords:         # always blocked
  - keyword: "..."
    severity: "high"
```

Restart the server. Invalid policies fail at startup.
