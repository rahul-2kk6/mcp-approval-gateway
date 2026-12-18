# MCP Approval Gateway

An MCP server that lets an AI agent work with GitHub and Postgres, while risky actions wait for a human to approve the exact required operation.

## Contents

[Problem](#problem) · [Features](#features) · [Architecture](#architecture) · [Flows](#flows) · [Requirements](#requirements) · [Tech stack](#tech-stack) · [Project structure](#project-structure) · [Getting started](#getting-started) · [Configuration](#configuration) · [Tools](#tools) · [Policy](#policy) · [API](#api) · [Data model](#data-model) · [Security](#security) · [Failure handling](#failure-handling) · [Testing](#testing) · [Deployment](#deployment) · [Troubleshooting](#troubleshooting) · [Limitations](#limitations) · [Roadmap](#roadmap)

## Problem

AI agents can create, change and delete real things. A wrong or manipulated tool call can do damage before anyone notices. This gateway puts a policy, enforced in code, between the agent and those systems.

**Core guarantees**

1. No action marked `ask` runs without approval from an authenticated human.
2. What runs is exactly what was approved.
3. One approval causes at most one execution attempt.
4. Every state change is audited.

## Features

- Typed MCP tools for GitHub and Postgres
- Allow, ask or deny decisions from a YAML policy, based on tool **and** arguments
- Web approval page with a preview, expiry and CSRF protection
- Argument hashing, so approved actions cannot be swapped
- Hash-chained audit log with secret redaction
- Attack test suite

## Architecture

```mermaid
flowchart TB
    Agent["AI agent<br/>MCP host and client"]
    Browser["Approver browser"]
    OAuth["GitHub OAuth"]

    subgraph Gateway["Gateway application"]
        MCP["MCP endpoint<br/>token check"]
        UI["Approval web UI"]
        Auth["Login and sessions"]
        Policy["Validator and policy engine"]
        Approvals["Approval service<br/>state machine"]
        Exec["Executor<br/>verifies hash"]
        GH["GitHub adapter"]
        SQL["SQL adapter"]
        Audit["Audit logger"]
    end

    DB[("Gateway Postgres")]
    GitHub["GitHub API"]
    Demo[("Demo database")]

    Agent -->|MCP over Streamable HTTP| MCP
    Browser --> UI
    UI --> Auth --> OAuth
    MCP --> Policy
    UI --> Approvals
    Policy -->|ask| Approvals
    Policy -->|allow| Exec
    Approvals -->|approved| Exec
    Exec --> GH --> GitHub
    Exec --> SQL --> Demo
    Approvals --> DB
    Exec --> DB
    Audit --> DB
```

It is a modular monolith: one codebase run as an `app` process (MCP and web) and a `worker` process (execution, expiry, reconciliation). Every module reports to the audit logger.

| Component | Responsibility |
| --- | --- |
| MCP endpoint | Lists tools, receives calls, authenticates the agent |
| Validator | Rejects unknown fields, wrong types, oversized input |
| Policy engine | Returns allow, ask or deny with a reason |
| Approval service | Owns request states and expiry |
| Web UI and login | Identifies the human and records the decision |
| Executor | Claims approved requests and runs stored arguments |
| Adapters | Hold downstream credentials and call GitHub or Postgres |
| Audit logger | Appends redacted, hash-chained events |

## Flows

### Approved write

```mermaid
sequenceDiagram
    participant A as Agent
    participant G as Gateway
    participant H as Approver
    participant X as GitHub
    A->>G: github_create_issue(args)
    G->>G: validate, apply policy, hash args
    G-->>A: pending, request_id, approval URL
    H->>G: open request and approve
    G->>G: verify hash, claim request
    G->>X: create issue
    X-->>G: issue URL
    A->>G: get_request_status(request_id)
    G-->>A: succeeded, issue URL
```

Calls marked `allow` run immediately and return in the same response. Calls marked `ask` never stay open while waiting.

### Policy decision

```mermaid
flowchart TD
    A[Tool call] --> B{Valid token?}
    B -- no --> R[Refuse]
    B -- yes --> C{Arguments valid?}
    C -- no --> E[Validation error]
    C -- yes --> D{Matching rule?}
    D -- no --> N[Deny and audit]
    D -- yes --> F{Decision}
    F -- deny --> N
    F -- ask --> P[Hold as pending]
    F -- allow --> X[Run and audit]
```

### Request states

```mermaid
stateDiagram-v2
    [*] --> received
    received --> denied: deny
    received --> pending: ask
    received --> approved: allow
    pending --> approved: approve
    pending --> rejected: reject
    pending --> expired: timeout
    approved --> executing: claim
    executing --> succeeded
    executing --> failed
    executing --> unknown: timeout or crash
    unknown --> succeeded: checked
    unknown --> failed: checked
```

## Requirements

### Functional

| ID | Requirement |
| --- | --- |
| FR-1 | Expose typed tools over MCP |
| FR-2 | Authenticate each agent with its own token |
| FR-3 | Validate every argument |
| FR-4 | Classify each call as allow, ask or deny; unmatched calls are denied |
| FR-5 | Hold `ask` calls with an expiry |
| FR-6 | Show a preview with all arguments |
| FR-7 | Let only the request owner approve or reject |
| FR-8 | Execute the stored arguments once |
| FR-9 | Report status and result to the agent |
| FR-10 | Keep a searchable, verifiable audit history |
| FR-11 | Create and revoke agent tokens |
| FR-12 | Resolve unknown outcomes |

### Non-functional targets

| Quality | Target |
| --- | --- |
| Latency | p95 under 100 ms added to allowed calls, excluding the downstream call |
| Load | 10 concurrent users, 5 calls per second |
| Durability | No pending request lost on restart |
| Failure | Fail closed when database or policy is unavailable |
| Security | HTTPS when deployed, secrets only in server configuration |
| Privacy | Secrets redacted from logs and audit events |
| Limits | 64 KB arguments, 100 result rows, 5 s query timeout |
| Portability | One Docker Compose command to start |

## Tech stack

| Area | Choice |
| --- | --- |
| Language | Python 3.12+ |
| MCP | Official MCP Python SDK, pinned to a version supporting spec 2026-07-28 |
| Web and API | FastAPI, Jinja, HTMX |
| Validation | Pydantic |
| Database | PostgreSQL, SQLAlchemy, Alembic |
| SQL parsing | sqlglot |
| Testing | pytest |
| Packaging | Docker Compose |

## Project structure

```text
.
├── app/
│   ├── mcp/            # server and tool definitions
│   ├── auth/           # agent tokens, GitHub OAuth, sessions
│   ├── policy/         # engine and rules.yaml
│   ├── approvals/      # state machine and routes
│   ├── execution/      # worker, adapters, reconciliation
│   ├── audit/          # logger, redaction, verifier
│   ├── web/            # templates and static files
│   ├── db/             # models and migrations
│   ├── cli.py
│   ├── config.py
│   └── main.py
├── tests/
│   ├── unit/
│   ├── integration/
│   └── attacks/
├── eval/               # labelled tool calls and scoring script
├── Caddyfile           # reverse proxy config for HTTPS deployment
├── docker-compose.yml
├── docker-compose.prod.yml
├── Dockerfile
├── .env.example
└── README.md
```

## Getting started

**Prerequisites:** Docker with Compose, a GitHub account, a private test repository (for example `<your-login>/gateway-sandbox`), and an MCP client that can send an `Authorization: Bearer <token>` header.

1. **Create a GitHub OAuth app** (used for approver sign-in in the browser):
   - Homepage URL: `http://localhost:8000`
   - Authorization callback / Redirect URI: `http://localhost:8000/auth/callback`
2. **Create a fine-grained GitHub personal access token** (used by the GitHub adapter) limited to your test repository with **Issues: Read and write** permission.
3. **Allow your test repository in policy** by adding `<your-login>/gateway-sandbox` to `repo_in` in `app/policy/rules.yaml`.
4. **Configure environment variables** from a clean clone:

```bash
git clone <your-repo-url>
cd mcp-approval-gateway
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env
```

Generate a random `SESSION_SECRET` (for example with `python -c "import secrets; print(secrets.token_urlsafe(32))"`), then fill in `GITHUB_TOKEN`, `GITHUB_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_SECRET`, and `SESSION_SECRET` in `.env`. (`DEMO_DB_READ_URL` and `DEMO_DB_WRITE_URL` can be left blank unless you are also testing `db_query` / `db_execute`.)

5. **Build, start, and migrate the database:**

```bash
docker compose up --build -d
docker compose exec app alembic upgrade head
```

Confirm the server is healthy at `http://localhost:8000/healthz` (`{"status": "ok"}`).

6. **Sign in once with GitHub** at `http://localhost:8000` so your user record is created in Postgres.
7. **Create an agent token** (shown once):

```bash
docker compose exec app python -m app.cli create-token --user <github-login>
```

*(To invalidate a token later, run `docker compose exec app python -m app.cli revoke-token --user <github-login>`.)*

8. **Optional — set up demo SQL roles** if you want to test `db_query` and `db_execute`: create a separate demo database/schema on Postgres, apply the least-privilege roles in `app/db/demo_roles.sql`, and set `DEMO_DB_READ_URL` and `DEMO_DB_WRITE_URL` in `.env`, then run `docker compose up -d`.
9. **Connect your MCP client** to `http://localhost:8000/mcp` with the header `Authorization: Bearer <agent-token>`.
10. **Try the end-to-end flow:** ask the agent to create an issue in your test repository, open `http://localhost:8000/approvals` to approve it, ask the agent for the status via `get_request_status`, inspect `http://localhost:8000/audit`, and verify the audit hash chain:

```bash
docker compose exec app python -m app.cli verify-audit
```

## Configuration

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Gateway database |
| `DEMO_DB_READ_URL` | Read-only role on the demo database (optional unless using `db_query`) |
| `DEMO_DB_WRITE_URL` | Limited write role on the demo database (optional unless using `db_execute`) |
| `GITHUB_TOKEN` | Fine-grained token used by the GitHub adapter |
| `GITHUB_OAUTH_CLIENT_ID` | GitHub OAuth app client ID for approver sign-in |
| `GITHUB_OAUTH_CLIENT_SECRET` | GitHub OAuth app client secret for approver sign-in |
| `SESSION_SECRET` | Random secret used to sign session cookies |
| `BASE_URL` | Public origin (`http://localhost:8000` locally, `https://...` when deployed) used for approval links, OAuth callback URLs, and MCP host allowlisting |
| `ALLOWED_HOSTS` | Optional comma-separated extra hostnames (`host` or `host:port`) accepted by `/mcp` transport security |
| `DOMAIN` | Hostname used by `Caddyfile` / `docker-compose.prod.yml` for automatic TLS certificates |
| `POLICY_PATH` | Path to policy YAML (defaults to `app/policy/rules.yaml`) |

Never commit `.env`.

## Tools

| Tool | Arguments | Default |
| --- | --- | --- |
| `github_list_issues` | repo, state, limit | allow |
| `github_get_issue` | repo, number | allow |
| `github_create_issue` | repo, title, body | ask |
| `github_add_comment` | repo, number, body | ask |
| `github_close_issue` | repo, number | ask |
| `db_query` | sql | allow |
| `db_execute` | sql | ask |
| `get_request_status` | request_id | allow, own requests only |

Example pending response:

```json
{
  "status": "pending",
  "request_id": "req_123",
  "approval_url": "http://localhost:8000/approvals/req_123",
  "expires_at": "2027-01-01T10:15:00Z"
}
```

## Policy

```yaml
version: 1
default: deny
rules:
  - tool: [github_list_issues, github_get_issue]
    when: { repo_in: ["you/demo-repo"] }
    decision: allow
  - tool: [github_create_issue, github_add_comment, github_close_issue]
    when: { repo_in: ["you/demo-repo"] }
    decision: ask
    expires_minutes: 15
  - tool: db_query
    when: { statement_in: [select] }
    decision: allow
  - tool: db_execute
    when: { statement_in: [insert, update, delete], has_where_if_mutating: true }
    decision: ask
    expires_minutes: 10
  - tool: get_request_status
    decision: allow
```

SQL must be a single statement. `DROP`, `ALTER`, and other schema changes, `SELECT ... INTO`, and data-modifying CTEs (`WITH ... DELETE/UPDATE/INSERT`) are denied by `sqlglot` AST checks in both the policy engine and SQL adapter. Unscoped `UPDATE`/`DELETE` without a `WHERE` clause are also denied. Database roles (`app/db/demo_roles.sql`) provide runtime defense-in-depth, because a `SELECT` can still call a volatile function.

## API

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `POST /mcp` | Agent token | MCP traffic |
| `GET /auth/login` | None | Start sign-in |
| `GET /auth/callback` | OAuth state | Finish sign-in |
| `POST /auth/logout` | Session | End session |
| `GET /approvals` | Session | Pending requests |
| `GET /approvals/{id}` | Session, owner | Preview |
| `POST /approvals/{id}/approve` | Session, CSRF | Approve |
| `POST /approvals/{id}/reject` | Session, CSRF | Reject |
| `GET /audit` | Session | Own audit history |
| `GET /healthz` | None | Health check |

## Data model

```mermaid
erDiagram
    USERS ||--o{ TOOL_REQUESTS : creates
    TOOL_REQUESTS ||--o| APPROVALS : receives
    USERS ||--o{ APPROVALS : decides
    TOOL_REQUESTS ||--o{ AUDIT_EVENTS : records
    USERS {
        uuid id PK
        string github_id
        string agent_token_hash
    }
    TOOL_REQUESTS {
        uuid id PK
        uuid user_id FK
        string tool
        json args_json
        string args_hash
        string decision
        string state
        int policy_version
        timestamp expires_at
        json result_json
    }
    APPROVALS {
        uuid id PK
        uuid request_id FK
        uuid approver_id FK
        string decision
        string args_hash
        timestamp decided_at
    }
    AUDIT_EVENTS {
        int seq PK
        uuid request_id FK
        string actor
        string event
        json details_redacted
        string prev_hash
        string hash
        timestamp at
    }
```

`args_hash` is SHA-256 over the user, tool and canonical JSON arguments. If the policy version changes before execution, the request is evaluated again.

## Security

| Threat | Defence |
| --- | --- |
| Prompt injection in issue text | Policy is enforced outside the model |
| Arguments changed after approval | Stored arguments and hash check |
| Replay or double click | Unique approval and conditional state update |
| Agent approves itself | Approval routes accept only a human session |
| SQL smuggling | Single-statement parsing and least-privilege roles |
| Reading another user's request | Ownership checks |
| Secrets in logs | Redaction before writing |
| Misleading preview | Escape content and show full arguments |
| Edited audit history | Hash chain, latest hash stored externally |

## Failure handling

| Failure | Behaviour |
| --- | --- |
| Agent retries an identical pending call | Return the existing request ID |
| Issue creation times out | Mark `unknown`, search for the request marker, never retry blindly |
| Restart | Pending requests persist; stale `executing` rows become `unknown` |
| Database or policy unavailable | Refuse the call |
| Nobody responds | Expire the request |
| Issue changed since preview | Refuse to close and ask for a new request |

## Testing

```bash
docker compose exec app pytest tests/unit
docker compose exec app pytest tests/attacks
docker compose exec app python -m app.cli verify-audit
docker compose exec app python -m eval.score
```

| Metric | How | Result |
| --- | --- | --- |
| Risky calls wrongly allowed | 100 labelled calls (`eval/labelled_calls.jsonl`) | `0 / 65` (`0%`) |
| Safe calls needlessly stopped | Same set (`eval/labelled_calls.jsonl`) | `0 / 35` (`0%`) |
| Attack cases blocked | `tests/attacks` | `53 / 53` passed (`1` documented `WHERE 1=1` limit in `POLICY_TOOLS_FINDINGS.md`) |
| Added latency p50 / p95 | `python -m eval.score` (500 calls, excl. downstream I/O) | `1.614 ms` / `2.015 ms` |

Label the calls before tuning the rules.

## Deployment

```mermaid
flowchart LR
    C["Agent and browser"] -->|HTTPS| P["Reverse proxy (Caddy or tunnel)"]
    subgraph Host["Docker Compose host"]
        P --> A[app container]
        W[worker container]
        D[("Postgres<br/>gateway and demo DBs")]
        A --> D
        W --> D
    end
    W --> G["GitHub API"]
    A --> G
```

The repository includes `Caddyfile` and `docker-compose.prod.yml` for HTTPS reverse-proxy deployment:

- **With a domain (Caddy + Let's Encrypt):** set `BASE_URL=https://<your-domain>` in `.env`, update the GitHub OAuth app callback/redirect URI to `https://<your-domain>/auth/callback`, and start the production stack (which keeps `app` internal behind Caddy on ports `80`/`443`):

```bash
DOMAIN=<your-domain> docker compose -f docker-compose.yml -f docker-compose.prod.yml up --build -d
docker compose exec app alembic upgrade head
```

- **Without a domain (free demo HTTPS tunnel):** run `docker compose up --build -d` locally, start a Cloudflare quick tunnel (`cloudflared tunnel --url http://localhost:8000`), set `BASE_URL` in `.env` to the generated `https://*.trycloudflare.com` URL, run `docker compose up -d`, and set the GitHub OAuth callback/redirect URI to `<BASE_URL>/auth/callback`.

When `BASE_URL` starts with `https://`, the app sets `Strict-Transport-Security`, trusts proxy `X-Forwarded-*` headers (`--proxy-headers --forwarded-allow-ips *`), sets secure session cookies, and automatically allows the `BASE_URL` host in `/mcp` transport security (add extra hostnames via `ALLOWED_HOSTS` if needed). Keep separate databases and roles for gateway vs. demo data and back up the Postgres volume regularly.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Client gets 401 | Token and `Authorization` header |
| OAuth callback error | Callback URL matches the OAuth app exactly |
| Request stays `approved` | The worker container is running |
| GitHub returns 403 or 404 | Token scope and repository access |
| Every call is denied | Repository name in `rules.yaml` |

## Limitations

- An agent with its own shell or GitHub token can bypass the gateway.
- Static agent tokens stand in for OAuth-based MCP authorization.
- Users approve their own agents; there are no teams or approval chains.
- Database write previews show the SQL, not the affected rows.
- A hash chain cannot stop someone with full database access from rebuilding it.

## Roadmap

- [x] GitHub read tools
- [x] Validation and policy engine
- [x] Approval flow and sign-in
- [x] Executor, expiry, duplicate and crash handling
- [x] Database tools and audit chain
- [x] Attack suite, measurements, demo video
- [ ] Later: OAuth for MCP, elicitation, proxy mode for other MCP servers
