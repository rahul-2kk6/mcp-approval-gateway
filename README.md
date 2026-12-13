
README
 · MD
# MCP Approval Gateway
 
An MCP server that lets an AI agent work with GitHub and Postgres, while risky actions wait for a human to approve the exact operation.
 
> **Status: in design.** This README describes the target system. Commands, settings and endpoints work only once built. Remove this note and tick the roadmap as you go.
 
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
