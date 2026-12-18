# Security Findings & Limits: Policy and Tools (Member A Audit)

Audited against `main` (`901fa6c`) in [tests/attacks/test_policy_and_tools_attacks.py](test_policy_and_tools_attacks.py).

## Summary of Controls Verified
- **MCP Auth & Fail-Closed (`app/main.py`, `app/auth/tokens.py`):** Missing, `Basic`, empty, SQL-injected, and oversized Bearer tokens return `401`; DB outages fail closed with `503`.
- **Pydantic Schemas (`app/mcp/schemas.py`):** `extra="forbid"` rejects unknown keys on all 8 tools; `StrictInt` rejects `bool` coercion; `RepoMixin` blocks `..`, path segments, query strings, fragments, and newlines; UTF-8 byte check enforces the 64 KB limit.
- **Policy Engine (`app/policy/engine.py`):** Missing, invalid-YAML, or schema-invalid policy files fail closed (`deny`); prompt injection in issue title/body does not bypass `ask`; unlisted repos are denied for write tools (`github_create_issue`, `github_add_comment`, `github_close_issue`); DDL and unscoped `UPDATE`/`DELETE` without `WHERE` are denied.
- **SQL Parser & Adapter (`app/execution/adapters/sql.py`):** `parse_single_select` and `parse_single_mutation` block stacked statements, comment-hidden statements, DDL (`DROP`, `ALTER`, `TRUNCATE`, `CREATE`, `GRANT`), `COPY`, `CALL`, `DO $$ ... $$`, `SET ROLE`, and `SELECT INTO` (in `parse_single_select`).
- **Marker Reconciliation (`app/execution/adapters/github.py`):** `find_by_marker` ignores pull requests carrying spoofed gateway request markers.

---

## Findings & Written Limits

| ID | Area | Finding / Limit | Current Mitigation / Recommended Fix | Test |
| --- | --- | --- | --- | --- |
| **F-1** | `app/mcp/tools_github.py` (`github_list_issues`, `github_get_issue`) | **Read tools skip `evaluate()`:** Unlike the write tools and `db_query`, `github_list_issues` and `github_get_issue` never call `app.policy.engine.evaluate(...)`. A call targeting any repo accessible to `GITHUB_TOKEN` bypasses `rules.yaml`'s `repo_in` allowlist. | **Mitigation:** Fine-grained `GITHUB_TOKEN` should be scoped to `gateway-sandbox` only. **Fix (Member A):** Call `evaluate(tool_name, validated)` in both read tools and raise `ToolDeniedError` on `deny`. | `test_finding_github_read_tools_skip_policy_evaluation` |
| **F-2** | `app/policy/engine.py` (`_matches_sql`) | **`SELECT INTO` passes policy check:** `evaluate("db_query", {"sql": "SELECT * INTO evil_table FROM items"})` returns `allow` because `_matches_sql` only checks `isinstance(stmt, exp.Select)` without checking `stmt.args.get("into")`. | **Mitigation:** Blocked downstream by `parse_single_select` in `PsycopgSQLAdapter.query` (and `demo_reader` lacks `CREATE`). **Fix (Member A):** Reject `stmt.args.get("into") is not None` in `_matches_sql` too. | `test_finding_select_into_allowed_by_policy_but_blocked_by_adapter` |
| **F-3** | `app/policy/engine.py` & `app/execution/adapters/sql.py` | **Data-modifying CTE inside `SELECT`:** `WITH d AS (DELETE FROM items RETURNING *) SELECT * FROM d` parses as top-level `exp.Select`, passing both `evaluate("db_query", ...)` and `parse_single_select(...)`. Similarly, `SELECT` calling volatile PL/pgSQL functions passes AST checks. | **Written Limit / DB Role Defense:** Enforced at runtime by PostgreSQL `demo_reader` role (`SELECT`-only in `app/db/demo_roles.sql`) and `statement_timeout = 5000ms`. Optionally inspect `stmt.find_all((exp.Insert, exp.Update, exp.Delete, exp.Command))` in `parse_single_select`. | `test_finding_write_cte_and_tautology_where_known_parser_limits` |
| **F-4** | `app/policy/engine.py` (`has_where_if_mutating`) & `sql.py` | **Tautology `WHERE` clause:** `DELETE FROM items WHERE 1=1` or `UPDATE items SET qty = 0 WHERE TRUE` satisfies `stmt.args.get("where") is not None`, so policy evaluates it as `ask` rather than `deny`. | **Written Limit / Human Gate:** Never runs automatically (`ask`); human approver sees full SQL on `/approvals/{id}` before deciding. | `test_finding_write_cte_and_tautology_where_known_parser_limits` |
