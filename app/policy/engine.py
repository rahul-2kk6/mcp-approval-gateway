from pathlib import Path
from typing import Any, Literal

import sqlglot
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlglot import exp
from sqlglot.errors import SqlglotError

from app.config import settings

Decision = Literal["allow", "ask", "deny"]


class PolicyResult(BaseModel):
    """Result of evaluating a tool call against policy rules."""

    decision: Decision
    reason: str
    policy_version: int = 1
    expires_minutes: int | None = None


class RuleCondition(BaseModel):
    """Optional argument conditions for a policy rule."""

    model_config = ConfigDict(extra="forbid")

    repo_in: list[str] | None = None
    statement_in: list[Literal["select", "insert", "update", "delete"]] | None = None
    has_where_if_mutating: bool = False


class PolicyRule(BaseModel):
    """A single policy rule matching one or more tools."""

    model_config = ConfigDict(extra="forbid")

    tool: str | list[str]
    when: RuleCondition | None = None
    decision: Decision
    expires_minutes: int | None = Field(default=None, ge=1)


class PolicyConfig(BaseModel):
    """Top-level YAML policy document."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(ge=1)
    default: Decision = "deny"
    rules: list[PolicyRule] = Field(default_factory=list)


def load_policy(path: str | Path) -> PolicyConfig:
    """Load and validate a YAML policy file."""
    raw_text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise TypeError("Policy file must be a YAML mapping")
    return PolicyConfig.model_validate(data)


def _statement_kind(stmt: exp.Expression) -> str | None:
    if isinstance(stmt, exp.Select):
        return "select"
    if isinstance(stmt, exp.Insert):
        return "insert"
    if isinstance(stmt, exp.Update):
        return "update"
    if isinstance(stmt, exp.Delete):
        return "delete"
    return None


def _matches_sql(args: dict[str, Any], cond: RuleCondition) -> bool:
    sql = args.get("sql")
    if not isinstance(sql, str) or not sql.strip():
        return False

    try:
        statements = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
    except SqlglotError:
        return False

    if len(statements) != 1:
        return False

    stmt = statements[0]
    kind = _statement_kind(stmt)
    if kind is None or (cond.statement_in is not None and kind not in cond.statement_in):
        return False

    if kind == "select":
        if stmt.args.get("into") is not None:
            return False
        if stmt.find(exp.Insert, exp.Update, exp.Delete, exp.Drop, exp.Alter, exp.Create, exp.Command):
            return False

    if cond.has_where_if_mutating and kind in {"update", "delete"}:
        return stmt.args.get("where") is not None

    return True


def _matches_condition(args: dict[str, Any], cond: RuleCondition | None) -> bool:
    if cond is None:
        return True
    if cond.repo_in is not None and args.get("repo") not in cond.repo_in:
        return False
    if cond.statement_in is not None or cond.has_where_if_mutating:
        return _matches_sql(args, cond)
    return True


def evaluate(
    tool: str,
    args: dict[str, Any],
    *,
    policy_path: str | Path | None = None,
) -> PolicyResult:
    """Evaluate a tool call and its arguments against the active policy."""
    target_path = policy_path if policy_path is not None else settings.policy_path
    try:
        policy = load_policy(target_path)
    except (OSError, yaml.YAMLError, ValidationError, ValueError, TypeError) as exc:
        return PolicyResult(
            decision="deny",
            reason=f"policy unavailable: {exc}",
            policy_version=1,
        )

    for rule in policy.rules:
        tools = [rule.tool] if isinstance(rule.tool, str) else rule.tool
        if tool not in tools:
            continue
        if _matches_condition(args, rule.when):
            return PolicyResult(
                decision=rule.decision,
                reason=f"matched rule for '{tool}' -> {rule.decision}",
                policy_version=policy.version,
                expires_minutes=rule.expires_minutes,
            )

    return PolicyResult(
        decision=policy.default,
        reason=f"no matching rule for '{tool}'",
        policy_version=policy.version,
    )
