import json
import re
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
)

MAX_ARGS_BYTES = 64 * 1024
_REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

NonEmptyStr = Annotated[StrictStr, Field(min_length=1)]


class ToolValidationError(ValueError):
    """Raised when tool name or arguments fail schema or size validation."""


class StrictToolArgs(BaseModel):
    """Base schema for all MCP tool arguments: forbids unknown fields."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RepoMixin(BaseModel):
    """Validates GitHub repository identifiers as 'owner/repo'."""

    repo: NonEmptyStr

    @field_validator("repo")
    @classmethod
    def _check_repo(cls, value: str) -> str:
        if not _REPO_PATTERN.match(value) or ".." in value:
            raise ValueError("repo must be in 'owner/repo' format without '..'")
        owner, name = value.split("/", 1)
        if owner in {".", ".."} or name in {".", ".."}:
            raise ValueError("repo owner and name cannot be '.' or '..'")
        return value


class GitHubListIssuesArgs(StrictToolArgs, RepoMixin):
    state: Literal["open", "closed", "all"] = "open"
    limit: StrictInt = Field(default=20, ge=1, le=100)


class GitHubGetIssueArgs(StrictToolArgs, RepoMixin):
    number: StrictInt = Field(ge=1)


class GitHubCreateIssueArgs(StrictToolArgs, RepoMixin):
    title: NonEmptyStr = Field(max_length=256)
    body: StrictStr = ""


class GitHubAddCommentArgs(StrictToolArgs, RepoMixin):
    number: StrictInt = Field(ge=1)
    body: NonEmptyStr


class GitHubCloseIssueArgs(StrictToolArgs, RepoMixin):
    number: StrictInt = Field(ge=1)


class DBQueryArgs(StrictToolArgs):
    sql: NonEmptyStr


class DBExecuteArgs(StrictToolArgs):
    sql: NonEmptyStr


class GetRequestStatusArgs(StrictToolArgs):
    request_id: UUID


TOOL_SCHEMAS: dict[str, type[StrictToolArgs]] = {
    "github_list_issues": GitHubListIssuesArgs,
    "github_get_issue": GitHubGetIssueArgs,
    "github_create_issue": GitHubCreateIssueArgs,
    "github_add_comment": GitHubAddCommentArgs,
    "github_close_issue": GitHubCloseIssueArgs,
    "db_query": DBQueryArgs,
    "db_execute": DBExecuteArgs,
    "get_request_status": GetRequestStatusArgs,
}


def validate_tool_args(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate tool arguments against the tool's strict Pydantic schema and 64 KB cap."""
    schema = TOOL_SCHEMAS.get(tool)
    if schema is None:
        raise ToolValidationError(f"Unknown tool: {tool!r}")

    if not isinstance(args, dict):
        raise ToolValidationError("Tool arguments must be a JSON object")

    encoded_size = len(json.dumps(args, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    if encoded_size > MAX_ARGS_BYTES:
        raise ToolValidationError(f"Arguments exceed {MAX_ARGS_BYTES} byte limit ({encoded_size} bytes)")

    try:
        validated = schema.model_validate(args)
    except ValidationError as exc:
        raise ToolValidationError(f"Invalid arguments for '{tool}': {exc}") from exc

    return validated.model_dump(mode="json")
