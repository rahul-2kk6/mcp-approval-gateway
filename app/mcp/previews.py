from typing import Any


def build_tool_preview(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Build a structured, human-readable preview payload for a tool call."""
    if tool == "github_create_issue":
        summary = f"Create issue in {args['repo']}: {args['title']}"
    elif tool == "github_add_comment":
        summary = f"Comment on {args['repo']}#{args['number']}"
    elif tool == "github_close_issue":
        summary = f"Close issue {args['repo']}#{args['number']}"
    elif tool == "db_execute":
        summary = "Execute SQL mutation on demo database"
    elif tool == "db_query":
        summary = "Run read-only SQL query on demo database"
    else:
        summary = f"Run tool '{tool}'"

    return {
        "tool": tool,
        "summary": summary,
        "arguments": dict(args),
    }
