from uuid import uuid4

import pytest

from app.mcp.schemas import TOOL_SCHEMAS, ToolValidationError, validate_tool_args


def test_all_eight_tools_have_schemas():
    expected = {
        "github_list_issues",
        "github_get_issue",
        "github_create_issue",
        "github_add_comment",
        "github_close_issue",
        "db_query",
        "db_execute",
        "get_request_status",
    }
    assert set(TOOL_SCHEMAS) == expected


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("github_list_issues", {"repo": "you/demo", "extra_field": 1}),
        ("github_get_issue", {"repo": "you/demo", "number": 1, "unknown": "x"}),
        ("github_create_issue", {"repo": "you/demo", "title": "hi", "admin": True}),
        ("github_add_comment", {"repo": "you/demo", "number": 1, "body": "ok", "foo": "bar"}),
        ("github_close_issue", {"repo": "you/demo", "number": 1, "force": True}),
        ("db_query", {"sql": "SELECT 1", "bypass": True}),
        ("db_execute", {"sql": "DELETE FROM t WHERE id = 1", "role": "admin"}),
        ("get_request_status", {"request_id": str(uuid4()), "user_id": "other"}),
    ],
)
def test_unknown_fields_are_refused(tool, args):
    with pytest.raises(ToolValidationError):
        validate_tool_args(tool, args)


def test_valid_arguments_normalize_cleanly():
    req_id = str(uuid4())
    assert validate_tool_args("github_list_issues", {"repo": "you/demo"}) == {
        "repo": "you/demo",
        "state": "open",
        "limit": 20,
    }
    assert validate_tool_args("github_create_issue", {"repo": "you/demo", "title": "  Bug  "}) == {
        "repo": "you/demo",
        "title": "Bug",
        "body": "",
    }
    assert validate_tool_args("get_request_status", {"request_id": req_id}) == {"request_id": req_id}


def test_wrong_types_and_bounds_refused():
    with pytest.raises(ToolValidationError):
        validate_tool_args("github_get_issue", {"repo": "you/demo", "number": True})
    with pytest.raises(ToolValidationError):
        validate_tool_args("github_get_issue", {"repo": "you/demo", "number": 0})
    with pytest.raises(ToolValidationError):
        validate_tool_args("github_list_issues", {"repo": "../secret"})
    with pytest.raises(ToolValidationError):
        validate_tool_args("github_create_issue", {"repo": "you/demo", "title": "   "})
    with pytest.raises(ToolValidationError):
        validate_tool_args("unknown_tool", {})


def test_oversized_arguments_refused():
    huge_body = "x" * (65 * 1024)
    with pytest.raises(ToolValidationError, match="65536 byte limit"):
        validate_tool_args("github_create_issue", {"repo": "you/demo", "title": "Big", "body": huge_body})
