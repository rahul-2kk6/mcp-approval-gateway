from app.policy.engine import evaluate


def test_github_read_tools_allowed_for_configured_repo():
    for tool in ("github_list_issues", "github_get_issue"):
        res = evaluate(tool, {"repo": "example/gateway-sandbox"})
        assert res.decision == "allow"
        assert res.policy_version == 1


def test_github_write_tools_ask_for_configured_repo():
    for tool in ("github_create_issue", "github_add_comment", "github_close_issue"):
        res = evaluate(tool, {"repo": "example/gateway-sandbox"})
        assert res.decision == "ask"
        assert res.expires_minutes == 15


def test_github_tools_deny_other_repos():
    assert evaluate("github_list_issues", {"repo": "other/private-repo"}).decision == "deny"
    assert evaluate("github_create_issue", {"repo": "other/private-repo"}).decision == "deny"


def test_db_query_allows_single_select_and_denies_mutations_or_stacked():
    assert evaluate("db_query", {"sql": "SELECT id, name FROM items WHERE id = 1"}).decision == "allow"
    assert evaluate("db_query", {"sql": "DELETE FROM items WHERE id = 1"}).decision == "deny"
    assert evaluate("db_query", {"sql": "SELECT 1; DROP TABLE items"}).decision == "deny"
    assert evaluate("db_query", {"sql": "DROP TABLE items"}).decision == "deny"


def test_db_execute_asks_only_safe_single_mutations():
    insert_res = evaluate("db_execute", {"sql": "INSERT INTO items (name) VALUES ('a')"})
    assert insert_res.decision == "ask"
    assert insert_res.expires_minutes == 10

    update_res = evaluate("db_execute", {"sql": "UPDATE items SET name = 'b' WHERE id = 1"})
    assert update_res.decision == "ask"

    delete_res = evaluate("db_execute", {"sql": "DELETE FROM items WHERE id = 1"})
    assert delete_res.decision == "ask"

    # Unscoped mutations, DDL, and stacked statements must be denied.
    assert evaluate("db_execute", {"sql": "UPDATE items SET name = 'b'"}).decision == "deny"
    assert evaluate("db_execute", {"sql": "DELETE FROM items"}).decision == "deny"
    assert evaluate("db_execute", {"sql": "ALTER TABLE items ADD COLUMN x INT"}).decision == "deny"
    assert evaluate("db_execute", {"sql": "DELETE FROM items WHERE id = 1; DROP TABLE items"}).decision == "deny"


def test_get_request_status_allowed_and_unknown_tool_denied():
    assert evaluate("get_request_status", {"request_id": "req_1"}).decision == "allow"
    assert evaluate("unknown_tool", {}).decision == "deny"


def test_missing_or_invalid_policy_fails_closed(tmp_path):
    missing = tmp_path / "does_not_exist.yaml"
    res_missing = evaluate("github_list_issues", {"repo": "example/gateway-sandbox"}, policy_path=missing)
    assert res_missing.decision == "deny"
    assert "unavailable" in res_missing.reason

    broken = tmp_path / "broken.yaml"
    broken.write_text("version: not-an-int\nrules: []\n", encoding="utf-8")
    res_broken = evaluate("github_list_issues", {"repo": "example/gateway-sandbox"}, policy_path=broken)
    assert res_broken.decision == "deny"
    assert "unavailable" in res_broken.reason
