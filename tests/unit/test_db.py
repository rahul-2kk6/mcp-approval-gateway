from pathlib import Path

from alembic.config import Config
from sqlalchemy import create_engine, inspect

from alembic import command
from app.db import (
    Approval,
    AuditEvent,
    Base,
    ToolRequest,
    User,
    create_db_engine,
    get_db,
)


def _alembic_config(db_url: str) -> Config:
    cfg = Config("alembic.ini")
    cfg.attributes["sqlalchemy.url"] = db_url
    return cfg


def test_db_exports_and_model_indexes():
    assert set(Base.metadata.tables.keys()) == {"users", "tool_requests", "approvals", "audit_events"}
    tool_request_indexes = {idx.name for idx in ToolRequest.__table__.indexes}
    assert {
        "ix_tool_requests_user_id",
        "ix_tool_requests_state",
        "ix_tool_requests_args_hash",
    }.issubset(tool_request_indexes)
    audit_indexes = {idx.name for idx in AuditEvent.__table__.indexes}
    assert "ix_audit_events_request_id" in audit_indexes
    assert User.__tablename__ == "users"
    assert Approval.__tablename__ == "approvals"


def test_create_db_engine_and_get_db_sqlite(tmp_path: Path):
    db_file = tmp_path / "engine_test.db"
    engine = create_db_engine(f"sqlite+pysqlite:///{db_file}")
    assert engine.url.drivername == "sqlite+pysqlite"
    engine.dispose()

    gen = get_db()
    session = next(gen)
    try:
        assert session is not None
    finally:
        gen.close()


def test_alembic_upgrade_and_downgrade_on_clean_db(tmp_path: Path):
    db_file = tmp_path / "clean_migrate.db"
    db_url = f"sqlite+pysqlite:///{db_file}"
    engine = create_engine(db_url)
    cfg = _alembic_config(db_url)

    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")

    tables_after_upgrade = set(inspect(engine).get_table_names())
    assert {"users", "tool_requests", "approvals", "audit_events", "alembic_version"} <= tables_after_upgrade

    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "base")

    tables_after_downgrade = set(inspect(engine).get_table_names())
    assert {"users", "tool_requests", "approvals", "audit_events"}.isdisjoint(tables_after_downgrade)
    engine.dispose()
