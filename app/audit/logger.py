import hashlib
import hmac
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import AuditEvent
from app.db.session import SessionLocal

logger = logging.getLogger(__name__)

REDACTED = "[REDACTED]"
GENESIS_HASH = "0" * 64

_SENSITIVE_KEYS = frozenset(
    {
        "access_token",
        "agent_token",
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "bearer",
        "client_secret",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "github_oauth_client_secret",
        "github_token",
        "oauth_token",
        "passwd",
        "password",
        "private_key",
        "refresh_token",
        "secret",
        "session_cookie",
        "session_secret",
        "set-cookie",
        "token",
    }
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        REDACTED,
    ),
    (re.compile(r"\b(?:agw|gh[pousr]|github_pat)_[A-Za-z0-9_-]{8,}\b"), REDACTED),
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"']+"), rf"\1{REDACTED}"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), rf"\1 {REDACTED}"),
    (re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^:/@\s]+:)[^@/\s]+(@)"), rf"\1{REDACTED}\2"),
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|api_key|apikey|access_token|client_secret|github_token|session_secret|token)\b(\s*[:=]\s*)([^\s,;\"'&]+)"
        ),
        rf"\1\2{REDACTED}",
    ),
)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_KEYS:
        return True
    return any(
        part in normalized
        for part in ("password", "passwd", "secret", "api_key", "apikey", "private_key", "authorization", "cookie")
    ) or normalized.endswith("_token")


def _configured_secret_values() -> list[str]:
    candidates: list[str] = [
        settings.github_token,
        settings.github_oauth_client_secret,
        settings.session_secret,
    ]
    for url in (settings.demo_db_read_url, settings.demo_db_write_url):
        if url:
            parsed = urlparse(url)
            if parsed.password and len(parsed.password) >= 12:
                candidates.append(parsed.password)
    return [value for value in candidates if value and len(value) >= 8]


def redact_string(text: str) -> str:
    """Scrub known secret patterns and configured credentials from a string."""
    cleaned = text
    for literal_secret in _configured_secret_values():
        if literal_secret in cleaned:
            cleaned = cleaned.replace(literal_secret, REDACTED)
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def redact_value(value: Any, *, key_hint: str | None = None) -> Any:
    """Recursively redact secrets from dicts, lists, and scalars for JSON storage."""
    if key_hint is not None and _is_sensitive_key(key_hint):
        return REDACTED
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, datetime):
        return _ensure_utc(value).isoformat()
    if isinstance(value, dict):
        return {str(k): redact_value(v, key_hint=str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [redact_value(item) for item in value]
    return redact_string(str(value))


def compute_event_hash(
    *,
    request_id: UUID | None,
    actor: str,
    event: str,
    details_redacted: dict[str, Any],
    prev_hash: str,
    at: datetime,
) -> str:
    """Compute the SHA-256 chain hash for an audit event."""
    payload = {
        "request_id": str(request_id) if request_id is not None else None,
        "actor": actor,
        "event": event,
        "details_redacted": details_redacted,
        "prev_hash": prev_hash,
        "at": _ensure_utc(at).isoformat(),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditVerificationResult:
    """Outcome of verifying the audit event hash chain."""

    ok: bool
    event_count: int
    latest_hash: str
    error: str | None = None


def verify_audit_chain(
    db: Session,
    *,
    expected_latest_hash: str | None = None,
) -> AuditVerificationResult:
    """Verify every audit event's hash and prev_hash chain from genesis to head."""
    events = db.scalars(select(AuditEvent).order_by(AuditEvent.seq.asc())).all()
    expected_prev = GENESIS_HASH

    for entry in events:
        if not hmac.compare_digest(entry.prev_hash, expected_prev):
            return AuditVerificationResult(
                ok=False,
                event_count=len(events),
                latest_hash=expected_prev,
                error=f"Chain break at seq={entry.seq}: prev_hash mismatch",
            )
        recomputed = compute_event_hash(
            request_id=entry.request_id,
            actor=entry.actor,
            event=entry.event,
            details_redacted=entry.details_redacted,
            prev_hash=entry.prev_hash,
            at=entry.at,
        )
        if not hmac.compare_digest(entry.hash, recomputed):
            return AuditVerificationResult(
                ok=False,
                event_count=len(events),
                latest_hash=entry.hash,
                error=f"Tampered event detected at seq={entry.seq}: hash mismatch",
            )
        expected_prev = entry.hash

    if expected_latest_hash is not None and not hmac.compare_digest(expected_prev, expected_latest_hash):
        return AuditVerificationResult(
            ok=False,
            event_count=len(events),
            latest_hash=expected_prev,
            error="Latest audit hash does not match external anchor",
        )

    return AuditVerificationResult(
        ok=True,
        event_count=len(events),
        latest_hash=expected_prev,
    )


def _write_anchor(anchor_path: Path | None, latest_hash: str) -> None:
    if anchor_path is None:
        return
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    anchor_path.write_text(f"{latest_hash}\n", encoding="utf-8")


def append_audit_event(
    db: Session,
    *,
    actor: str,
    event: str,
    details: dict[str, Any] | None = None,
    request_id: UUID | None = None,
    at: datetime | None = None,
    anchor_path: Path | None = None,
) -> AuditEvent:
    """Redact details, compute the hash chain link, and persist an AuditEvent row."""
    timestamp = _ensure_utc(at or _utc_now())
    clean_actor = redact_string(actor)[:128]
    clean_event = redact_string(event)[:64]
    redacted_details = redact_value(details or {})
    if not isinstance(redacted_details, dict):
        redacted_details = {"value": redacted_details}

    latest_hash = db.scalar(
        select(AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1).with_for_update()
    )
    prev_hash = latest_hash or GENESIS_HASH
    entry_hash = compute_event_hash(
        request_id=request_id,
        actor=clean_actor,
        event=clean_event,
        details_redacted=redacted_details,
        prev_hash=prev_hash,
        at=timestamp,
    )

    row = AuditEvent(
        request_id=request_id,
        actor=clean_actor,
        event=clean_event,
        details_redacted=redacted_details,
        prev_hash=prev_hash,
        hash=entry_hash,
        at=timestamp,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    _write_anchor(anchor_path, row.hash)
    return row


def record(
    actor: str,
    event: str,
    details: dict[str, Any] | None = None,
    request_id: UUID | None = None,
    *,
    db: Session | None = None,
    at: datetime | None = None,
    anchor_path: Path | None = None,
) -> None:
    """Record a secret-redacted, hash-chained audit event."""
    if db is not None:
        append_audit_event(
            db,
            actor=actor,
            event=event,
            details=details,
            request_id=request_id,
            at=at,
            anchor_path=anchor_path,
        )
        return

    try:
        with SessionLocal() as session:
            append_audit_event(
                session,
                actor=actor,
                event=event,
                details=details,
                request_id=request_id,
                at=at,
                anchor_path=anchor_path,
            )
    except SQLAlchemyError as exc:
        logger.warning("Audit DB write skipped (%s): %s", event, exc)
