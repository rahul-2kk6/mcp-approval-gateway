import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from app.audit.logger import verify_audit_chain
from app.auth.tokens import create_agent_token, revoke_agent_token
from app.db.session import SessionLocal


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for gateway administration commands."""
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_cmd = subparsers.add_parser("create-token", help="Create or rotate an agent token")
    create_cmd.add_argument("--user", required=True, help="GitHub login of the user")

    revoke_cmd = subparsers.add_parser("revoke-token", help="Revoke a user's agent token")
    revoke_cmd.add_argument("--user", required=True, help="GitHub login of the user")

    verify_cmd = subparsers.add_parser(
        "verify-audit",
        help="Verify the audit log hash chain for tampering or missing events",
    )
    verify_cmd.add_argument(
        "--anchor-file",
        type=Path,
        default=None,
        help="Optional path to an externally stored latest audit hash",
    )

    return parser


def verify_audit_command(
    *,
    anchor_file: Path | None = None,
    session_factory: sessionmaker[Session] = SessionLocal,
) -> int:
    """Verify the audit log hash chain and print a summary, returning 0 on pass or 1 on fail."""
    expected_hash: str | None = None
    if anchor_file is not None:
        try:
            expected_hash = anchor_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            print(f"FAILED: could not read anchor file '{anchor_file}': {exc}", file=sys.stderr)
            return 1
        if not expected_hash:
            print(f"FAILED: anchor file '{anchor_file}' is empty", file=sys.stderr)
            return 1

    with session_factory() as db:
        result = verify_audit_chain(db, expected_latest_hash=expected_hash)

    if not result.ok:
        print(
            f"FAILED: {result.error} (events={result.event_count}, latest_hash={result.latest_hash})",
            file=sys.stderr,
        )
        return 1

    print(f"OK: verified {result.event_count} audit event(s) (latest_hash={result.latest_hash})")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
) -> int:
    """Run the gateway CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "create-token":
        token = create_agent_token(args.user)
        print(f"Agent token for {args.user} (shown once): {token}")
        return 0

    if args.command == "revoke-token":
        try:
            revoke_agent_token(args.user)
        except LookupError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Revoked agent token for {args.user}")
        return 0

    if args.command == "verify-audit":
        return verify_audit_command(
            anchor_file=args.anchor_file,
            session_factory=session_factory,
        )

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
