import argparse
import sys
from collections.abc import Sequence

from app.auth.tokens import create_agent_token, revoke_agent_token


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for gateway administration commands."""
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_cmd = subparsers.add_parser("create-token", help="Create or rotate an agent token")
    create_cmd.add_argument("--user", required=True, help="GitHub login of the user")

    revoke_cmd = subparsers.add_parser("revoke-token", help="Revoke a user's agent token")
    revoke_cmd.add_argument("--user", required=True, help="GitHub login of the user")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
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

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
