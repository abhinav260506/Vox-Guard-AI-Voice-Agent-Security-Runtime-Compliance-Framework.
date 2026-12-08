"""Operator commands for voice agent API keys (TM-01).

Run from the backend folder with the project virtual environment:

    python -m app.cli.agents create --agent-key bank-voice-1 --name "Bank voice agent" --channel VOICE
    python -m app.cli.agents set-strictness --agent-key bank-voice-1 --strictness STRICT

A new key is printed once, on standard output. It is never stored or logged, so store it at once.
Rotating a key replaces it immediately, so the old key stops working. Disabling an agent stops it from
authenticating. Its sessions and messages are kept for audit.
"""


from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence
from typing import Final

from pydantic import ValidationError

from app.core.config import ConfigurationError, Settings, get_settings
from app.core.errors import AppError
from app.database.models.agents import AGENT_PROFILES, CHANNELS, STRICTNESS_LEVELS
from app.database.session import build_engine, build_session_factory
from app.services import agents as agent_service

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli.agents", description="Manage voice agent API keys."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create", help="Register an agent and print its API key once.")
    create.add_argument("--agent-key", required=True, help="Stable identifier, for example bank-voice-1.")
    create.add_argument("--name", required=True, help="Display name, up to 120 characters.")
    create.add_argument("--channel", required=True, choices=CHANNELS)
    create.add_argument("--profile", default="EXTERNAL", choices=AGENT_PROFILES)
    create.add_argument(
        "--strictness",
        default="STANDARD",
        choices=STRICTNESS_LEVELS,
        help="How readily the model alone blocks this agent's traffic. STRICT suits banking agents.",
    )

    rotate = commands.add_parser("rotate", help="Replace an agent's API key. The old key stops working.")
    rotate.add_argument("--agent-key", required=True)

    disable = commands.add_parser("disable", help="Stop an agent from authenticating.")
    disable.add_argument("--agent-key", required=True)

    strictness = commands.add_parser("set-strictness", help="Change how readily the model alone blocks.")
    strictness.add_argument("--agent-key", required=True)
    strictness.add_argument("--strictness", required=True, choices=STRICTNESS_LEVELS)
    return parser


async def run(argv: Sequence[str], settings: Settings) -> int:
    args = build_parser().parse_args(list(argv))
    hmac_key = settings.hmac_key_credentials.get_secret_value().encode("utf-8")
    engine = build_engine(settings.database_url.get_secret_value(), null_pool=True)
    try:
        async with build_session_factory(engine)() as session:
            if args.command == "create":
                _agent, api_key = await agent_service.create_agent(
                    session,
                    agent_key=args.agent_key,
                    name=args.name,
                    channel=args.channel,
                    profile=args.profile,
                    strictness=args.strictness,
                    hmac_key=hmac_key,
                )
                await session.commit()
                print(api_key)  # standard output only: the one place the key appears
                print("Agent registered. Store this key now; it is not shown again.", file=sys.stderr)
            elif args.command == "rotate":
                api_key = await agent_service.rotate_api_key(
                    session, agent_key=args.agent_key, hmac_key=hmac_key
                )
                await session.commit()
                print(api_key)
                print("Key rotated. The previous key no longer works.", file=sys.stderr)
            elif args.command == "set-strictness":
                await agent_service.set_strictness(
                    session, agent_key=args.agent_key, strictness=args.strictness
                )
                await session.commit()
                print(f"Strictness set to {args.strictness}.", file=sys.stderr)
            else:
                await agent_service.disable_agent(session, agent_key=args.agent_key)
                await session.commit()
                print("Agent disabled.", file=sys.stderr)
    except AppError as exc:
        print(f"error: {exc.message}", file=sys.stderr)
        return EXIT_FAILED
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_FAILED
    except Exception as exc:
        # Driver messages can contain connection details, so only the exception type reaches the console.
        print(f"error: the operation did not complete ({type(exc).__name__})", file=sys.stderr)
        return EXIT_FAILED
    finally:
        await engine.dispose()
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    try:
        settings = get_settings()
    except ConfigurationError as exc:
        print(f"error: configuration is invalid: {exc}", file=sys.stderr)
        return EXIT_FAILED
    except ValidationError as exc:
        # Field names and messages only. Input values are never printed.
        fields = ", ".join(".".join(str(part) for part in error["loc"]) for error in exc.errors())
        print(f"error: configuration is missing or invalid: {fields}", file=sys.stderr)
        return EXIT_FAILED
    return asyncio.run(run(sys.argv[1:] if argv is None else list(argv), settings))


if __name__ == "__main__":
    raise SystemExit(main())
