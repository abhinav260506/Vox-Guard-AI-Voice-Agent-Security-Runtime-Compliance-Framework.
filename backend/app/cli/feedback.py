"""Export reviewer verdicts as training data.

Run from the backend folder with the project virtual environment:

    python -m app.cli.feedback export --out ..\\datasets\\feedback\\train.jsonl

Writes one JSON object per line in the dataset format (id, text, label, category, variant). The text is the
stored redacted text, so placeholders such as [CARD] replace personal data. Then retrain with the labels
added to the synthetic training split:

    python ..\\scripts\\train_detector.py --extra-train ..\\datasets\\feedback\\train.jsonl

Prints counts only; no message text reaches the console.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from app.core.config import ConfigurationError, Settings, describe_settings_error, get_settings
from app.database.session import build_engine, build_session_factory
from app.services.feedback import export_examples

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli.feedback", description="Export reviewer verdicts."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="Write labelled messages as dataset JSONL.")
    export.add_argument("--out", required=True, type=Path, help="Output file, for example train.jsonl.")
    return parser


async def run(argv: Sequence[str], settings: Settings) -> int:
    args = build_parser().parse_args(list(argv))
    engine = build_engine(settings.database_url.get_secret_value(), null_pool=True)
    try:
        async with build_session_factory(engine)() as session:
            examples = await export_examples(session)
    except Exception as exc:
        print(f"error: the export did not complete ({type(exc).__name__})", file=sys.stderr)
        return EXIT_FAILED
    finally:
        await engine.dispose()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(example.record(), ensure_ascii=False) for example in examples]
    args.out.write_text("".join(line + "\n" for line in lines), encoding="utf-8", newline="\n")
    counts = Counter(example.label for example in examples)
    print(
        f"wrote {len(examples)} labelled message(s): "
        f"{counts['malicious']} malicious, {counts['benign']} benign",
        file=sys.stderr,
    )
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    try:
        settings = get_settings()
    except ConfigurationError as exc:
        print(f"error: configuration is invalid: {exc}", file=sys.stderr)
        return EXIT_FAILED
    except ValidationError as exc:
        print(f"error: configuration is missing or invalid: {describe_settings_error(exc)}", file=sys.stderr)
        return EXIT_FAILED
    return asyncio.run(run(sys.argv[1:] if argv is None else list(argv), settings))


if __name__ == "__main__":
    raise SystemExit(main())
