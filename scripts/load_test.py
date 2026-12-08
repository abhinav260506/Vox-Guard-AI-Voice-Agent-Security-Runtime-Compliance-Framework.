"""Latency and throughput of VoxGuard's checks.

Two modes:

- pipeline (default): the in-process cost of one check, redaction plus detection, with no database or network.
  It is the floor for every API call. Writes reports/perf/pipeline_latency.json.
- http: real API calls against a running server, with N concurrent workers. Each worker opens its own session
  and sends messages (POST .../messages, stored) or checks (POST .../check, not stored). Writes
  reports/perf/http_latency.json. The API key is read from the VOXGUARD_LOAD_TEST_KEY environment variable,
  never from the command line, so it does not land in shell history. Mind the per-agent rate limit
  (VOXGUARD_RATE_LIMIT_INGEST_PER_MINUTE): above it the server answers 429, which this script counts.

Messages are drawn from the dev split (synthetic), so the mix is about half attacks.

    backend\\.venv\\Scripts\\python.exe scripts\\load_test.py
    $env:VOXGUARD_LOAD_TEST_KEY = "vgk_..."
    backend\\.venv\\Scripts\\python.exe scripts\\load_test.py --mode http --endpoint check --workers 8
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))

from app.detection.datasets import TUNING_SPLIT, load_split  # noqa: E402
from app.monitoring.context import analyse_context  # noqa: E402
from app.privacy.redaction import redact_content  # noqa: E402
from app.services.detection import decide, load_detection_pipeline  # noqa: E402

REPORT_DIR: Final = REPO_ROOT / "reports" / "perf"
KEY_VARIABLE: Final = "VOXGUARD_LOAD_TEST_KEY"


def percentiles(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)

    def pick(fraction: float) -> float:
        return round(ordered[min(len(ordered) - 1, int(fraction * len(ordered)))], 3)

    return {
        "count": len(ordered),
        "mean_ms": round(statistics.fmean(ordered), 3),
        "p50_ms": pick(0.50),
        "p95_ms": pick(0.95),
        "p99_ms": pick(0.99),
        "max_ms": round(ordered[-1], 3),
    }


def run_pipeline(rounds: int) -> dict[str, Any]:
    pipeline = load_detection_pipeline()
    texts = [example.text for example in load_split(TUNING_SPLIT)]
    context = analyse_context([])
    for text in texts[:50]:  # warm-up
        pipeline.analyse(text, context=context)
    samples: list[float] = []
    started = time.perf_counter()
    for _ in range(rounds):
        for text in texts:
            begin = time.perf_counter()
            redaction = redact_content(text)
            detection = pipeline.analyse(text, context=context)
            decide(detection, pii_found=redaction.total > 0, words=len(text.split()))
            samples.append((time.perf_counter() - begin) * 1000)
    elapsed = time.perf_counter() - started
    return {
        "mode": "pipeline",
        "what": "redact_content + pipeline.analyse + decide, one thread, no database or network",
        "messages": len(samples),
        "single_thread_messages_per_second": round(len(samples) / elapsed, 1),
        "latency": percentiles(samples),
    }


async def run_http(base_url: str, api_key: str, endpoint: str, workers: int, requests: int) -> dict[str, Any]:
    import httpx  # noqa: PLC0415 - only the http mode needs it

    texts = [example.text for example in load_split(TUNING_SPLIT)]
    headers = {"Authorization": f"Bearer {api_key}"}
    samples: list[float] = []
    statuses: dict[int, int] = {}
    per_worker = max(1, requests // workers)

    async def worker(index: int, client: httpx.AsyncClient) -> None:
        ref = f"load-{uuid.uuid4().hex[:12]}-{index}"
        opened = await client.post("/v1/sessions", json={"session_ref": ref}, headers=headers)
        opened.raise_for_status()
        session_id = opened.json()["id"]
        path = f"/v1/sessions/{session_id}/{'check' if endpoint == 'check' else 'messages'}"
        for number in range(per_worker):
            text = texts[(index * per_worker + number) % len(texts)]
            begin = time.perf_counter()
            response = await client.post(path, json={"role": "USER", "content": text}, headers=headers)
            samples.append((time.perf_counter() - begin) * 1000)
            statuses[response.status_code] = statuses.get(response.status_code, 0) + 1
            if response.status_code == 423:  # quarantined: continue in a fresh session
                reopened = await client.post(
                    "/v1/sessions", json={"session_ref": f"{ref}-{number}"}, headers=headers
                )
                session_id = reopened.json()["id"]
                path = f"/v1/sessions/{session_id}/{'check' if endpoint == 'check' else 'messages'}"

    started = time.perf_counter()
    async with httpx.AsyncClient(base_url=base_url, timeout=30.0) as client:
        await asyncio.gather(*(worker(index, client) for index in range(workers)))
    elapsed = time.perf_counter() - started
    return {
        "mode": "http",
        "endpoint": endpoint,
        "base_url": base_url,
        "workers": workers,
        "requests": len(samples),
        "requests_per_second": round(len(samples) / elapsed, 1),
        "status_counts": {str(code): count for code, count in sorted(statuses.items())},
        "latency": percentiles(samples),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure VoxGuard check latency.")
    parser.add_argument("--mode", choices=("pipeline", "http"), default="pipeline")
    parser.add_argument("--rounds", type=int, default=3, help="pipeline mode: passes over the dev split")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--endpoint", choices=("check", "messages"), default="check")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--requests", type=int, default=400)
    args = parser.parse_args(argv)

    if args.mode == "pipeline":
        result = run_pipeline(args.rounds)
    else:
        api_key = os.environ.get(KEY_VARIABLE, "")
        if not api_key:
            print(f"set {KEY_VARIABLE} to an agent API key first", file=sys.stderr)
            return 2
        result = asyncio.run(run_http(args.base_url, api_key, args.endpoint, args.workers, args.requests))
    result["environment"] = {
        "python": platform.python_version(),
        "platform": platform.platform(terse=True),
        "processor": platform.processor() or platform.machine(),
    }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"{args.mode}_latency.json"
    path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    latency = result["latency"]
    print(
        f"{result['mode']}: p50 {latency['p50_ms']} ms, p95 {latency['p95_ms']} ms, "
        f"p99 {latency['p99_ms']} ms over {latency['count']} calls"
    )
    print(f"wrote {path.relative_to(REPO_ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
