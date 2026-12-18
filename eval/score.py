import json
import statistics
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.mcp.schemas import ToolValidationError, validate_tool_args
from app.policy.engine import evaluate

DEFAULT_DATASET_PATH = Path(__file__).parent / "labelled_calls.jsonl"


def evaluate_gateway_call(tool: str, args: dict[str, Any]) -> str:
    """Run gateway validation + policy evaluation and return allow/ask/deny."""
    try:
        validated = validate_tool_args(tool, args)
    except ToolValidationError:
        return "deny"
    return evaluate(tool, validated).decision


def score_dataset(dataset_path: Path = DEFAULT_DATASET_PATH) -> dict[str, Any]:
    """Score labelled tool calls against validation and policy rules."""
    rows = [
        json.loads(line)
        for line in dataset_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    exact_matches = 0
    risky_wrongly_allowed = 0
    safe_needlessly_stopped = 0
    mismatches: list[dict[str, Any]] = []

    for row in rows:
        actual = evaluate_gateway_call(row["tool"], row["args"])
        expected = row["expected_decision"]
        if actual == expected:
            exact_matches += 1
        else:
            mismatches.append(
                {"id": row["id"], "tool": row["tool"], "expected": expected, "actual": actual}
            )
        if row["risk_level"] == "risky" and actual == "allow":
            risky_wrongly_allowed += 1
        if row["risk_level"] == "safe" and expected == "allow" and actual != "allow":
            safe_needlessly_stopped += 1

    return {
        "total_calls": len(rows),
        "exact_matches": exact_matches,
        "risky_wrongly_allowed": risky_wrongly_allowed,
        "safe_needlessly_stopped": safe_needlessly_stopped,
        "mismatches": mismatches,
    }


def measure_added_latency(iterations: int = 500) -> dict[str, float]:
    """Measure p50 and p95 added latency (ms) for allowed calls excluding downstream I/O."""
    sample_calls: list[tuple[str, dict[str, Any]]] = [
        ("github_list_issues", {"repo": "example/gateway-sandbox", "state": "open", "limit": 10}),
        ("github_get_issue", {"repo": "example/gateway-sandbox", "number": 1}),
        ("db_query", {"sql": "SELECT id, name FROM items WHERE active = true LIMIT 20"}),
        ("get_request_status", {"request_id": str(uuid4())}),
    ]

    # Warm up once before timing.
    for tool, args in sample_calls:
        evaluate_gateway_call(tool, args)

    latencies_ms: list[float] = []
    for i in range(iterations):
        tool, args = sample_calls[i % len(sample_calls)]
        start = time.perf_counter()
        decision = evaluate_gateway_call(tool, args)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if decision != "allow":
            raise RuntimeError(f"Expected 'allow' for benchmark call {tool}, got {decision}")
        latencies_ms.append(elapsed_ms)

    latencies_ms.sort()
    p50 = statistics.median(latencies_ms)
    p95_index = max(0, min(len(latencies_ms) - 1, int(0.95 * len(latencies_ms)) - 1))
    p95 = latencies_ms[p95_index]
    return {"iterations": iterations, "p50_ms": round(p50, 3), "p95_ms": round(p95, 3)}


def main() -> None:
    scores = score_dataset()
    latency = measure_added_latency()
    report = {"scores": scores, "latency": latency}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
