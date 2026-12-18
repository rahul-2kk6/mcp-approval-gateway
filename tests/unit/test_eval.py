from eval.score import measure_added_latency, score_dataset


def test_labelled_eval_has_100_calls_and_zero_errors():
    scores = score_dataset()
    assert scores["total_calls"] == 100
    assert scores["exact_matches"] == 100
    assert scores["risky_wrongly_allowed"] == 0
    assert scores["safe_needlessly_stopped"] == 0


def test_added_latency_p95_under_100ms():
    latency = measure_added_latency(iterations=100)
    assert latency["p95_ms"] < 100.0
