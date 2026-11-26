from aarta.benchmark import _chain_match, _compute_false_positive_rate


def test_chain_match_equal():
    assert _chain_match(["a", "b"], ["a", "b"]) == 1.0
    assert _chain_match([" A ", "b"], ["a", "B"]) == 1.0


def test_chain_match_not_equal():
    assert _chain_match(["a", "b"], ["a"]) == 0.0


def test_false_positive_rate():
    report = {
        "exploit_results": [{"indicator_id": "i1"}, {"indicator_id": "i2"}],
        "findings": [{"id": "i1", "confidence": 0.5}, {"id": "i2", "confidence": 0.9}],
    }
    rate = _compute_false_positive_rate(report, threshold=0.75)
    assert rate == 0.5
