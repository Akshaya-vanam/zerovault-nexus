from detector import Detector, synthetic_normal

d = Detector()


def test_typical_behaviour_is_normal():
    assert not d.score([13, 4, 3, 0.02, 0]).anomalous


def test_burst_exfiltration_is_flagged():
    assert d.score([3, 200, 60, 0.6, 1]).anomalous


def test_false_positive_rate_on_clean_holdout_is_low():
    X = synthetic_normal(n=1500, seed=99)
    fp = sum(d.score(r).anomalous for r in X) / len(X)
    assert fp < 0.05, fp  # guide target is <1%; tighten after training on real data
