"""Anomaly ensemble: Isolation Forest + a small autoencoder (MLP reconstructor).
Trained unsupervised on 'normal' access behaviour; an event is anomalous if EITHER
model flags it. Trained here on synthetic data - replace with real audit features."""
from dataclasses import dataclass
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

FEATURES = ["hour_of_day", "requests_per_min", "distinct_secrets_1h", "denied_ratio", "new_ip"]


def synthetic_normal(n=4000, seed=7):
    r = np.random.default_rng(seed)
    return np.column_stack([
        np.clip(r.normal(13, 3, n), 0, 23),   # working hours
        r.gamma(2.0, 2.0, n),                 # modest request rate
        r.poisson(3, n),                      # few distinct secrets
        np.clip(r.beta(1, 25, n), 0, 1),      # rarely denied
        (r.random(n) < 0.03).astype(float),   # rarely a new IP
    ])


@dataclass
class Verdict:
    anomalous: bool
    if_score: float
    ae_error: float


class Detector:
    def __init__(self, seed=7):
        X = synthetic_normal(seed=seed)
        self.scaler = StandardScaler().fit(X)
        Z = self.scaler.transform(X)
        self.iforest = IsolationForest(n_estimators=200, contamination=0.01, random_state=seed).fit(Z)
        self.ae = MLPRegressor(hidden_layer_sizes=(3,), max_iter=800, random_state=seed).fit(Z, Z)
        err = self._err(Z)
        self.ae_threshold = float(np.percentile(err, 99))

    def _err(self, Z):
        return np.mean((self.ae.predict(Z) - Z) ** 2, axis=1)

    def score(self, row):
        Z = self.scaler.transform(np.array([row], dtype=float))
        if_flag = self.iforest.predict(Z)[0] == -1
        ae_err = float(self._err(Z)[0])
        return Verdict(bool(if_flag or ae_err > self.ae_threshold),
                       float(-self.iforest.score_samples(Z)[0]), ae_err)
