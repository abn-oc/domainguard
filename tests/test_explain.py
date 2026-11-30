"""Per-prediction explanations (Saabas tree-path attribution).

The models are tiny forests trained in memory with the project's own
hyperparameters, one DGA-style and one phishing-style, so no data is needed.
"""

from __future__ import annotations

from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from domainguard import config, models


def _dga_frame() -> pd.DataFrame:
    rng = np.random.RandomState(0)
    syllables = ["ka", "lo", "mi", "ne", "ro", "sa", "tu", "vi", "pe", "do"]
    rows = []
    for _ in range(40):
        word = "".join(rng.choice(syllables, size=rng.randint(2, 5)))
        rows.append({"domain": word, "label": 0})
        name = "".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"),
                                  size=rng.randint(6, 16)))
        rows.append({"domain": name, "label": 1})
    return pd.DataFrame(rows)


def _phish_frame() -> pd.DataFrame:
    rng = np.random.RandomState(1)
    words = ["river", "maple", "stone", "cloud", "pixel", "amber", "north", "lumen"]
    rows = []
    for index in range(40):
        sub = rng.choice(["www.", "blog.", "docs.", "", "en."])
        rows.append({"raw_url": f"{sub}{rng.choice(words)}{index}.com", "label": 0})
        bad = rng.choice(["paypa1", "secure-bank", "verify-acc", "appleid"])
        tld = rng.choice(["net", "info", "xyz"])
        rows.append({"raw_url": f"http://{bad}-{index}{rng.choice(['login', 'update'])}.{tld}"
                                f"/signin.php?id={index}", "label": 1})
    return pd.DataFrame(rows)


INPUTS = {
    "dga": ["kalomi", "x7qz9k2v", "sarotu", "q1w2e3r4t5", "a"],
    "phish_host": ["www.river3.com", "paypa1-7login.net", "login.maple9.com",
                   "http://secure-bank-2update.xyz/signin.php", "example.org"],
}


@pytest.fixture(scope="module", params=["dga", "phish_host"])
def trained(request):
    """A model as load_model returns it, and inputs as score() receives them."""
    frame = _dga_frame() if request.param == "dga" else _phish_frame()
    artifact = models.train_model(request.param, seed=42, save=False,
                                  frames={"train": frame, "val": frame,
                                          "test": frame})["artifact"]
    artifact["extractor"] = models._extractor_for(artifact)
    return artifact, INPUTS[request.param]


def test_bias_plus_contributions_equals_score(trained):
    model, inputs = trained
    scores = models.score(model, inputs)
    for raw, expected in zip(inputs, scores):
        result = models.explain(model, raw, top=None)
        contributions = [c for _name, _value, c in result["contributions"]]
        assert len(contributions) == len(model["feature_names"])
        assert abs(result["bias"] + sum(contributions) - result["score"]) <= 1e-9
        assert result["score"] == expected  # the same sum as score(), to the last bit
        assert 0.0 <= result["bias"] <= 1.0
    # The inputs differ, so the explanations do too (not all contributions zero).
    assert any(c != 0.0 for _n, _v, c in models.explain(model, inputs[1], top=None)
               ["contributions"])


def test_contributions_carry_names_and_values_sorted_by_size(trained):
    model, inputs = trained
    for raw in inputs:
        full = models.explain(model, raw, top=None)["contributions"]
        sizes = [abs(c) for _name, _value, c in full]
        assert sizes == sorted(sizes, reverse=True)
        assert sorted(name for name, _v, _c in full) == sorted(model["feature_names"])
        vector = model["extractor"].extract_one(raw)
        by_name = dict(zip(model["feature_names"], vector))
        assert all(value == by_name[name] for name, value, _c in full)
        assert models.explain(model, raw)["contributions"] == full[:5]
        assert models.explain(model, raw, top=2)["contributions"] == full[:2]


class _Values:
    """Stand-in extractor: each raw value is a number, used as the only feature."""

    def extract_many(self, values):
        return np.array([[float(value)] for value in values])


def test_single_split_by_hand():
    x = np.array([[0.0], [0.0], [1.0], [1.0], [1.0]])
    y = np.array([0, 0, 1, 1, 0])
    forest = RandomForestClassifier(n_estimators=1, bootstrap=False, max_depth=1,
                                    random_state=0).fit(x, y)
    model = {"forest": forest, "extractor": _Values(), "feature_names": ["f"]}
    # Root: 2 of 5 rows are class 1. Right leaf (f > 0.5): 2 of 3. Left leaf: 0 of 2.
    right = models.explain(model, "1")
    assert right["bias"] == pytest.approx(0.4)
    assert right["score"] == pytest.approx(2 / 3)
    assert right["contributions"] == [("f", 1.0, pytest.approx(2 / 3 - 0.4))]
    left = models.explain(model, "0")
    assert left["score"] == 0.0
    assert left["contributions"] == [("f", 0.0, pytest.approx(-0.4))]


class _CountTree:
    """A fitted tree whose node values are weighted counts, as older sklearn stored them."""

    def __init__(self, tree):
        self._tree = tree
        weights = tree.tree_.weighted_n_node_samples[:, None, None]
        self.tree_ = SimpleNamespace(feature=tree.tree_.feature,
                                     value=tree.tree_.value * weights)

    def decision_path(self, X, check_input=True):
        return self._tree.decision_path(X, check_input=check_input)

    def predict_proba(self, X, check_input=True):
        return self._tree.predict_proba(X, check_input=check_input)


def test_count_valued_nodes_are_normalised_to_probabilities():
    rng = np.random.RandomState(3)
    x = rng.normal(size=(400, 4))
    y = (x[:, 0] + x[:, 1] > 0.8).astype(int)  # imbalanced, so class weights matter
    forest = RandomForestClassifier(**{**config.RF_PARAMS, "n_estimators": 50,
                                       "random_state": 0}).fit(x, y)
    counts = SimpleNamespace(estimators_=[_CountTree(t) for t in forest.estimators_],
                             n_features_in_=forest.n_features_in_)

    class Rows:
        def extract_many(self, values):
            return x[[int(value) for value in values]]

    names = ["a", "b", "c", "d"]
    for row in ("0", "7", "123"):
        fractions = models.explain({"forest": forest, "extractor": Rows(),
                                    "feature_names": names}, row, top=None)
        weighted = models.explain({"forest": counts, "extractor": Rows(),
                                   "feature_names": names}, row, top=None)
        assert weighted["score"] == fractions["score"]
        assert weighted["bias"] == pytest.approx(fractions["bias"], abs=1e-12)
        assert dict((n, c) for n, _v, c in weighted["contributions"]) == pytest.approx(
            dict((n, c) for n, _v, c in fractions["contributions"]), abs=1e-12)


def test_features_for_visualisation_is_unchanged(trained):
    model, inputs = trained
    raw = inputs[1]
    vector = model["extractor"].extract_one(raw)
    importances = model["forest"].feature_importances_
    ranked = sorted(zip(model["feature_names"], vector, importances),
                    key=lambda item: item[1] * item[2], reverse=True)
    expected = [(name, float(value)) for name, value, _importance in ranked[:5]]
    assert models.features_for_visualisation(model, raw) == expected
