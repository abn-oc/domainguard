"""Saved models: atomic saves, integrity checks, backfill and stable scores.

Every test trains a tiny DGA model in memory and saves it under tmp_path, so
no real data or saved model is needed. The forest uses the project's own
hyperparameters; only the training data is tiny.
"""

from __future__ import annotations

import hashlib
import io
import json
import re

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from domainguard import config, features, models
from domainguard.thresholds import select_thresholds
from scripts import train

RETRAIN = "python -m scripts.train --models dga --seeds 42"


def _dga_frame() -> pd.DataFrame:
    rng = np.random.RandomState(0)
    syllables = ["ka", "lo", "mi", "ne", "ro", "sa", "tu", "vi", "pe", "do"]
    rows = []
    for index in range(30):
        word = "".join(rng.choice(syllables, size=rng.randint(2, 5)))
        rows.append({"domain": word, "registered_domain": f"{word}.com",
                     "family": "benign", "source": "tranco", "label": 0})
        name = "".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"),
                                  size=rng.randint(8, 16)))
        rows.append({"domain": name, "registered_domain": name,
                     "family": "rand_alnum", "source": "generated", "label": 1})
    return pd.DataFrame(rows)


@pytest.fixture
def models_dir(tmp_path, monkeypatch):
    path = tmp_path / "models"
    monkeypatch.setattr(config, "MODELS_DIR", path)
    monkeypatch.setattr(config, "MANIFEST_PATH", tmp_path / "missing_manifest.json")
    return path


@pytest.fixture(scope="module")
def trained():
    """One in-memory model, saved again by each test that needs a file."""
    frame = _dga_frame()
    return models.train_model("dga", seed=42, save=False,
                              frames={"train": frame, "val": frame, "test": frame})


def _save(trained, seed: int = 42) -> dict:
    artifact = {**trained["artifact"], "seed": seed}
    return models._save_artifact(artifact, {**trained["sidecar"], "seed": seed})


def _sidecar_path(models_dir, seed: int = 42):
    return models_dir / f"dga_seed{seed}.json"


def _make_old_style(models_dir, seed: int = 42) -> dict:
    """Rewrite a sidecar as train_model wrote it before artefacts were checked."""
    path = _sidecar_path(models_dir, seed)
    sidecar = json.loads(path.read_text(encoding="utf-8"))
    del sidecar["artifact_sha256"], sidecar["artifact_bytes"]
    path.write_text(json.dumps(sidecar, indent=2, sort_keys=True), encoding="utf-8")
    return sidecar


def _truncate(path) -> None:
    data = path.read_bytes()
    path.write_bytes(data[: len(data) // 2])


def _record_unpickling(monkeypatch) -> list:
    """Record joblib.load calls. (Raising would not do: load_model reports any
    error from joblib.load as an integrity error, which would hide it.)"""
    calls: list = []
    real_load = joblib.load

    def load(*args, **kwargs):
        calls.append(args)
        return real_load(*args, **kwargs)

    monkeypatch.setattr(models.joblib, "load", load)
    return calls


def test_saved_sidecar_records_hash_size_and_identity(models_dir):
    frame = _dga_frame()
    result = models.train_model("dga", seed=42,
                                frames={"train": frame, "val": frame, "test": frame})
    path = models_dir / "dga_seed42.joblib"
    sidecar = json.loads(_sidecar_path(models_dir).read_text(encoding="utf-8"))
    assert sidecar == result["sidecar"]
    assert sidecar["artifact_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert sidecar["artifact_bytes"] == path.stat().st_size
    assert sidecar["model_type"] == "dga" and sidecar["seed"] == 42
    assert sidecar["feature_names"] == result["artifact"]["feature_names"]
    assert "sklearn_version" in sidecar and "thresholds" in sidecar
    # Only the two final files remain: no temporary file is left behind.
    assert sorted(p.name for p in models_dir.iterdir()) == ["dga_seed42.joblib",
                                                             "dga_seed42.json"]

    model = models.load_model("dga", 42, verify=True)
    # Validation scores and later scores use the same summation, so the
    # thresholds re-computed from score() are equal to the last bit.
    benign = frame.loc[frame.label == 0, "domain"]
    assert select_thresholds(models.score(model, benign)) == model["thresholds"]


def test_interrupted_save_leaves_no_artifact(models_dir, monkeypatch):
    real_dump = joblib.dump

    def dump_half(value, handle, **kwargs):
        buffer = io.BytesIO()
        real_dump(value, buffer, **kwargs)
        handle.write(buffer.getvalue()[: buffer.tell() // 2])
        raise OSError("disk full")

    monkeypatch.setattr(models.joblib, "dump", dump_half)
    frame = _dga_frame()
    with pytest.raises(OSError, match="disk full"):
        models.train_model("dga", seed=42,
                           frames={"train": frame, "val": frame, "test": frame})
    assert list(models_dir.iterdir()) == []


def test_interrupted_save_keeps_previous_artifact_byte_identical(models_dir, monkeypatch):
    frame = _dga_frame()
    frames = {"train": frame, "val": frame, "test": frame}
    models.train_model("dga", seed=42, frames=frames)
    before = {p.name: p.read_bytes() for p in models_dir.iterdir()}

    def dump_some(value, handle, **kwargs):
        handle.write(b"\x00" * 4096)
        raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(models.joblib, "dump", dump_some)
        with pytest.raises(OSError, match="interrupted"):
            models.train_model("dga", seed=42, frames=frames)
    assert {p.name: p.read_bytes() for p in models_dir.iterdir()} == before
    models.load_model("dga", 42, verify=True)


def test_truncated_artifact_is_refused_before_unpickling(models_dir, trained, monkeypatch):
    _save(trained)
    path = models_dir / "dga_seed42.joblib"
    _truncate(path)
    unpickled = _record_unpickling(monkeypatch)
    with pytest.raises(models.ModelIntegrityError,
                       match=r"file is \d+ bytes but its sidecar records \d+") as info:
        models.load_model("dga", 42)
    assert unpickled == []
    assert str(info.value).startswith(f"{path}: ") and RETRAIN in str(info.value)


def test_same_size_changed_bytes_fail_verify_before_unpickling(models_dir, trained, monkeypatch):
    _save(trained)
    path = models_dir / "dga_seed42.joblib"
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0xFF  # same size, different content
    path.write_bytes(bytes(data))
    unpickled = _record_unpickling(monkeypatch)
    with pytest.raises(models.ModelIntegrityError, match="SHA-256 does not match") as info:
        models.load_model("dga", 42, verify=True)
    assert unpickled == []
    assert RETRAIN in str(info.value)


def test_default_load_does_not_hash(models_dir, trained, monkeypatch):
    _save(trained)

    def refuse(path):
        raise AssertionError("load_model hashed the file without verify=True")

    monkeypatch.setattr(models, "_file_digest", refuse)
    assert models.load_model("dga", 42)["seed"] == 42


def test_wrong_feature_order_fails_with_a_clear_message(models_dir, trained, monkeypatch):
    _save(trained)
    # As if features.py had been reordered after the model was trained.
    reordered = list(reversed(features.DGA_FEATURES["charstats"]))
    monkeypatch.setitem(features.DGA_FEATURES, "charstats", reordered)
    expected = ("feature order differs from the code: position 3 is 'digit_ratio' "
                "in the file but 'max_digit_run' in the extractor")
    with pytest.raises(models.ModelIntegrityError, match=re.escape(expected)) as info:
        models.load_model("dga", 42)
    assert "dga_seed42.joblib" in str(info.value) and RETRAIN in str(info.value)


def test_missing_artifact_keeps_its_old_error(models_dir):
    path = models_dir / "dga_seed42.joblib"
    with pytest.raises(FileNotFoundError) as info:
        models.load_model("dga", 42)
    assert str(info.value) == f"model not found: {path}; run scripts/train.py first"


def test_missing_sidecar_is_an_integrity_error(models_dir, trained):
    _save(trained)
    _sidecar_path(models_dir).unlink()
    with pytest.raises(models.ModelIntegrityError, match="sidecar is missing") as info:
        models.load_model("dga", 42)
    assert RETRAIN in str(info.value)


def test_model_type_and_seed_must_match_the_request(models_dir, trained):
    _save(trained)
    for suffix in (".joblib", ".json"):
        source = (models_dir / "dga_seed42").with_suffix(suffix)
        (models_dir / "dga_seed43").with_suffix(suffix).write_bytes(source.read_bytes())
        (models_dir / "phish_host_seed42").with_suffix(suffix).write_bytes(source.read_bytes())
    with pytest.raises(models.ModelIntegrityError, match="sidecar seed is 42, expected 43"):
        models.load_model("dga", 43)
    with pytest.raises(models.ModelIntegrityError,
                       match="sidecar model_type is 'dga', expected 'phish_host'") as info:
        models.load_model("phish_host", 42)
    assert "--models phish_host --seeds 42" in str(info.value)
    # A sidecar edited to agree still cannot vouch for the artefact inside.
    sidecar = json.loads(_sidecar_path(models_dir, 43).read_text(encoding="utf-8"))
    _sidecar_path(models_dir, 43).write_text(json.dumps({**sidecar, "seed": 43}),
                                             encoding="utf-8")
    with pytest.raises(models.ModelIntegrityError, match="artefact seed is 42, expected 43"):
        models.load_model("dga", 43)


def test_other_sklearn_version_warns_but_loads(models_dir, trained):
    sidecar = _save(trained)
    _sidecar_path(models_dir).write_text(
        json.dumps({**sidecar, "sklearn_version": "0.0.1"}), encoding="utf-8")
    with pytest.warns(UserWarning, match=r"scikit-learn 0\.0\.1"):
        model = models.load_model("dga", 42)
    assert model["model_type"] == "dga"


def test_backfill_makes_an_old_style_sidecar_load(models_dir, trained):
    _save(trained)
    old = _make_old_style(models_dir)
    with pytest.raises(models.ModelIntegrityError, match="--backfill"):
        models.load_model("dga", 42)

    written = models.backfill_sidecar("dga", 42)
    path = models_dir / "dga_seed42.joblib"
    on_disk = json.loads(_sidecar_path(models_dir).read_text(encoding="utf-8"))
    assert on_disk == written
    assert written["artifact_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert written["artifact_bytes"] == path.stat().st_size
    assert {key: written[key] for key in old} == old  # existing keys are kept
    assert models.load_model("dga", 42, verify=True)["seed"] == 42


def test_backfill_refuses_an_artifact_that_does_not_unpickle(models_dir, trained):
    _save(trained)
    _make_old_style(models_dir)
    before = _sidecar_path(models_dir).read_bytes()
    _truncate(models_dir / "dga_seed42.joblib")
    with pytest.raises(models.ModelIntegrityError, match="cannot be unpickled"):
        models.backfill_sidecar("dga", 42)
    assert _sidecar_path(models_dir).read_bytes() == before


def test_train_backfill_covers_every_saved_artifact(models_dir, trained, monkeypatch, capsys):
    for seed in (42, 43, 44):
        _save(trained, seed)
        _make_old_style(models_dir, seed)
    _truncate(models_dir / "dga_seed44.joblib")

    def refuse(*args, **kwargs):
        raise AssertionError("--backfill must not train")

    monkeypatch.setattr(train.models, "train_model", refuse)
    assert train.main(["--backfill"]) == 1  # seed 44 is broken
    assert "seed 44: not backfilled" in capsys.readouterr().out
    for seed in (42, 43):
        assert models.load_model("dga", seed, verify=True)["seed"] == seed
    with pytest.raises(models.ModelIntegrityError):
        models.load_model("dga", 44)


def test_skip_existing_trains_only_missing_or_broken_models(models_dir, trained, monkeypatch):
    for seed in (42, 43, 45):
        _save(trained, seed)
    _truncate(models_dir / "dga_seed43.joblib")  # broken; seed 44 is missing
    # Seed 45 keeps its size but one byte changed: only the hash check finds it.
    path = models_dir / "dga_seed45.joblib"
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0xFF
    path.write_bytes(bytes(data))
    calls: list[tuple[str, int]] = []
    monkeypatch.setattr(train.models, "train_model",
                        lambda name, seed: calls.append((name, seed)))
    argv = ["--models", "dga", "--seeds", "42", "43", "44", "45", "--skip-existing"]
    assert train.main(argv) == 0
    assert calls == [("dga", 43), ("dga", 44), ("dga", 45)]

    calls.clear()
    assert train.main(argv[:-1]) == 0  # without the flag every seed is trained
    assert calls == [("dga", 42), ("dga", 43), ("dga", 44), ("dga", 45)]


@pytest.fixture(scope="module")
def forest_and_rows():
    """A forest of 300 trees (the project's settings) and a few thousand rows."""
    rng = np.random.RandomState(1)
    x_train = rng.normal(size=(1500, 12))
    y_train = (x_train[:, 0] + x_train[:, 1] * x_train[:, 2]
               + rng.normal(size=1500) > 0).astype(int)
    forest = RandomForestClassifier(**{**config.RF_PARAMS, "random_state": 42})
    forest.fit(x_train, y_train)
    return forest, rng.normal(size=(3000, 12))


def test_predict_proba_is_bit_identical_and_matches_sklearn(forest_and_rows):
    forest, rows = forest_and_rows
    runs = [models._predict_proba(forest, rows) for _ in range(10)]
    for run in runs[1:]:
        assert np.array_equal(run, runs[0])
    assert runs[0].dtype == np.float64 and runs[0].shape == (len(rows),)
    assert np.max(np.abs(runs[0] - forest.predict_proba(rows)[:, 1])) <= 1e-12
    # Input is validated once: memory layout and dtype do not change a bit.
    assert np.array_equal(models._predict_proba(forest, np.asfortranarray(rows)), runs[0])
    assert np.array_equal(models._predict_proba(forest, rows.tolist()), runs[0])
    with pytest.raises(ValueError, match="features"):
        models._predict_proba(forest, rows[:, :5])


def test_score_batches_do_not_change_a_bit(forest_and_rows, monkeypatch):
    forest, rows = forest_and_rows

    class Extractor:  # stand-in: the value is the row number
        def extract_many(self, values):
            return rows[[int(value) for value in values]]

    model = {"extractor": Extractor(), "forest": forest}
    monkeypatch.setattr(models, "SCORE_CHUNK", 7)
    values = [str(i) for i in range(50)]
    assert np.array_equal(models.score(model, values),
                          models._predict_proba(forest, rows[:50]))
