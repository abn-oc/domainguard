"""Train, save, load, score and explain the three random-forest detectors.

A saved model is two files: the artefact ``<name>_seed<seed>.joblib`` and a
JSON sidecar next to it that records the artefact's SHA-256 and size, its
identity (model type, seed, feature names) and how it was trained. Both are
written to a temporary file and renamed into place, and ``load_model`` refuses
an artefact that does not match its sidecar or the current feature code.
"""

from __future__ import annotations

import hashlib
import json
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils import check_array

from . import config
from .features import (
    DGA_FEATURES,
    DGA_GROUPS,
    PHISH_FEATURES,
    PHISH_GROUPS,
    DgaFeatureExtractor,
    FeatureExtractor,
)
from .fileio import atomic_open, atomic_write_text
from .ngram import CharTrigram, out_of_fold_scores
from .normalize import normalize
from .thresholds import select_thresholds

MODEL_TYPES = ("phish_host", "phish_full", "dga")
SCORE_CHUNK = 10_000  # rows per batch, so peak memory does not grow with input


class ModelIntegrityError(Exception):
    """A saved model does not match its sidecar or the current feature code.

    The message names the file and the command that fixes it.
    """


def _manifest_hash() -> str:
    if not config.MANIFEST_PATH.exists():
        return "none"
    return hashlib.sha256(config.MANIFEST_PATH.read_bytes()).hexdigest()


def _snapshot_info() -> dict | None:
    """The snapshot recorded by the build that produced the processed splits."""
    path = config.PROCESSED_DIR / "build_meta.json"
    if not path.exists():
        return None
    try:
        meta = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    snapshot = meta.get("snapshot")
    return snapshot if isinstance(snapshot, dict) else None


def _model_path(name: str, seed: int) -> Path:
    return config.MODELS_DIR / f"{name}_seed{seed}.joblib"


def saved_seeds(name: str) -> list[int]:
    """Seeds that have a saved artefact for model ``name``, ascending."""
    prefix = f"{name}_seed"
    seeds = []
    for path in config.MODELS_DIR.glob(f"{prefix}*.joblib"):
        suffix = path.stem[len(prefix):]
        if suffix.isascii() and suffix.isdigit():
            seeds.append(int(suffix))
    return sorted(seeds)


def _retrain_command(name: str, seed: int) -> str:
    return f"python -m scripts.train --models {name} --seeds {seed}"


def _integrity_error(path: Path, problem: str, name: str, seed: int,
                     backfill: bool = False) -> ModelIntegrityError:
    """An error that says which file is wrong, how, and what fixes it."""
    fix = f"run: {_retrain_command(name, seed)}"
    if backfill:
        fix = (f"run: python -m scripts.train --backfill "
               f"(or retrain: {_retrain_command(name, seed)})")
    return ModelIntegrityError(f"{path}: {problem}. To fix, {fix}")


def _file_digest(path: Path) -> tuple[str, int]:
    """SHA-256 (hex) and size in bytes of a file, read in 1 MB chunks."""
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _write_sidecar(path: Path, sidecar: dict) -> None:
    atomic_write_text(path.with_suffix(".json"), json.dumps(sidecar, indent=2, sort_keys=True))


def _save_artifact(artifact: dict, sidecar: dict) -> dict:
    """Write the artefact, then its sidecar; return the sidecar as written.

    Each file goes to a temporary name and is renamed over the old one only
    once it is complete, so an interrupted save leaves the previous model (or
    nothing) in place. If the process stops between the two renames, the old
    sidecar no longer describes the new artefact, and load_model rejects the
    pair by size (or by hash with ``verify=True``) instead of using it.
    """
    path = _model_path(artifact["model_type"], artifact["seed"])
    with atomic_open(path, "wb") as handle:
        joblib.dump(artifact, handle, compress=3)
    sha256, size = _file_digest(path)
    sidecar = {**sidecar, "artifact_sha256": sha256, "artifact_bytes": size}
    _write_sidecar(path, sidecar)
    return sidecar


def _groups_for(name: str) -> tuple[str, ...]:
    if name == "phish_host":
        return tuple(g for g in PHISH_FEATURES if g != "path")
    if name == "phish_full":
        return PHISH_GROUPS
    if name == "dga":
        return DGA_GROUPS
    raise ValueError(f"unknown model: {name}")


def _feature_names(groups, name: str) -> list[str]:
    table = DGA_FEATURES if name == "dga" else PHISH_FEATURES
    return [feature for group in groups for feature in table[group]]


def _oof_features(name: str, train_df: pd.DataFrame, val_df: pd.DataFrame,
                  test_df: pd.DataFrame, groups, seed: int, forest):
    """Build train/val/test matrices, with train n-gram scores out of fold."""
    if name == "dga":
        train_values = train_df["domain"].tolist()
        val_values = val_df["domain"].tolist()
        test_values = test_df["domain"].tolist()
        benign_indices = [i for i, label in enumerate(train_df["label"]) if label == 0]
        benign_names = [str(train_values[i]) for i in benign_indices]
        oof = out_of_fold_scores(benign_names, seed=seed)
        full = CharTrigram.fit(benign_names)
        sld_train = [0.0] * len(train_values)
        benign_index_set = set(benign_indices)
        for position, row_index in enumerate(benign_indices):
            sld_train[row_index] = oof[position]
        for i, value in enumerate(train_values):
            if i not in benign_index_set:
                sld_train[i] = full.score(value)
        extractor = DgaFeatureExtractor(groups=groups, ngram_sld=full)
        x_train = extractor.extract_many(train_values, sld_scores=sld_train)
        x_val = extractor.extract_many(val_values)
        x_test = extractor.extract_many(test_values)
        return extractor, x_train, x_val, x_test, {"sld": full, "host": None}

    train_values = train_df["raw_url"].tolist()
    val_values = val_df["raw_url"].tolist()
    test_values = test_df["raw_url"].tolist()
    norms = [normalize(value) for value in train_values]
    benign_indices = [i for i, label in enumerate(train_df["label"]) if label == 0]
    benign_domains = [norms[i].registered_domain for i in benign_indices]
    benign_hosts = [norms[i].host for i in benign_indices]
    # Several hosts can share a domain: count each domain's SLD once, and hold
    # all of a domain's hosts out together.
    sld_by_domain = {norms[i].registered_domain: norms[i].sld_label for i in benign_indices}
    benign_slds = list(sld_by_domain.values())
    oof_by_domain = dict(zip(sld_by_domain, out_of_fold_scores(benign_slds, seed=seed)))
    oof_sld = [oof_by_domain[domain] for domain in benign_domains]
    oof_host = out_of_fold_scores(benign_hosts, seed=seed, groups=benign_domains)
    full_sld = CharTrigram.fit(benign_slds)
    full_host = CharTrigram.fit(benign_hosts)
    sld_train = [full_sld.score(norm.sld_label) for norm in norms]
    host_train = [full_host.score(norm.host) for norm in norms]
    for position, row_index in enumerate(benign_indices):
        sld_train[row_index] = oof_sld[position]
        host_train[row_index] = oof_host[position]
    extractor = FeatureExtractor(groups=groups, ngram_sld=full_sld, ngram_host=full_host)
    x_train = extractor.extract_many(train_values, sld_train, host_train, norms)
    x_val = extractor.extract_many(val_values)
    x_test = extractor.extract_many(test_values)
    return extractor, x_train, x_val, x_test, {"sld": full_sld, "host": full_host}


def train_model(name: str, seed: int = config.SEED,
                groups: tuple[str, ...] | None = None,
                save: bool = True, frames: dict[str, pd.DataFrame] | None = None) -> dict:
    """Train one random forest, set thresholds on validation, save artifacts.

    With ``save=True`` the artefact is written first and its sidecar second,
    each atomically (see _save_artifact).
    """
    if name not in MODEL_TYPES:
        raise ValueError(f"unknown model: {name}")
    groups = _groups_for(name) if groups is None else tuple(groups)
    prefix = "phish" if name.startswith("phish") else "dga"
    if frames is None:
        train_df = pd.read_pickle(config.PROCESSED_DIR / f"{prefix}_train.pkl")
        val_df = pd.read_pickle(config.PROCESSED_DIR / f"{prefix}_val.pkl")
        test_df = pd.read_pickle(config.PROCESSED_DIR / f"{prefix}_test.pkl")
    else:
        train_df, val_df, test_df = frames["train"], frames["val"], frames["test"]

    extractor, x_train, x_val, x_test, ngrams = _oof_features(
        name, train_df, val_df, test_df, groups, seed, None
    )
    params = dict(config.RF_PARAMS)
    params["random_state"] = seed
    forest = RandomForestClassifier(**params)
    forest.fit(x_train, train_df["label"].to_numpy())

    # The same summation as score(), so a validation score and a later score
    # of the same row are equal to the last bit, including one at a threshold.
    val_scores = _predict_proba(forest, x_val)
    thresholds = select_thresholds(val_scores[val_df["label"].to_numpy() == 0])
    feature_names = _feature_names(groups, name)

    artifact = {
        "model_type": name,
        "seed": seed,
        "groups": groups,
        "feature_names": feature_names,
        "forest": forest,
        "ngram_sld": ngrams["sld"].to_dict() if ngrams["sld"] else None,
        "ngram_host": ngrams["host"].to_dict() if ngrams["host"] else None,
        "thresholds": thresholds,
    }
    sidecar = {
        "model_type": name,
        "feature_names": feature_names,
        "groups": list(groups),
        "thresholds": thresholds,
        "hyperparameters": params,
        "seed": seed,
        "data_manifest_hash": _manifest_hash(),
        "data_snapshot": _snapshot_info(),
        "sklearn_version": sklearn.__version__,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "train_rows": len(train_df),
        "validation_rows": len(val_df),
        "test_rows": len(test_df),
    }
    if save:
        # Only a saved model has a file to hash, so only then does the
        # returned sidecar carry artifact_sha256 and artifact_bytes.
        sidecar = _save_artifact(artifact, sidecar)
    print(f"  trained {name} seed={seed}: {x_train.shape}, "
          f"FPR@1%={thresholds['validation_fpr_1pct']:.4f}, "
          f"FPR@0.1%={thresholds['validation_fpr_0p1pct']:.4f}")
    return {"artifact": artifact, "sidecar": sidecar, "x_test": x_test,
            "test_labels": test_df["label"].to_numpy()}


def _read_sidecar(name: str, seed: int) -> tuple[Path, dict]:
    """Return the artefact path and its parsed sidecar.

    A missing artefact raises FileNotFoundError with the message callers have
    always seen; a missing or unreadable sidecar is an integrity error.
    """
    path = _model_path(name, seed)
    if not path.exists():
        raise FileNotFoundError(f"model not found: {path}; run scripts/train.py first")
    sidecar_path = path.with_suffix(".json")
    try:
        sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise _integrity_error(sidecar_path, "sidecar is missing", name, seed) from None
    except ValueError as exc:  # bad JSON or bad UTF-8
        raise _integrity_error(sidecar_path, f"sidecar is not valid JSON ({exc})",
                               name, seed) from exc
    if not isinstance(sidecar, dict):
        raise _integrity_error(sidecar_path, "sidecar is not a JSON object", name, seed)
    return path, sidecar


def _check_identity(path: Path, record: dict, what: str, name: str, seed: int) -> None:
    """The sidecar or artefact must name the model and seed that were asked for."""
    for key, expected in (("model_type", name), ("seed", seed)):
        if record.get(key) != expected:
            raise _integrity_error(
                path, f"{what} {key} is {record.get(key)!r}, expected {expected!r}", name, seed)


def _check_file(path: Path, sidecar: dict, name: str, seed: int, verify: bool) -> None:
    """Compare the artefact on disk with its sidecar, without unpickling it."""
    sidecar_path = path.with_suffix(".json")
    if "artifact_sha256" not in sidecar or "artifact_bytes" not in sidecar:
        raise _integrity_error(
            sidecar_path, "sidecar has no artifact_sha256/artifact_bytes "
            "(it was written before models were checked)", name, seed, backfill=True)
    _check_identity(sidecar_path, sidecar, "sidecar", name, seed)
    size = path.stat().st_size
    if size != sidecar["artifact_bytes"]:
        raise _integrity_error(
            path, f"file is {size} bytes but its sidecar records {sidecar['artifact_bytes']} "
            "(truncated or replaced)", name, seed)
    if verify and _file_digest(path)[0] != sidecar["artifact_sha256"]:
        raise _integrity_error(
            path, "SHA-256 does not match its sidecar (the file changed after training)",
            name, seed)


def _unpickle(path: Path, name: str, seed: int) -> dict:
    """joblib.load, with any failure to read the file reported as an integrity error."""
    try:
        artifact = joblib.load(path)
    except MemoryError:
        raise
    except Exception as exc:
        raise _integrity_error(path, f"cannot be unpickled ({type(exc).__name__}: {exc})",
                               name, seed) from exc
    if not isinstance(artifact, dict):
        raise _integrity_error(path, "does not hold a model dictionary", name, seed)
    return artifact


def _extractor_for(artifact: dict):
    """Rebuild the feature extractor from the groups and n-grams in an artefact."""
    ngram_sld = (CharTrigram.from_dict(artifact["ngram_sld"])
                 if artifact.get("ngram_sld") else None)
    ngram_host = (CharTrigram.from_dict(artifact["ngram_host"])
                  if artifact.get("ngram_host") else None)
    if artifact["model_type"] == "dga":
        return DgaFeatureExtractor(artifact["groups"], ngram_sld)
    return FeatureExtractor(artifact["groups"], ngram_sld, ngram_host)


def _feature_mismatch(saved: list[str], expected: list[str]) -> str | None:
    """Describe the first difference between two feature-name lists, or None."""
    for position, (in_file, in_code) in enumerate(zip(saved, expected)):
        if in_file != in_code:
            return (f"feature order differs from the code: position {position} is "
                    f"{in_file!r} in the file but {in_code!r} in the extractor")
    if len(saved) != len(expected):
        return (f"feature count differs from the code: {len(saved)} in the file, "
                f"{len(expected)} in the extractor")
    return None


def _check_artifact(path: Path, artifact: dict, name: str, seed: int):
    """Check an unpickled artefact's identity and feature order; return its extractor.

    The forest only knows column positions. If features.py has been reordered
    since training, every score would silently use the wrong columns, so the
    saved names must equal the names the rebuilt extractor produces, in order.
    """
    _check_identity(path, artifact, "artefact", name, seed)
    try:
        extractor = _extractor_for(artifact)
    except (KeyError, TypeError) as exc:
        raise _integrity_error(path, f"cannot rebuild its feature extractor ({exc!r})",
                               name, seed) from exc
    problem = _feature_mismatch(list(artifact.get("feature_names") or []),
                                extractor.feature_names)
    if problem:
        raise _integrity_error(path, problem, name, seed)
    return extractor


def load_model(name: str, seed: int = config.SEED, verify: bool = False) -> dict:
    """Load a saved model, check it against its sidecar, rebuild its extractor.

    Checks, in order: the sidecar exists and records the artefact's hash and
    size; it names this model and seed; the file size matches, so a truncated
    file is refused before it is unpickled; with ``verify=True`` the SHA-256
    matches too (this reads the whole file, so it is off by default); after
    unpickling, the artefact names this model and seed and its feature order
    equals what the current code builds. A different scikit-learn version
    only warns: trees usually load and score the same after an upgrade, and
    retraining every seed takes a long time.

    Every failure raises ModelIntegrityError naming the file and the command
    that fixes it. A missing artefact still raises FileNotFoundError.

    These checks catch truncation, corruption and mix-ups, not tampering:
    anyone who can replace the artefact can rewrite its sidecar too, and
    unpickling runs code. Only load models you trained yourself.
    """
    path, sidecar = _read_sidecar(name, seed)
    _check_file(path, sidecar, name, seed, verify)
    trained_with = sidecar.get("sklearn_version", "an unrecorded version")
    if trained_with != sklearn.__version__:
        warnings.warn(f"{path} was trained with scikit-learn {trained_with}, but "
                      f"{sklearn.__version__} is installed; scores may differ. "
                      f"To retrain, run: {_retrain_command(name, seed)}", stacklevel=2)
    artifact = _unpickle(path, name, seed)
    artifact["extractor"] = _check_artifact(path, artifact, name, seed)
    return artifact


def backfill_sidecar(name: str, seed: int) -> dict:
    """Add artifact_sha256 and artifact_bytes to a sidecar written before they existed.

    The artefact must first unpickle and pass the same identity and feature
    order checks as load_model, so backfilling never vouches for a file that
    would be refused anyway. A sidecar that already has the fields is only
    verified: if the file no longer matches, it changed after training, and
    rewriting the hash would hide that. Returns the sidecar as written.
    """
    path, sidecar = _read_sidecar(name, seed)
    if "artifact_sha256" in sidecar and "artifact_bytes" in sidecar:
        _check_file(path, sidecar, name, seed, verify=True)
        return sidecar
    _check_identity(path.with_suffix(".json"), sidecar, "sidecar", name, seed)
    artifact = _unpickle(path, name, seed)
    _check_artifact(path, artifact, name, seed)
    sha256, size = _file_digest(path)
    sidecar.update(artifact_sha256=sha256, artifact_bytes=size,
                   feature_names=list(artifact["feature_names"]))
    _write_sidecar(path, sidecar)
    return sidecar


def _as_tree_input(forest, X) -> np.ndarray:
    """Validate X once, as the forest's own predict_proba does.

    Trees need float32 rows; C order keeps each row contiguous. Checking here
    lets every tree skip its own check (``check_input=False``).
    """
    X = check_array(X, dtype=np.float32, order="C")
    if X.shape[1] != forest.n_features_in_:
        raise ValueError(f"X has {X.shape[1]} features, but the forest expects "
                         f"{forest.n_features_in_}")
    return X


def _tree_class1(tree, X: np.ndarray) -> np.ndarray:
    return tree.predict_proba(X, check_input=False)[:, 1]


def _predict_proba(forest, X) -> np.ndarray:
    """Class-1 probabilities that are bit-identical between calls.

    RandomForestClassifier.predict_proba adds each tree's vote into one array
    from several threads, in whatever order the threads finish. Floating-point
    addition is not associative, so the same row could score differently in
    the last bit from one call to the next (docs/decisions.md, item 28). Here
    the trees still run in joblib threads, but their votes are added in
    estimator order and then divided by the number of trees, as sklearn does.
    A row's sum depends only on that row, so batching cannot change it either.

    A stand-in model without ``estimators_`` (as used in tests) falls back to
    its own predict_proba.
    """
    trees = getattr(forest, "estimators_", None)
    if trees is None:
        return np.asarray(forest.predict_proba(X))[:, 1]
    X = _as_tree_input(forest, X)
    total = np.zeros(X.shape[0], dtype=np.float64)
    votes = joblib.Parallel(n_jobs=forest.n_jobs, require="sharedmem",
                            return_as="generator")(
        joblib.delayed(_tree_class1)(tree, X) for tree in trees)
    for vote in votes:  # the generator yields in submission (estimator) order
        total += vote
    total /= len(trees)
    return total


def score(model: dict, values) -> np.ndarray:
    """Probability scores for raw URLs (phish models) or labels (DGA model).

    Values are scored in batches of SCORE_CHUNK so peak memory does not grow
    with the input. Scores come from _predict_proba, so the same value gets
    the same score to the last bit on every call and in any batch.
    """
    values = [str(value) for value in values]
    extractor, forest = model["extractor"], model["forest"]
    parts = [_predict_proba(forest, extractor.extract_many(values[i:i + SCORE_CHUNK]))
             for i in range(0, len(values), SCORE_CHUNK)]
    return np.concatenate(parts) if parts else np.zeros(0)


def _path_class1(tree, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Nodes on one row's root-to-leaf path and the class-1 probability at each.

    sklearn stores class fractions in ``tree_.value`` in recent versions and
    (class-weighted) counts in older ones, so each node's values are divided
    by their total; either way the result is the node's class-1 probability.
    """
    # A child is always numbered after its parent, so sorting gives path order.
    path = np.sort(tree.decision_path(X, check_input=False).indices)
    values = tree.tree_.value[path, 0, :]
    totals = values.sum(axis=1)
    totals[totals == 0] = 1.0
    return path, values[:, 1] / totals


def explain(model: dict, raw: str, top: int | None = 5) -> dict:
    """Explain one score with per-feature contributions (Saabas tree paths).

    For each tree, follow the input's path from the root to its leaf. At each
    split, the change in class-1 probability from the parent to the child the
    input goes to is credited to the feature the split tests. The root's
    probability is the tree's bias. Bias and contributions are averaged over
    the trees. Every step of every path is counted exactly once, so
    ``bias + sum(all contributions) == score`` up to rounding.

    Unlike features_for_visualisation (value times global importance), this
    shows how much, and in which direction, each feature moved *this* score.
    It describes the model, not causes: a feature split on near the root can
    take credit that correlated features share, a known bias of the method.

    ``raw`` is what score() receives: the label for the dga model, the host
    or URL for a phishing model. Returns ``score``, ``bias`` and
    ``contributions``: (feature_name, feature_value, contribution) tuples,
    largest absolute contribution first, cut to ``top`` entries (None keeps
    every feature). ``feature_value`` is the extractor's value; the trees
    compare it as float32, as they do when scoring.

    The score adds each tree's own vote in estimator order, exactly as
    _predict_proba does, so it equals score(model, [raw])[0] to the last bit.
    It runs the trees one after another: for a single row, starting a thread
    pool costs more than the trees. A vote can differ from the normalised
    leaf probability in the last bit (recent sklearn returns the stored
    fraction without dividing by its total), which is why local accuracy
    holds to rounding rather than exactly.
    """
    forest = model["forest"]
    trees = forest.estimators_
    values = model["extractor"].extract_many([str(raw)])
    X = _as_tree_input(forest, values)
    contributions = np.zeros(X.shape[1], dtype=np.float64)
    bias = total = 0.0
    for tree in trees:
        path, class1 = _path_class1(tree, X)
        # np.add.at, because one path can split on the same feature twice.
        np.add.at(contributions, tree.tree_.feature[path[:-1]], np.diff(class1))
        bias += class1[0]
        total += _tree_class1(tree, X)[0]
    contributions /= len(trees)
    rows = [(name, float(value), float(contribution)) for name, value, contribution
            in zip(model["feature_names"], values[0], contributions)]
    rows.sort(key=lambda row: abs(row[2]), reverse=True)
    return {
        "score": float(total / len(trees)),
        "bias": float(bias / len(trees)),
        "contributions": rows if top is None else rows[:top],
    }


def features_for_visualisation(model: dict, raw: str) -> list[tuple[str, float]]:
    """Contribution estimates from global forest importances for one input."""
    extractor = model["extractor"]
    vector = extractor.extract_one(str(raw))
    importances = model["forest"].feature_importances_
    pairs = list(zip(model["feature_names"], vector, importances))
    pairs.sort(key=lambda item: item[1] * item[2], reverse=True)
    return [(name, float(value)) for name, value, _importance in pairs[:5]]
