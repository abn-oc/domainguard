"""Train the three detectors with the configured seeds.

--skip-existing keeps every model whose saved artefact passes
load_model(verify=True) and trains only the missing or broken ones, so an
interrupted run can be resumed. --backfill trains nothing: it records the
hash and size of every saved artefact in its sidecar, so models trained
before load_model checked them keep loading.
"""

from __future__ import annotations

import argparse
import time

from domainguard import config, models
from domainguard.models import MODEL_TYPES


def training_reason(name: str, seed: int) -> str | None:
    """Why a model has to be trained, or None when its saved artefact verifies.

    This unpickles the whole model (load_model with verify=True also hashes
    the file and checks the feature order), so it is as slow as loading it.
    The model is dropped when the function returns.
    """
    try:
        models.load_model(name, seed, verify=True)
    except FileNotFoundError:
        return "no saved model"
    except models.ModelIntegrityError as exc:
        return str(exc)
    return None


def backfill(names) -> int:
    """Backfill the sidecar of every saved artefact of the given models.

    A broken artefact is reported and skipped, so one bad file does not stop
    the others. Returns the exit code: 1 if any artefact failed, else 0.
    """
    found = failed = 0
    for name in names:
        for seed in models.saved_seeds(name):
            found += 1
            try:
                models.backfill_sidecar(name, seed)
            except models.ModelIntegrityError as exc:
                failed += 1
                print(f"[{name}] seed {seed}: not backfilled: {exc}", flush=True)
            else:
                print(f"[{name}] seed {seed}: sidecar records the artefact's hash and size",
                      flush=True)
    if not found:
        print(f"no saved models in {config.MODELS_DIR}")
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", nargs="+", choices=MODEL_TYPES,
                        default=list(MODEL_TYPES))
    parser.add_argument("--seeds", nargs="+", type=int, default=list(config.SEEDS))
    parser.add_argument("--quick", action="store_true",
                        help="train only seed 42 (for smoke tests)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--skip-existing", action="store_true",
                      help="train only models whose saved artefact is missing or "
                           "fails verification")
    mode.add_argument("--backfill", action="store_true",
                      help="add hash and size to the sidecar of every saved artefact "
                           "of --models (any seed), then exit without training")
    args = parser.parse_args(argv)
    if args.backfill:
        return backfill(args.models)
    seeds = [config.SEED] if args.quick else args.seeds

    started = time.time()
    for name in args.models:
        for seed in seeds:
            if args.skip_existing:
                reason = training_reason(name, seed)
                if reason is None:
                    print(f"[{name}] seed {seed}: saved model verifies, skipped", flush=True)
                    continue
                print(f"[{name}] seed {seed}: training ({reason})", flush=True)
            else:
                print(f"[{name}] seed {seed}", flush=True)
            models.train_model(name, seed)
    print(f"training completed in {time.time() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
