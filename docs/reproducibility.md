# Reproducibility runbook

This document is the short version of how to rebuild DomainGuard from a clean
clone: what is pinned, what needs the network, what is generated locally, and
what to check when a run fails.

It describes **reproducibility**, not a fully offline or bit-for-bit hermetic
distribution. The raw data is not committed; the committed snapshot descriptor
lets a clone fetch the exact source versions on any later date.

## Requirements

- Python **3.14** (the version used by the current results and CI).
- Network access for the first install and data download.
- Several GB of free disk for raw data, processed splits and model artefacts.
- Time: about 30 minutes to train five seeds and about 3.7 hours for the full
  evaluation on the machine that produced the current results.

## What is committed

- Code, tests, documentation and generated figures.
- `snapshots/2026-11-30.json`: source versions, URLs, sizes and SHA-256 hashes.
- `domainguard/dga/wordlist.txt`: the The Unlicense word list used by the DGA
  generators.

## What is not committed

- `data/raw/`, `data/processed/`, `data/sim/` and `data/manifest.json`.
- Trained models under `data/models/`.
- `results_raw/` and raw DNS logs.

These are gitignored. The snapshot descriptor is the committed record of what
the download step should produce.

## Clean rebuild

Windows:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .

.\.venv\Scripts\python.exe -m domainguard.data.download --all --snapshot snapshots/2026-11-30.json
.\.venv\Scripts\python.exe -m domainguard.data.build --snapshot snapshots/2026-11-30.json
.\.venv\Scripts\python.exe -m scripts.train
.\.venv\Scripts\python.exe -m scripts.evaluate
.\.venv\Scripts\python.exe -m scripts.make_report
```

Linux or macOS: use `.venv/bin/python` in place of
`.\.venv\Scripts\python.exe`.

The `download` and `build` commands also accept no `--snapshot`; they then use
the newest dated descriptor in `snapshots/`. Naming the file explicitly makes a
run easier to audit.

Expected checkpoints:

- `download` reports six verified sources and writes `data/manifest.json`.
- `build` prints `verified 6 sources against snapshot 2026-11-30`.
- Each split has 105,000 training and 22,500 validation/test rows per class,
  unless the descriptor or the cleaning logic changes.
- `train` writes models and sidecars under `data/models/`.
- `evaluate` overwrites `docs/results.md` and `docs/figures/*.png`.
- `make_report` exits successfully only when every expected report section and
  at least five figures exist.

## Network access

The first `pip install` needs PyPI unless the packages are already installed or
available from a local wheel cache.

The first `download --all` needs access to:

| Source | Hosts |
|---|---|
| Tranco metadata and lists | `tranco-list.eu` |
| Phishing.Database at the pinned commit | `raw.githubusercontent.com` |
| ExtraHop pointer and LFS object | `raw.githubusercontent.com`, `github.com`, and the media host GitHub returns |
| Word list, only if missing or forced | `raw.githubusercontent.com` |

The word list is committed, so a normal fresh clone verifies it locally and does
not download it.

No network is needed for:

- `build`, `train`, `evaluate` and `make_report` once the raw data is present;
- `check`, `scan`, the simulator and the Flask demo;
- the test suite, where network access is blocked;
- another `download --all` when every raw file and its manifest entry already
  match the snapshot. The files are verified locally and skipped.

If another machine has already downloaded the same snapshot, copying `data/raw/`
and `data/manifest.json` lets the second machine skip the download step.
`build` still re-hashes every file against the snapshot before reading it.

## Failure behaviour

A mismatch is a hard error, not a fallback:

- A changed source file stops `download` with the expected and received size or
  SHA-256.
- An existing `data/raw` file is only accepted when it matches both the manifest
  and the snapshot.
- `build` refuses to split data whose hash, size, Tranco list ID,
  Phishing.Database commit or ExtraHop LFS oid differs from the descriptor.
- There is no fallback to Tranco `latest`, a GitHub `master` branch or a floating
  LFS pointer.

Recovery options:

```powershell
# Re-fetch every pinned source after an upstream or local mismatch.
.\.venv\Scripts\python.exe -m domainguard.data.download --all --force --snapshot snapshots/2026-11-30.json

# Rebuild after replacing stale raw data or deleting data/processed.
.\.venv\Scripts\python.exe -m domainguard.data.build --snapshot snapshots/2026-11-30.json
```

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m scripts.make_report
```

The test suite is offline by design. The download tests replace network calls
with local fixtures; the integration tests skip when `data/` or trained models
are absent.

A clean-clone check is the strongest end-to-end test:

```powershell
git clone <repository-url> <temporary-directory>
cd <temporary-directory>
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m domainguard.data.download --all --snapshot snapshots/2026-11-30.json
.\.venv\Scripts\python.exe -m domainguard.data.build --snapshot snapshots/2026-11-30.json
```

That check has been run successfully on Windows: all six sources matched and
the expected splits were built. The Linux CI job runs the offline test suite; it
does not run the full download, training or evaluation pipeline.

## Changing the snapshot

Snapshots are dated and immutable:

1. Create a new file such as `snapshots/YYYY-MM-DD.json`; never edit a snapshot
   that has already produced published results.
2. Record the exact source versions, sizes and hashes.
3. Run download, build, training and evaluation from that file.
4. Commit the new descriptor **and** the regenerated `docs/results.md` and
   figures.
5. State in `docs/decisions.md` why the snapshot changed.

The report records the descriptor name and SHA-256, so a results table can
always be tied to the source bytes that produced it.

## Known limits

- The upstream files are not bundled. If a pinned upstream object is deleted or
  blocked, the run fails loudly; it cannot reconstruct that source from the
  descriptor alone.
- Exact floating-point scores and figure pixels can vary slightly with platform,
  BLAS/thread order and plotting libraries. Data, splits, seeds and package
  versions are fixed; the published metrics should match to the shown precision.
- The sample DNS log is from an earlier simulator run and is for demonstration,
  not measurement.
- No trained model is committed. `check`, `scan` and the web demo require the
  training step (or model files supplied separately).
