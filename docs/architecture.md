# Architecture

DomainGuard is a text-only scoring pipeline. Nothing in the scoring path makes
a network request: the public suffix list is bundled with `tldextract`, and no
DNS, HTTP or WHOIS lookup is performed on submitted strings.

```mermaid
flowchart LR
    S[snapshots/YYYY-MM-DD.json<br/>committed pins] --> A[Public data sources]
    A --> B[data/download.py<br/>pinned download + manifest]
    S --> C
    B --> C[data/build.py<br/>verify, clean, dedupe, group split]
    C --> D[features.py + ngram.py<br/>named feature groups]
    D --> E[models.py<br/>3 random forests]
    E --> F[thresholds.py<br/>benign validation FPR]
    F --> G[CLI: check / scan / simulate]
    F --> H[Flask demo: /check /scan]
    C --> I[simulate_dns.py<br/>test-partition log]
    I --> G
    I --> H
    E --> J[scripts/evaluate.py<br/>results.md + figures]
    K[ExtraHop external sample] -. test only .-> J
```

## Components

| Component | Purpose |
|---|---|
| `normalize.py` | One canonical parser (host, registered domain, SLD, TLD, path, query, flags). An unrecognised last label is treated as the suffix. Never raises. |
| `features.py` | Fixed-order numeric features in named groups so ablations can drop a group. |
| `ngram.py` | Add-one-smoothed character trigram score; out-of-fold for benign training rows, with hosts of one domain held out together. |
| `models.py` | Train/save/load/score three random forests. Artifacts store feature order, thresholds and metadata sidecars. |
| `thresholds.py` | 1% and 0.1% FPR thresholds chosen on benign validation scores; flag when `score >= threshold`. |
| `dga/generators.py` | Five output-shape families, seeded and collision-checked against benign data. |
| `dga/evasion_generators.py` | Evaluation-only string recipes. |
| `data/snapshot.py` | Load, validate and verify a committed snapshot descriptor. |
| `data/download.py` | Idempotent, snapshot-pinned downloads with a manifest (URL, time, size, SHA-256, rows, commit SHAs). |
| `data/build.py` | Raw-data verification, cleaning, Tranco overlap removal, free-host flags, grouped 70/15/15 splits. |
| `data/simulate_dns.py` | Labelled Zeek TSV log built only from held-out test hostnames and DGA names. |
| `scanner/` | Streaming Zeek TSV/JSON and CSV parsers; hostname scoring and client ranking with a minimum-evidence rule. |
| `web/` | Two-page Flask demo with CSRF tokens and a 20 MB upload cap. |

## Models

| Name | Input | Feature groups | Role |
|---|---|---|---|
| `phish_host` | Host name only; path and query are blanked | length, charstats, keywords, brand, ngram, subdomain, flags | Primary deployed model |
| `phish_full` | Host + path/query | all groups above plus path | Comparison model; path confound warning |
| `dga` | Second-level label only (no TLD) | length, charstats, ngram | DGA detection and external test alignment |

## Data flow notes

- Model files are verified against their sidecar on load, and file writes in
  `models` and `download` are atomic.
- The snapshot descriptor is committed; raw data and models are not. The
  downloader never follows `latest`/`master`, and the builder re-hashes
  `data/raw` before it reads a single row.

- Benign rows for the phishing models are hostnames from the Tranco list that
  keeps subdomains. The DGA benign side uses labels from the main Tranco list.
- The CLI, web checker and scanner pass the hostname to the phishing models.
  The scanner gives the DGA model each registered domain's label and counts each
  flagged registered domain once per client.
- Scoring runs in batches of 10,000 values, so memory does not grow with the
  size of a log.
- Splits are grouped by registered domain: a domain cannot appear in both train
  and test.
- The DGA benign side is drawn from the Tranco train partition; the ExtraHop
  dataset is used only as an external test and never touches training.
- NXDOMAIN rate is computed by the scanner for display only. It is not a
  feature, not part of ranking, and not part of any accuracy number.
- Uploaded DNS logs are processed in a temporary directory that is removed
  before the response is returned.
