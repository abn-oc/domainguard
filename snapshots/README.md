# Data snapshots

Each `YYYY-MM-DD.json` file pins the exact public data used for a build. The
files contain **no raw data** — only source versions, URLs, byte sizes and
SHA-256 hashes — so they are committed and pushed with the code. Together with
`data/manifest.json` (gitignored, written by the downloader) they are what makes
a clone on another machine rebuild the same dataset on any later date.

## What is pinned

| Source | Pin |
|---|---|
| Tranco main list | list ID, creation timestamp, download URL, size, SHA-256 |
| Tranco subdomain list | list ID, creation timestamp, download URL, size, SHA-256 |
| Phishing.Database (links and domains) | git commit, raw URL at that commit, size, SHA-256 |
| ExtraHop DGA dataset | git commit, LFS pointer URL, LFS oid and size, decompressed SHA-256 and row count |
| `dwyl/english-words` | git commit, raw URL, size, SHA-256 of CRLF-normalised bytes |

The word-list hash is line-ending independent because a git checkout may convert
it. The ExtraHop `lfs_oid` is the SHA-256 of the `.gz` object, while `sha256`
and `row_count` describe the decompressed JSON lines, matching the manifest.

## How it is used

```bash
# The newest file in this directory is used when --snapshot is omitted.
.venv/bin/python -m domainguard.data.download --all
.venv/bin/python -m domainguard.data.build

# Or name a snapshot explicitly.
.venv/bin/python -m domainguard.data.download --all --snapshot snapshots/2026-11-30.json
.venv/bin/python -m domainguard.data.build --snapshot snapshots/2026-11-30.json
```

`download` fetches only the pinned versions and fails if the server returns
different bytes. There is no fallback to `latest` or `master`. `build` re-hashes
`data/raw` and refuses to split data whose size, hash, Tranco list ID,
Phishing.Database commit or ExtraHop LFS oid differs from the descriptor.

## Creating a new snapshot

1. Pick a date name (`YYYY-MM-DD.json`); never edit a snapshot that has been
   used for published results.
2. Resolve the versions once and record every size and hash. Current values for
   `2026-11-30` were measured directly from the pinned URLs.
3. Put the new file in this directory, run the pipeline, and commit the
   descriptor together with the regenerated `docs/results.md`.
4. Do not commit `data/`, `models/` or `results_raw/`; the descriptor is enough
   for anyone to rebuild them.

Rotating the snapshot changes the numbers, so say so in `docs/results.md` and
`docs/decisions.md`.
