"""The committed data snapshot: source pins and verification.

A snapshot is a small JSON file under ``snapshots/``. It names the exact
Tranco lists, the Phishing.Database commit, the ExtraHop commit and Git LFS
object, and the word-list commit, together with the size and hash of every
file. ``download.py`` fetches only those versions and checks the bytes;
``build.py`` refuses to split data that does not match.

The descriptor contains no data. It is safe to commit and is the reason a
clone on another machine can rebuild the same dataset on any later date.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

from .. import config

SCHEMA_VERSION = 1

SOURCES = (
    "tranco",
    "tranco_subdomains",
    "phishing_db_links",
    "phishing_db_domains",
    "extrahop",
    "wordlist",
)

# Manifest name -> file under data/raw. The word list is committed elsewhere.
RAW_FILES = {
    "tranco": "tranco.csv",
    "tranco_subdomains": "tranco-subdomains.csv",
    "phishing_db_links": "phishing-links-ACTIVE.txt",
    "phishing_db_domains": "phishing-domains-ACTIVE.txt",
    "extrahop": "extrahop.json.gz",
}

WORDLIST_PATH = config.ROOT / "domainguard" / "dga" / "wordlist.txt"

_HEX = set("0123456789abcdef")
_COMMIT = set("0123456789abcdef")
_LIST_ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

FIELDS = {
    "tranco": ("list_id", "url", "size_bytes", "sha256"),
    "tranco_subdomains": ("list_id", "url", "size_bytes", "sha256"),
    "phishing_db_links": ("repo", "commit", "url", "size_bytes", "sha256"),
    "phishing_db_domains": ("repo", "commit", "url", "size_bytes", "sha256"),
    "extrahop": ("repo", "commit", "pointer_url", "lfs_oid", "lfs_size",
                 "sha256", "row_count"),
    "wordlist": ("repo", "commit", "url", "sha256"),
}


class SnapshotError(RuntimeError):
    """A snapshot descriptor is missing, malformed or does not match the data."""


def _fail(message: str) -> None:
    raise SnapshotError(message)


def _check_hash(value, what: str) -> None:
    if not isinstance(value, str) or len(value) != 64 or set(value.lower()) - _HEX:
        _fail(f"{what} must be a 64-character SHA-256 hex digest, got {value!r}")


def _check_commit(value, what: str) -> None:
    if not isinstance(value, str) or len(value) != 40 or set(value.lower()) - _COMMIT:
        _fail(f"{what} must be a 40-character git commit SHA, got {value!r}")


def _check_positive(value, what: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        _fail(f"{what} must be a positive integer, got {value!r}")


def snapshot_paths() -> list[Path]:
    """Every committed snapshot descriptor, oldest name first."""
    if not config.SNAPSHOT_DIR.exists():
        return []
    return sorted(path for path in config.SNAPSHOT_DIR.glob("*.json") if path.is_file())


def latest_path() -> Path:
    """The newest descriptor by file name, which is why names are dates."""
    paths = snapshot_paths()
    if not paths:
        _fail(f"no snapshot descriptor in {config.SNAPSHOT_DIR}; "
              "add one or pass --snapshot PATH")
    return paths[-1]


def resolve_path(value: str | Path | None = None) -> Path:
    """Resolve an explicit descriptor, or the newest committed one."""
    if value is None:
        return latest_path()
    path = Path(value)
    if not path.is_absolute():
        for base in (Path.cwd(), config.ROOT):
            candidate = base / path
            if candidate.is_file():
                path = candidate
                break
    if not path.is_file():
        _fail(f"snapshot descriptor not found: {value}")
    return path


def validate(snapshot: dict, source: str | Path = "<snapshot>") -> None:
    """Raise ``SnapshotError`` unless the descriptor has every required pin."""
    if not isinstance(snapshot, dict):
        _fail(f"{source}: snapshot is not a JSON object")
    if snapshot.get("schema_version") != SCHEMA_VERSION:
        _fail(f"{source}: schema_version must be {SCHEMA_VERSION}")
    if not isinstance(snapshot.get("snapshot"), str) or not snapshot["snapshot"]:
        _fail(f"{source}: 'snapshot' must be a non-empty name")
    sources = snapshot.get("sources")
    if not isinstance(sources, dict):
        _fail(f"{source}: 'sources' must be an object")
    missing = set(SOURCES) - set(sources)
    extra = set(sources) - set(SOURCES)
    if missing:
        _fail(f"{source}: missing sources: {', '.join(sorted(missing))}")
    if extra:
        _fail(f"{source}: unknown sources: {', '.join(sorted(extra))}")
    for name in SOURCES:
        entry = sources[name]
        if not isinstance(entry, dict):
            _fail(f"{source}: source '{name}' must be an object")
        missing_fields = [field for field in FIELDS[name] if field not in entry]
        if missing_fields:
            _fail(f"{source}: source '{name}' is missing "
                  f"{', '.join(missing_fields)}")
        for field in ("sha256",):
            if field in entry:
                _check_hash(entry[field], f"{source}: {name}.{field}")
        if name == "extrahop":
            _check_hash(entry["lfs_oid"], f"{source}: extrahop.lfs_oid")
            _check_positive(entry["lfs_size"], f"{source}: extrahop.lfs_size")
            _check_positive(entry["row_count"], f"{source}: extrahop.row_count")
        if "size_bytes" in entry:
            _check_positive(entry["size_bytes"], f"{source}: {name}.size_bytes")
        if "commit" in entry:
            _check_commit(entry["commit"], f"{source}: {name}.commit")
        if name.startswith("tranco"):
            list_id = entry["list_id"]
            if (not isinstance(list_id, str) or not list_id
                    or set(list_id) - _LIST_ID):
                _fail(f"{source}: {name}.list_id is not a Tranco list ID: "
                      f"{list_id!r}")


def load_snapshot(path: str | Path | None = None) -> dict:
    """Load and validate a descriptor (the newest committed one by default)."""
    resolved = resolve_path(path)
    try:
        snapshot = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _fail(f"cannot read snapshot {resolved}: {exc}")
    validate(snapshot, resolved)
    return snapshot


def file_sha256(path: Path, normalize_newlines: bool = False) -> str:
    """SHA-256 of a file, optionally after CRLF -> LF conversion.

    The word list is committed, so a checkout may convert its line endings.
    Its pin is defined on the line-ending-independent bytes.
    """
    digest = hashlib.sha256()
    if normalize_newlines:
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
        return digest.hexdigest()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _gzip_sha256_and_rows(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    rows = 0
    with gzip.open(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            rows += chunk.count(b"\n")
    return digest.hexdigest(), rows


def _manifest(source: str | Path, manifest: dict | None) -> dict:
    if manifest is not None:
        return manifest
    path = config.MANIFEST_PATH
    if not path.is_file():
        _fail(f"{path} is missing; run domainguard.data.download first")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _fail(f"cannot read manifest {path}: {exc}")


def _check_manifest_pin(name: str, entry: dict, record: dict,
                        source: str | Path) -> None:
    """Make sure the manifest describes the same version as the snapshot."""
    checks = []
    if name.startswith("tranco"):
        checks.append(("list_id", entry["list_id"]))
    elif name.startswith("phishing_db"):
        checks.append(("commit", entry["commit"]))
    elif name == "extrahop":
        checks.append(("lfs_oid", entry["lfs_oid"]))
    for key, expected in checks:
        if record.get(key) != expected:
            _fail(f"{source}: manifest entry '{name}' has {key} "
                  f"{record.get(key)!r}, but the snapshot pins {expected!r}; "
                  "download the pinned data again")
    if name.startswith("tranco") and entry.get("created_on"):
        if record.get("created_on") != entry["created_on"]:
            _fail(f"{source}: manifest entry '{name}' was created "
                  f"{record.get('created_on')!r}, but the snapshot pins "
                  f"{entry['created_on']!r}; download the pinned data again")


def verify_raw(snapshot: dict, raw_dir: Path | None = None,
               manifest: dict | None = None,
               source: str | Path = "<snapshot>") -> dict:
    """Check every downloaded file and its manifest entry against the snapshot.

    This hashes the raw data again. It is deliberately strict: a missing entry,
    a different byte, size, list ID, commit or LFS object is an error, because
    a split built from different data would not reproduce the published run.
    """
    validate(snapshot, source)
    raw_dir = Path(raw_dir) if raw_dir is not None else config.RAW_DIR
    manifest = _manifest(source, manifest)
    sources = snapshot["sources"]
    report: dict[str, dict] = {}
    for name, filename in RAW_FILES.items():
        entry = sources[name]
        path = raw_dir / filename
        if not path.is_file():
            _fail(f"{source}: required file is missing: {path}")
        record = manifest.get(name)
        if not isinstance(record, dict):
            _fail(f"{source}: manifest has no '{name}' entry for {path.name}")
        size = path.stat().st_size
        if size != record.get("size_bytes"):
            _fail(f"{source}: {path.name} is {size} bytes, but its manifest "
                  f"entry says {record.get('size_bytes')}")
        if name == "extrahop":
            if size != entry["lfs_size"]:
                _fail(f"{source}: {path.name} is {size} bytes, but the "
                      f"snapshot pins {entry['lfs_size']}")
            compressed_sha = file_sha256(path)
            if compressed_sha != entry["lfs_oid"]:
                _fail(f"{source}: {path.name} has LFS SHA-256 "
                      f"{compressed_sha}, but the snapshot pins {entry['lfs_oid']}")
            decompressed_sha, rows = _gzip_sha256_and_rows(path)
            if decompressed_sha != entry["sha256"]:
                _fail(f"{source}: {path.name} decompresses to SHA-256 "
                      f"{decompressed_sha}, but the snapshot pins "
                      f"{entry['sha256']}")
            if rows != entry["row_count"]:
                _fail(f"{source}: {path.name} has {rows} decompressed rows, "
                      f"but the snapshot pins {entry['row_count']}")
            if record.get("sha256") != decompressed_sha:
                _fail(f"{source}: manifest entry 'extrahop' records SHA-256 "
                      f"{record.get('sha256')}, not {decompressed_sha}")
        else:
            sha = file_sha256(path)
            if sha != entry["sha256"]:
                _fail(f"{source}: {path.name} has SHA-256 {sha}, but the "
                      f"snapshot pins {entry['sha256']}")
            if record.get("sha256") != sha:
                _fail(f"{source}: manifest entry '{name}' records SHA-256 "
                      f"{record.get('sha256')}, not {sha}")
        _check_manifest_pin(name, entry, record, source)
        report[name] = {"file": filename, "size_bytes": size,
                        "sha256": entry["sha256"]}

    entry = sources["wordlist"]
    path = WORDLIST_PATH
    if not path.is_file():
        _fail(f"{source}: word list is missing: {path}")
    sha = file_sha256(path, normalize_newlines=True)
    if sha != entry["sha256"]:
        _fail(f"{source}: {path} has normalized SHA-256 {sha}, but the "
              f"snapshot pins {entry['sha256']}")
    report["wordlist"] = {"file": str(path.relative_to(config.ROOT)).replace("\\", "/")
                          if path.is_relative_to(config.ROOT) else str(path),
                          "sha256": sha}
    return report


def describe(path: Path, snapshot: dict) -> dict:
    """Provenance for build metadata and model sidecars."""
    return {
        "name": snapshot["snapshot"],
        "file": str(path).replace("\\", "/"),
        "sha256": file_sha256(path),
    }
