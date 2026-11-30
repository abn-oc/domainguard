"""Download public data sources and record a verifiable manifest.

Downloads are idempotent, fail loudly, and never follow a moving target. Every
run is pinned by a committed snapshot descriptor under ``snapshots/``; the
newest descriptor is used unless --snapshot names another one. All downloaded
bytes stay in the gitignored data/ directory.

- Every file is streamed to '<name>.part' and renamed over the destination only
  when it is complete, so an interrupted download never leaves a partial file.
- A file that is already there is kept without any network call. It is re-hashed
  and must match both its manifest entry and the snapshot's size and hash;
  otherwise the run stops and asks for --force (docs/decisions.md, item 23).
- The snapshot pins both Tranco list IDs, the Phishing.Database commit, the
  ExtraHop pointer commit and LFS object, and the word-list commit. There is no
  fallback to "latest" or "master" when a snapshot is in use.
- The ExtraHop file must match the SHA-256 and size named by its Git LFS pointer
  and by the snapshot.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from .. import config
from ..fileio import atomic_write_text
from .snapshot import (SnapshotError, file_sha256, load_snapshot,
                       resolve_path)

CHUNK = 1024 * 1024
USER_AGENT = {"User-Agent": "DomainGuard/0.1"}
# Metadata for one exact list; same fields as the "latest" endpoint.
TRANCO_ID_META_URL = "https://tranco-list.eu/api/lists/id/{list_id}"
TRANCO_LIST_ID = re.compile(r"[A-Za-z0-9]+")
EXTRAHOP_POINTER_URL = (
    "https://raw.githubusercontent.com/ExtraHop/DGA-Detection-Training-Dataset/"
    "main/dga-training-data-encoded.json.gz"
)
LFS_BATCH_URL = (
    "https://github.com/ExtraHop/DGA-Detection-Training-Dataset.git/info/lfs/objects/batch"
)


class DownloadError(RuntimeError):
    """A download or a provenance check failed; the manifest was not relabelled."""


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_and_rows(path: Path, compressed: bool = False) -> tuple[str, int]:
    digest = hashlib.sha256()
    rows = 0
    opener = gzip.open if compressed else open
    with opener(path, "rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
            rows += chunk.count(b"\n")
    return digest.hexdigest(), rows


def _file_size(path: Path) -> int:
    return path.stat().st_size


def _content_length(response) -> int | None:
    """The size the server announced, or None when it sent no Content-Length."""
    value = getattr(response, "headers", {}).get("Content-Length")
    if value is None:
        return None
    text = str(value).strip()
    if not (text.isascii() and text.isdigit()):
        raise DownloadError(f"server sent an invalid Content-Length: {value!r}")
    return int(value)


def _check_received(url: str, received: int, sha256: str, announced: int | None,
                    expected_size: int | None, expected_sha256: str | None) -> None:
    """Raise unless the bytes match everything we were told to expect."""
    if announced is not None and received != announced:
        raise DownloadError(
            f"{url}: received {received} bytes but the server announced {announced}")
    if expected_size is not None and received != expected_size:
        raise DownloadError(f"{url}: received {received} bytes, expected {expected_size}")
    if expected_sha256 is not None and sha256 != expected_sha256:
        raise DownloadError(
            f"{url}: SHA-256 {sha256} does not match the expected {expected_sha256}")


def _stream(url: str, destination: Path, headers: dict[str, str] | None = None,
            expected_size: int | None = None, expected_sha256: str | None = None) -> None:
    """Download ``url`` to ``destination`` without ever leaving a partial file.

    The bytes go to '<destination>.part'. The part file replaces the destination
    only when its length matches the server's Content-Length (when one is sent)
    and the expected size and SHA-256 (when given). On any failure the part file
    is deleted and an older destination file, if there was one, is untouched.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    part = destination.with_name(destination.name + ".part")
    request = Request(url, headers=headers or USER_AGENT)
    digest = hashlib.sha256()
    received = 0
    try:
        with urlopen(request, timeout=120) as response, part.open("wb") as out:
            announced = _content_length(response)
            while chunk := response.read(CHUNK):
                out.write(chunk)
                digest.update(chunk)
                received += len(chunk)
            out.flush()
            os.fsync(out.fileno())
        _check_received(url, received, digest.hexdigest(), announced,
                        expected_size, expected_sha256)
        os.replace(part, destination)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def _fetch(url: str) -> bytes:
    with urlopen(Request(url, headers=USER_AGENT), timeout=60) as response:
        return response.read()


def _fetch_json(url: str):
    return json.loads(_fetch(url))


def _github_commit_date(repo: str, path: str) -> str | None:
    """Best-effort last commit date for a file, via the public GitHub API."""
    url = f"https://api.github.com/repos/{repo}/commits?path={path}&per_page=1"
    try:
        payload = _fetch_json(url)
        if payload:
            return payload[0]["commit"]["committer"]["date"]
    except Exception as exc:  # network detail is recorded in the audit doc
        print(f"  warning: could not get commit date for {path}: {exc}", file=sys.stderr)
    return None


def _record(manifest: dict, name: str, source: str, url: str, path: Path,
            rows: int, compressed: bool = False, **extra) -> None:
    sha, counted = _sha256_and_rows(path, compressed=compressed)
    manifest[name] = {
        "source": source,
        "url": url,
        "downloaded_utc": _utc(),
        "file": str(path.relative_to(config.ROOT)).replace("\\", "/"),
        "size_bytes": _file_size(path),
        "sha256": sha,
        "row_count": rows if rows else counted,
        **extra,
    }
    print(f"  {name}: {_file_size(path)} bytes, {rows or counted} rows, sha256={sha[:12]}...")


def _load_manifest() -> dict:
    if config.MANIFEST_PATH.exists():
        with config.MANIFEST_PATH.open(encoding="utf-8") as handle:
            return json.load(handle)
    return {}


def _save_manifest(manifest: dict) -> None:
    atomic_write_text(config.MANIFEST_PATH, json.dumps(manifest, indent=2, sort_keys=True))


def _needs_download(path: Path, force: bool) -> bool:
    """True with --force, or when the file is missing or empty."""
    return force or not (path.exists() and path.stat().st_size > 0)


def _keep_existing(manifest: dict, name: str, path: Path, compressed: bool = False,
                   expected_size: int | None = None,
                   expected_sha256: str | None = None, **expected) -> None:
    """Accept a file that is already there only if every recorded pin matches.

    No network call is made. A newer list ID or download time would describe a
    different file, so a matching entry is kept exactly as it was. A missing
    entry, a different hash or size, or a different pinned value (for example
    ``list_id``) raises and asks for --force. When a snapshot is in use, its
    size and hash are checked in addition to the manifest's.
    """
    entry = manifest.get(name)
    if entry is None:
        raise DownloadError(
            f"{path.name} exists but {config.MANIFEST_PATH.name} has no '{name}' entry, "
            "so its source cannot be stated; use --force to download it again")
    for key, value in expected.items():
        if value is not None and entry.get(key) != value:
            raise DownloadError(
                f"{path.name} is recorded with {key} {entry.get(key)!r}, not {value!r}; "
                "use --force to download it again")
    size = _file_size(path)
    mismatch = (f"{path.name} does not match its manifest entry '{name}'; "
                "use --force to download it again")
    # The size is checked first: it is cheap and catches a truncated file,
    # which would otherwise fail inside the gzip reader with a bare error.
    if size != entry.get("size_bytes", size):
        raise DownloadError(f"{mismatch} (size {size}, recorded {entry.get('size_bytes')})")
    try:
        sha, _ = _sha256_and_rows(path, compressed=compressed)
    except (OSError, EOFError, zlib.error) as exc:
        raise DownloadError(f"{mismatch} ({type(exc).__name__}: {exc})") from exc
    if sha != entry.get("sha256"):
        raise DownloadError(
            f"{path.name} does not match its manifest entry '{name}' "
            f"(sha256 {sha[:12]}..., recorded {str(entry.get('sha256'))[:12]}...); "
            "use --force to download it again")
    if expected_size is not None and size != expected_size:
        raise DownloadError(
            f"{path.name} is {size} bytes, but the snapshot pins {expected_size}; "
            "use --force to download it again")
    if expected_sha256 is not None and sha != expected_sha256:
        raise DownloadError(
            f"{path.name} has SHA-256 {sha[:12]}..., but the snapshot pins "
            f"{expected_sha256[:12]}...; use --force to download it again")
    print(f"  skip {path.name} (exists and matches the manifest; use --force to redownload)")


def valid_list_id(value: str) -> str:
    """Return a Tranco list ID unchanged, or raise if it is not plain letters and digits.

    The ID is placed in a URL path, so anything else is refused.
    """
    if not TRANCO_LIST_ID.fullmatch(value or ""):
        raise ValueError(f"not a Tranco list ID: {value!r}")
    return value


def _keeps_subdomains(meta: dict) -> bool | None:
    """Whether a Tranco list keeps subdomains, or None if its metadata does not say.

    Tranco marks lists reduced to pay-level domains with filterPLD 'on' (PY4VJ);
    the list with subdomains has no filterPLD field (Y82QG).
    """
    configuration = meta.get("configuration")
    if not isinstance(configuration, dict):
        return None
    return str(configuration.get("filterPLD")).lower() not in ("on", "true")


def _check_pinned(meta: dict, list_id: str, subdomains: bool) -> None:
    """Make sure the API described the list we pinned, and the right kind of list.

    Pinning the main list's ID as the subdomain list (or the reverse) would
    otherwise train on the wrong benign data without any error.
    """
    if meta.get("list_id") != list_id:
        raise DownloadError(
            f"Tranco API returned list {meta.get('list_id')!r} for pinned list {list_id!r}")
    if not meta.get("available", True) or meta.get("failed", False):
        raise DownloadError(f"Tranco list {list_id} is not available for download")
    keeps = _keeps_subdomains(meta)
    if keeps is not None and keeps != subdomains:
        option = "--tranco-subdomains-list-id" if keeps else "--tranco-list-id"
        raise DownloadError(
            f"Tranco list {list_id} {'keeps' if keeps else 'drops'} subdomains; "
            f"pass it with {option}")


def _check_recorded_prefix(entry: dict, prefix: int, path: Path) -> None:
    """A kept Tranco file must be the prefix asked for; its URL ends with the prefix."""
    url = str(entry.get("url", ""))
    if url.rsplit("/", 1)[-1] != str(prefix):
        raise DownloadError(
            f"{path.name} is recorded as {url!r}, not the top {prefix}; "
            "use --force to download it again")


def _check_snapshot_tranco(meta: dict, entry: dict) -> None:
    """The API metadata must describe the exact list the snapshot pinned."""
    for key in ("list_id", "created_on"):
        if key in entry and meta.get(key) != entry[key]:
            raise DownloadError(
                f"Tranco metadata {key} is {meta.get(key)!r}, but the snapshot "
                f"pins {entry[key]!r}")
    if meta.get("download") and meta["download"] != entry["url"]:
        raise DownloadError(
            f"Tranco metadata names {meta['download']!r}, but the snapshot pins "
            f"{entry['url']!r}")


def _snapshot_list_id(entry: dict | None, list_id: str | None) -> str | None:
    if entry is None:
        return list_id
    pinned = entry["list_id"]
    if list_id is not None and list_id != pinned:
        raise DownloadError(
            f"list ID {list_id!r} conflicts with the snapshot's {pinned!r}")
    return pinned


def download_tranco(force: bool = False, prefix: int = 1_000_000,
                    list_id: str | None = None,
                    entry: dict | None = None) -> None:
    """Download the Tranco list pinned by ``entry``, or by an explicit list ID."""
    list_id = _snapshot_list_id(entry, list_id)
    pinned_url = None if entry is None else entry["url"]
    if pinned_url is not None and pinned_url.rsplit("/", 1)[-1] != str(prefix):
        raise DownloadError(
            f"snapshot URL {pinned_url!r} is not the top {prefix}")
    expected_size = None if entry is None else entry["size_bytes"]
    expected_sha256 = None if entry is None else entry["sha256"]
    manifest = _load_manifest()
    destination = config.RAW_DIR / "tranco.csv"
    if not _needs_download(destination, force):
        if "tranco" in manifest:
            _check_recorded_prefix(manifest["tranco"], prefix, destination)
        _keep_existing(manifest, "tranco", destination, list_id=list_id,
                       expected_size=expected_size,
                       expected_sha256=expected_sha256)
        return
    if list_id:
        metadata_url = TRANCO_ID_META_URL.format(list_id=valid_list_id(list_id))
    else:
        metadata_url = config.TRANCO_META_URL
    meta = _fetch_json(metadata_url)
    if list_id:
        _check_pinned(meta, list_id, subdomains=False)
    if entry is not None:
        _check_snapshot_tranco(meta, entry)
        download_url = pinned_url
    else:
        # The API's download field already names the full (1M) prefix.
        download_url = (meta["download"] if prefix == 1_000_000
                        else meta["download"].rsplit("/", 1)[0] + f"/{prefix}")
    print(f"  Tranco list {meta['list_id']}: {download_url}")
    _stream(download_url, destination, expected_size=expected_size,
            expected_sha256=expected_sha256)
    _record(
        manifest, "tranco", "Tranco", download_url, destination,
        0, list_id=meta["list_id"], created_on=meta.get("created_on"),
        metadata_url=metadata_url,
        configuration=meta.get("configuration"),
    )
    _save_manifest(manifest)


def download_tranco_subdomains(force: bool = False, list_id: str | None = None,
                               entry: dict | None = None) -> None:
    """Download the subdomain-keeping Tranco list pinned by ``entry``."""
    list_id = _snapshot_list_id(entry, list_id)
    expected_size = None if entry is None else entry["size_bytes"]
    expected_sha256 = None if entry is None else entry["sha256"]
    manifest = _load_manifest()
    destination = config.RAW_DIR / "tranco-subdomains.csv"
    if not _needs_download(destination, force):
        _keep_existing(manifest, "tranco_subdomains", destination, list_id=list_id,
                       expected_size=expected_size,
                       expected_sha256=expected_sha256)
        return
    if list_id:
        metadata_url = TRANCO_ID_META_URL.format(list_id=valid_list_id(list_id))
    else:
        created = manifest.get("tranco", {}).get("created_on")
        date = created[:10].replace("-", "") if created else "latest"
        metadata_url = config.TRANCO_SUBDOMAINS_META_URL.format(date=date)
    meta = _fetch_json(metadata_url)
    if list_id:
        _check_pinned(meta, list_id, subdomains=True)
    if entry is not None:
        _check_snapshot_tranco(meta, entry)
    download_url = meta["download"] if entry is None else entry["url"]
    print(f"  Tranco list with subdomains {meta['list_id']}: {download_url}")
    _stream(download_url, destination, expected_size=expected_size,
            expected_sha256=expected_sha256)
    _record(
        manifest, "tranco_subdomains", "Tranco (with subdomains)", download_url,
        destination, 0, list_id=meta["list_id"], created_on=meta.get("created_on"),
        metadata_url=metadata_url, configuration=meta.get("configuration"),
    )
    _save_manifest(manifest)


def download_phishing_db(force: bool = False,
                         entries: dict[str, dict] | None = None) -> None:
    """Download the two ACTIVE files, pinned by ``entries`` when given."""
    manifest = _load_manifest()
    for name, legacy_url in (
        ("phishing_db_links", config.PHISHING_DB_LINKS_URL),
        ("phishing_db_domains", config.PHISHING_DB_DOMAINS_URL),
    ):
        entry = None if entries is None else entries[name]
        url = legacy_url if entry is None else entry["url"]
        expected_size = None if entry is None else entry["size_bytes"]
        expected_sha256 = None if entry is None else entry["sha256"]
        destination = config.RAW_DIR / Path(url).name
        if not _needs_download(destination, force):
            pins = {} if entry is None else {"commit": entry["commit"]}
            _keep_existing(manifest, name, destination,
                           expected_size=expected_size,
                           expected_sha256=expected_sha256, **pins)
            continue
        print(f"  {name}: {url}")
        _stream(url, destination, expected_size=expected_size,
                expected_sha256=expected_sha256)
        extra = {"repo": "Phishing-Database/Phishing.Database"}
        if entry is None:
            extra["last_commit_utc"] = _github_commit_date(
                "Phishing-Database/Phishing.Database", Path(url).name
            )
        else:
            extra["commit"] = entry["commit"]
        _record(manifest, name, "Phishing.Database", url, destination, 0, **extra)
        # Saved per file, so a failure on the second file keeps the first entry.
        _save_manifest(manifest)


def _parse_lfs_pointer(text: str) -> tuple[str, int]:
    """Return the SHA-256 oid and byte size named by a Git LFS pointer file."""
    fields = dict(line.split(" ", 1) for line in text.splitlines() if " " in line)
    oid = fields.get("oid", "").strip().removeprefix("sha256:")
    size = fields.get("size", "").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", oid) or not size.isdigit():
        raise DownloadError("ExtraHop file is not a Git LFS pointer with a SHA-256 oid and size")
    return oid, int(size)


def _lfs_download_url(oid: str, size: int) -> str:
    import requests

    response = requests.post(
        LFS_BATCH_URL,
        json={"operation": "download", "transfers": ["basic"],
              "objects": [{"oid": oid, "size": size}]},
        headers={"Accept": "application/vnd.git-lfs+json",
                 "Content-Type": "application/vnd.git-lfs+json"},
        timeout=60,
    )
    response.raise_for_status()
    batch = response.json()
    if "actions" not in batch["objects"][0]:
        raise DownloadError(f"Git LFS batch API returned no download action: {batch}")
    return batch["objects"][0]["actions"]["download"]["href"]


def download_extrahop(force: bool = False, entry: dict | None = None) -> None:
    """Resolve the Git LFS pointer through GitHub's batch API, then download.

    The pointer's oid is the SHA-256 of the .gz file and its size is the file's
    length, so both are checked before the file is kept and both are recorded
    as ``lfs_oid`` and ``lfs_size``. The manifest's ``sha256`` and
    ``row_count`` describe the decompressed bytes, as before. With a snapshot
    entry, the pointer URL is the pinned commit and the pointer and the
    decompressed rows must match the pins.
    """
    manifest = _load_manifest()
    destination = config.RAW_DIR / "extrahop.json.gz"
    expected_sha256 = None if entry is None else entry["sha256"]
    if not _needs_download(destination, force):
        pins = {} if entry is None else {"lfs_oid": entry["lfs_oid"]}
        _keep_existing(manifest, "extrahop", destination, compressed=True,
                       expected_size=None if entry is None else entry["lfs_size"],
                       expected_sha256=expected_sha256, **pins)
        return
    pointer_url = EXTRAHOP_POINTER_URL if entry is None else entry["pointer_url"]
    pointer = _fetch(pointer_url).decode("utf-8", errors="replace")
    oid, size = _parse_lfs_pointer(pointer)
    if entry is not None and (oid, size) != (entry["lfs_oid"], entry["lfs_size"]):
        raise DownloadError(
            f"ExtraHop pointer names {oid} ({size} bytes), but the snapshot pins "
            f"{entry['lfs_oid']} ({entry['lfs_size']} bytes)")
    href = _lfs_download_url(oid, size)
    print(f"  ExtraHop LFS object {oid[:12]}... ({size} bytes)")
    _stream(href, destination, expected_size=size, expected_sha256=oid)
    extra = {}
    if entry is not None:
        extra["commit"] = entry["commit"]
    _record(
        manifest, "extrahop", "ExtraHop DGA dataset", config.EXTRAHOP_REPO_URL,
        destination, 0, compressed=True, license="MIT",
        usage="external test only; never used for training",
        pointer_filename="dga-training-data-encoded.json.gz",
        pointer_url=pointer_url, lfs_oid=oid, lfs_size=size,
        hash_note="sha256 and row_count are of the decompressed bytes; "
                  "lfs_oid is the SHA-256 of the .gz file",
        **extra,
    )
    if entry is not None:
        record = manifest["extrahop"]
        if record["sha256"] != entry["sha256"]:
            raise DownloadError(
                f"ExtraHop decompressed SHA-256 is {record['sha256']}, but the "
                f"snapshot pins {entry['sha256']}; use --force to download it again")
        if record["row_count"] != entry["row_count"]:
            raise DownloadError(
                f"ExtraHop has {record['row_count']} decompressed rows, but the "
                f"snapshot pins {entry['row_count']}; use --force to download it again")
    _save_manifest(manifest)


def download_wordlist(force: bool = False, entry: dict | None = None) -> None:
    """Unlicensed ('The Unlicense') word list, committed to the repository.

    It has no manifest entry: git records which version is used. Its pin is the
    SHA-256 of the LF-normalised bytes, so a checkout that converts line endings
    still verifies (docs/data_audit.md). An existing copy is kept without a
    network call after the pin is checked.
    """
    destination = config.ROOT / "domainguard" / "dga" / "wordlist.txt"
    if not _needs_download(destination, force):
        if entry is not None:
            sha = file_sha256(destination, normalize_newlines=True)
            if sha != entry["sha256"]:
                raise DownloadError(
                    f"{destination.name} has normalized SHA-256 {sha[:12]}..., "
                    f"but the snapshot pins {entry['sha256'][:12]}...; "
                    "use --force to download it again")
        print(f"  skip {destination.name} (committed file; use --force to redownload)")
        return
    url = config.WORDLIST_URL if entry is None else entry["url"]
    print(f"  wordlist: {url}")
    _stream(url, destination)
    if entry is not None:
        if "size_bytes" in entry and _file_size(destination) != entry["size_bytes"]:
            raise DownloadError(
                f"{destination.name} is {_file_size(destination)} bytes, but the "
                f"snapshot pins {entry['size_bytes']}; use --force to download it again")
        sha = file_sha256(destination, normalize_newlines=True)
        if sha != entry["sha256"]:
            raise DownloadError(
                f"{destination.name} has normalized SHA-256 {sha}, but the "
                f"snapshot pins {entry['sha256']}; use --force to download it again")
    print(f"  wordlist: {_file_size(destination)} bytes")


def main(argv: list[str] | None = None) -> int:
    # The raw formatter keeps the docstring's list readable in --help.
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tranco", action="store_true")
    parser.add_argument("--tranco-subdomains", action="store_true")
    parser.add_argument("--phishing-db", action="store_true")
    parser.add_argument("--extrahop", action="store_true")
    parser.add_argument("--wordlist", action="store_true")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--snapshot", metavar="PATH",
                        help="pinned descriptor (default: the newest file in snapshots/)")
    args = parser.parse_args(argv)
    if not any([args.tranco, args.tranco_subdomains, args.phishing_db,
                args.extrahop, args.wordlist, args.all]):
        parser.error("choose at least one source")
    try:
        sources = load_snapshot(args.snapshot)["sources"]
    except SnapshotError as exc:
        parser.error(str(exc))

    try:
        if args.all or args.tranco:
            download_tranco(args.force, entry=sources["tranco"])
        if args.all or args.tranco_subdomains:
            download_tranco_subdomains(args.force, entry=sources["tranco_subdomains"])
        if args.all or args.phishing_db:
            download_phishing_db(
                args.force,
                entries={name: sources[name]
                         for name in ("phishing_db_links", "phishing_db_domains")},
            )
        if args.all or args.extrahop:
            download_extrahop(args.force, entry=sources["extrahop"])
        if args.all or args.wordlist:
            download_wordlist(args.force, entry=sources["wordlist"])
    except Exception as exc:
        print(f"DOWNLOAD FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
