"""Snapshot descriptors: validation and raw-data verification."""

from __future__ import annotations

import gzip
import hashlib
import json

import pytest

from domainguard.data import build, snapshot


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _raw_fixture(tmp_path, monkeypatch):
    """Write every raw file, a matching manifest, and a matching descriptor."""
    raw = tmp_path / "raw"
    wordlist = tmp_path / "wordlist.txt"
    raw.mkdir()
    wordlist.write_text("apple\npear\n", encoding="utf-8")
    monkeypatch.setattr(snapshot, "WORDLIST_PATH", wordlist)

    bodies = {
        "tranco": b"1,example.com\n2,example.org\n",
        "tranco_subdomains": b"1,www.example.com\n2,docs.example.org\n",
        "phishing_db_links": b"http://phish.example/login\n",
        "phishing_db_domains": b"phish.example\n",
    }
    for name, filename in snapshot.RAW_FILES.items():
        if name == "extrahop":
            continue
        (raw / filename).write_bytes(bodies[name])

    decompressed = b'{"domain": "abc", "threat": "dga"}\n{"domain": "ok", "threat": "benign"}\n'
    compressed = gzip.compress(decompressed)
    (raw / "extrahop.json.gz").write_bytes(compressed)

    manifest = {}
    for name in ("tranco", "tranco_subdomains", "phishing_db_links",
                 "phishing_db_domains"):
        body = bodies[name]
        path = raw / snapshot.RAW_FILES[name]
        record = {"size_bytes": len(body), "sha256": _sha(body),
                  "file": f"data/raw/{path.name}"}
        if name.startswith("tranco"):
            record["list_id"] = "PY4VJ"
            record["created_on"] = "2026-11-29T22:00:00"
        else:
            record["commit"] = "a" * 40
        manifest[name] = record
    manifest["extrahop"] = {
        "size_bytes": len(compressed), "sha256": _sha(decompressed),
        "lfs_oid": _sha(compressed), "lfs_size": len(compressed),
        "commit": "b" * 40, "row_count": 2,
    }

    zeros = "0" * 64
    sources = {
        "tranco": {"list_id": "PY4VJ", "created_on": "2026-11-29T22:00:00",
                   "url": "https://x/tranco", "size_bytes": len(bodies["tranco"]),
                   "sha256": _sha(bodies["tranco"])},
        "tranco_subdomains": {
            "list_id": "PY4VJ", "created_on": "2026-11-29T22:00:00",
            "url": "https://x/sub", "size_bytes": len(bodies["tranco_subdomains"]),
            "sha256": _sha(bodies["tranco_subdomains"])},
        "phishing_db_links": {
            "repo": "Phishing-Database/Phishing.Database", "commit": "a" * 40,
            "url": "https://x/links", "size_bytes": len(bodies["phishing_db_links"]),
            "sha256": _sha(bodies["phishing_db_links"])},
        "phishing_db_domains": {
            "repo": "Phishing-Database/Phishing.Database", "commit": "a" * 40,
            "url": "https://x/domains", "size_bytes": len(bodies["phishing_db_domains"]),
            "sha256": _sha(bodies["phishing_db_domains"])},
        "extrahop": {
            "repo": "ExtraHop/DGA-Detection-Training-Dataset", "commit": "b" * 40,
            "pointer_url": "https://x/pointer", "lfs_oid": _sha(compressed),
            "lfs_size": len(compressed), "sha256": _sha(decompressed),
            "row_count": 2},
        "wordlist": {"repo": "dwyl/english-words", "commit": "c" * 40,
                     "url": "https://x/words", "sha256": _sha(b"apple\npear\n")},
    }
    doc = {"schema_version": 1, "snapshot": "test", "sources": sources}
    return raw, manifest, doc, zeros


def test_latest_snapshot_uses_the_newest_file_name(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot.config, "SNAPSHOT_DIR", tmp_path)
    assert snapshot.snapshot_paths() == []
    with pytest.raises(snapshot.SnapshotError, match="no snapshot descriptor"):
        snapshot.latest_path()
    for name in ("2026-01-01.json", "2026-11-30.json"):
        (tmp_path / name).write_text("{}", encoding="utf-8")
    assert snapshot.latest_path().name == "2026-11-30.json"


def test_validate_rejects_a_missing_source_and_a_bad_hash(tmp_path, monkeypatch):
    _, _, doc, zeros = _raw_fixture(tmp_path, monkeypatch)
    snapshot.validate(doc)
    broken = json.loads(json.dumps(doc))
    del broken["sources"]["wordlist"]
    with pytest.raises(snapshot.SnapshotError, match="missing sources: wordlist"):
        snapshot.validate(broken)
    broken = json.loads(json.dumps(doc))
    broken["sources"]["tranco"]["sha256"] = zeros[:-1]
    with pytest.raises(snapshot.SnapshotError, match="64-character"):
        snapshot.validate(broken)


def test_verify_raw_accepts_matching_files(tmp_path, monkeypatch):
    raw, manifest, doc, _ = _raw_fixture(tmp_path, monkeypatch)
    report = snapshot.verify_raw(doc, raw, manifest)
    assert set(report) == set(snapshot.SOURCES)
    assert report["tranco"]["sha256"] == doc["sources"]["tranco"]["sha256"]


def test_verify_raw_rejects_one_changed_byte(tmp_path, monkeypatch):
    raw, manifest, doc, _ = _raw_fixture(tmp_path, monkeypatch)
    path = raw / "tranco.csv"
    path.write_bytes(path.read_bytes().replace(b"example.org", b"example.orb"))
    with pytest.raises(snapshot.SnapshotError, match="SHA-256"):
        snapshot.verify_raw(doc, raw, manifest)


def test_verify_raw_rejects_a_different_pinned_version(tmp_path, monkeypatch):
    raw, manifest, doc, _ = _raw_fixture(tmp_path, monkeypatch)
    manifest["phishing_db_links"]["commit"] = "f" * 40
    with pytest.raises(snapshot.SnapshotError, match="Phishing.Database commit|pins"):
        snapshot.verify_raw(doc, raw, manifest)


def test_build_refuses_data_that_does_not_match_the_snapshot(tmp_path, monkeypatch):
    raw, manifest, doc, _ = _raw_fixture(tmp_path, monkeypatch)
    (raw / "tranco.csv").write_bytes(b"1,changed.example\n")
    monkeypatch.setattr(snapshot.config, "RAW_DIR", raw)
    monkeypatch.setattr(snapshot.config, "MANIFEST_PATH", tmp_path / "manifest.json")
    (tmp_path / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(snapshot.config, "PROCESSED_DIR", tmp_path / "processed")
    with pytest.raises(snapshot.SnapshotError, match="pinned snapshot"):
        build.build(smoke=True, n_per_class=10, snapshot=doc)
