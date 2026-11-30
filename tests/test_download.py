"""Download safety and provenance, tested with fake servers only.

Nothing here reaches the network: urlopen and requests.post are replaced by
stand-ins, and tests/conftest.py blocks sockets as a second guard.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import socket
import urllib.request

import pytest
import requests

from domainguard import config
from domainguard.data import download

# Real metadata from https://tranco-list.eu/api/lists/id/PY4VJ (2026-11-29).
PY4VJ_META = {
    "list_id": "PY4VJ", "available": True, "failed": False,
    "download": "https://tranco-list.eu/download/PY4VJ/1000000",
    "created_on": "2026-11-28T22:00:02.004158",
    "configuration": {
        "listPrefix": "1000000", "providers": ["crux", "farsight", "majestic", "radar", "umbrella"],
        "filterPLD": "on", "filterTLD": "false", "endDate": "2026-11-28",
        "startDate": "2026-10-30", "combinationMethod": "dowdall", "isDailyList": True,
    },
}
# The subdomain list has the same fields without the pay-level-domain filter
# (as recorded for Y82QG in data/manifest.json).
Y82QG_META = {
    **PY4VJ_META, "list_id": "Y82QG",
    "download": "https://tranco-list.eu/download/Y82QG/1000000",
    "created_on": "2026-11-28T22:00:02.106841",
    "configuration": {k: v for k, v in PY4VJ_META["configuration"].items()
                      if k not in ("filterPLD", "isDailyList")},
}


class FakeResponse(io.BytesIO):
    """A urlopen response: a body, optional headers, and an optional dropped connection."""

    def __init__(self, body: bytes, headers: dict | None = None, fail_after: int | None = None):
        super().__init__(body)
        self.headers = headers or {}
        self.fail_after = fail_after

    def read(self, size=-1):
        if self.fail_after is not None and self.tell() >= self.fail_after:
            raise ConnectionResetError("connection dropped")
        return super().read(size)


def _no_network(*args, **kwargs):
    raise AssertionError("a skipped download must not make a network call")


def _serve(monkeypatch, routes: dict, requested: list | None = None):
    """Replace urlopen with a fake that answers only the given URLs."""
    def fake_urlopen(request, timeout=0):
        url = request.full_url
        if requested is not None:
            requested.append(url)
        if url not in routes:
            raise AssertionError(f"unexpected request: {url}")
        answer = routes[url]
        if isinstance(answer, dict):
            answer = json.dumps(answer).encode()
        return answer if isinstance(answer, FakeResponse) else FakeResponse(answer)

    monkeypatch.setattr(download, "urlopen", fake_urlopen)


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    """Point every data path at a temporary directory."""
    monkeypatch.setattr(config, "ROOT", tmp_path)
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "RAW_DIR", tmp_path / "data" / "raw")
    monkeypatch.setattr(config, "MANIFEST_PATH", tmp_path / "data" / "manifest.json")
    monkeypatch.setattr(config, "SNAPSHOT_DIR", tmp_path / "snapshots")
    return tmp_path


def _files(path):
    return sorted(p.name for p in path.iterdir()) if path.exists() else []


# --- streaming --------------------------------------------------------------

def test_complete_download_replaces_destination_and_leaves_no_part_file(tmp_path, monkeypatch):
    body = b"1,example.com\n2,example.org\n"
    _serve(monkeypatch, {"https://x/list": FakeResponse(body, {"Content-Length": str(len(body))})})
    monkeypatch.setattr(download, "CHUNK", 4)
    destination = tmp_path / "raw" / "list.csv"
    download._stream("https://x/list", destination)
    assert destination.read_bytes() == body
    assert _files(destination.parent) == ["list.csv"]


def test_download_without_content_length_is_accepted(tmp_path, monkeypatch):
    _serve(monkeypatch, {"https://x/list": b"abc\n"})
    destination = tmp_path / "list.csv"
    download._stream("https://x/list", destination)
    assert destination.read_bytes() == b"abc\n"


def test_interrupted_download_leaves_no_destination_file(tmp_path, monkeypatch):
    body = b"0123456789" * 3
    _serve(monkeypatch, {"https://x/list": FakeResponse(body, fail_after=8)})
    monkeypatch.setattr(download, "CHUNK", 4)
    destination = tmp_path / "list.csv"
    with pytest.raises(ConnectionResetError):
        download._stream("https://x/list", destination)
    assert _files(tmp_path) == []


def test_interrupted_redownload_keeps_the_previous_file(tmp_path, monkeypatch):
    destination = tmp_path / "list.csv"
    destination.write_bytes(b"old complete file\n")
    _serve(monkeypatch, {"https://x/list": FakeResponse(b"new partial bytes", fail_after=4)})
    monkeypatch.setattr(download, "CHUNK", 4)
    with pytest.raises(ConnectionResetError):
        download._stream("https://x/list", destination)
    assert destination.read_bytes() == b"old complete file\n"
    assert _files(tmp_path) == ["list.csv"]


def test_content_length_mismatch_fails_and_leaves_no_file(tmp_path, monkeypatch):
    _serve(monkeypatch, {"https://x/list": FakeResponse(b"short", {"Content-Length": "100"})})
    destination = tmp_path / "list.csv"
    with pytest.raises(download.DownloadError, match="announced 100"):
        download._stream("https://x/list", destination)
    assert _files(tmp_path) == []


def test_invalid_content_length_fails_and_leaves_no_file(tmp_path, monkeypatch):
    _serve(monkeypatch, {"https://x/list": FakeResponse(b"abc", {"Content-Length": "3, 3"})})
    with pytest.raises(download.DownloadError, match="invalid Content-Length"):
        download._stream("https://x/list", tmp_path / "list.csv")
    assert _files(tmp_path) == []


def test_manifest_is_written_atomically(data_dir, monkeypatch):
    written = []
    monkeypatch.setattr(download, "atomic_write_text",
                        lambda path, text: written.append((path, text)))
    download._save_manifest({"b": 1, "a": 2})
    assert written == [(config.MANIFEST_PATH, json.dumps({"a": 2, "b": 1}, indent=2))]


# --- existing files ---------------------------------------------------------

# name, file under data/raw, download function, gzip-compressed
SOURCES = [
    ("tranco", "tranco.csv", download.download_tranco, False),
    ("tranco_subdomains", "tranco-subdomains.csv", download.download_tranco_subdomains, False),
    ("phishing_db_links", "phishing-links-ACTIVE.txt", download.download_phishing_db, False),
    ("extrahop", "extrahop.json.gz", download.download_extrahop, True),
]


# Recorded URLs where the code reads them; the full Tranco list ends in /1000000.
SEED_URLS = {"tranco": PY4VJ_META["download"], "tranco_subdomains": Y82QG_META["download"]}


def _seed(name, filename, compressed, body=b"line one\nline two\n", **extra):
    """Write a raw file and a manifest entry that describes it, as a real run would."""
    path = config.RAW_DIR / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(gzip.compress(body) if compressed else body)
    manifest = download._load_manifest()
    url = SEED_URLS.get(name, "https://x/" + filename)
    download._record(manifest, name, "test", url, path, 0, compressed=compressed, **extra)
    download._save_manifest(manifest)
    return path


def _seed_all():
    paths = {name: _seed(name, filename, compressed)
             for name, filename, _, compressed in SOURCES}
    # download_phishing_db handles two files.
    paths["phishing_db_domains"] = _seed("phishing_db_domains", "phishing-domains-ACTIVE.txt", False)
    return paths


def _block_downloads(monkeypatch):
    monkeypatch.setattr(download, "urlopen", _no_network)
    monkeypatch.setattr(requests, "post", _no_network)


def _snapshot_doc(**overrides) -> dict:
    """A structurally valid descriptor; only the sources under test matter."""
    zeros = "0" * 64
    tranco = {"list_id": "PY4VJ", "url": PY4VJ_META["download"],
              "size_bytes": 1, "sha256": zeros,
              "created_on": PY4VJ_META["created_on"]}
    phishing = {"repo": "Phishing-Database/Phishing.Database",
                "commit": "a" * 40, "url": "https://x/p.txt",
                "size_bytes": 1, "sha256": zeros}
    extrahop = {"repo": "ExtraHop/DGA-Detection-Training-Dataset",
                "commit": "b" * 40, "pointer_url": "https://x/pointer",
                "lfs_oid": zeros, "lfs_size": 1, "sha256": zeros,
                "row_count": 1}
    wordlist = {"repo": "dwyl/english-words", "commit": "c" * 40,
                "url": "https://x/words.txt", "sha256": zeros}
    sources = {
        "tranco": dict(tranco),
        "tranco_subdomains": {**tranco, "list_id": "Y82QG"},
        "phishing_db_links": dict(phishing),
        "phishing_db_domains": dict(phishing),
        "extrahop": extrahop,
        "wordlist": wordlist,
    }
    sources.update(overrides)
    return {"schema_version": 1, "snapshot": "test", "sources": sources}


def _write_snapshot(root, doc: dict):
    path = root / "snapshots" / "2026-11-30.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


@pytest.mark.parametrize("name,filename,function,compressed", SOURCES)
def test_skipped_file_makes_no_network_call_and_keeps_manifest_bytes(
        data_dir, monkeypatch, name, filename, function, compressed):
    _seed_all()
    before = config.MANIFEST_PATH.read_bytes()
    _block_downloads(monkeypatch)
    function()
    assert config.MANIFEST_PATH.read_bytes() == before


def test_skipped_wordlist_makes_no_network_call(data_dir, monkeypatch):
    wordlist = config.ROOT / "domainguard" / "dga" / "wordlist.txt"
    wordlist.parent.mkdir(parents=True)
    wordlist.write_text("apple\n", encoding="utf-8")
    _block_downloads(monkeypatch)
    download.download_wordlist()
    assert wordlist.read_text(encoding="utf-8") == "apple\n"
    assert not config.MANIFEST_PATH.exists()


@pytest.mark.parametrize("name,filename,function,compressed", SOURCES)
def test_hash_mismatch_raises_and_changes_nothing(
        data_dir, monkeypatch, name, filename, function, compressed):
    paths = _seed_all()
    # Same length, different bytes: only the hash can tell them apart.
    changed = gzip.compress(b"line one\nline TWO\n") if compressed else b"line one\nline TWO\n"
    paths[name].write_bytes(changed)
    before = config.MANIFEST_PATH.read_bytes()
    _block_downloads(monkeypatch)
    with pytest.raises(download.DownloadError, match="--force"):
        function()
    assert config.MANIFEST_PATH.read_bytes() == before
    assert paths[name].read_bytes() == changed


@pytest.mark.parametrize("name,filename,function,compressed", SOURCES)
def test_existing_file_without_manifest_entry_raises(
        data_dir, monkeypatch, name, filename, function, compressed):
    paths = _seed_all()
    manifest = download._load_manifest()
    del manifest[name]
    download._save_manifest(manifest)
    _block_downloads(monkeypatch)
    with pytest.raises(download.DownloadError, match=f"no '{name}' entry.*--force"):
        function()
    assert paths[name].exists()


def test_main_reports_a_refused_skip_as_a_failed_download(data_dir, monkeypatch, capsys):
    body = b"1,example.com\n"
    path = config.RAW_DIR / "tranco.csv"
    path.parent.mkdir(parents=True)
    path.write_bytes(body)
    snapshot = _write_snapshot(data_dir, _snapshot_doc(tranco={
        "list_id": "PY4VJ", "url": PY4VJ_META["download"],
        "size_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
        "created_on": PY4VJ_META["created_on"],
    }))
    _block_downloads(monkeypatch)
    assert download.main(["--tranco", "--snapshot", str(snapshot)]) == 1
    assert "use --force" in capsys.readouterr().err


def test_force_redownloads_a_pinned_wordlist_and_checks_its_hash(data_dir, monkeypatch):
    wordlist = config.ROOT / "domainguard" / "dga" / "wordlist.txt"
    wordlist.parent.mkdir(parents=True)
    wordlist.write_text("old\n", encoding="utf-8")
    body = b"apple\npear\n"
    entry = {"repo": "dwyl/english-words", "commit": "c" * 40,
             "url": "https://x/words.txt", "size_bytes": len(body),
             "sha256": hashlib.sha256(body).hexdigest()}
    _serve(monkeypatch, {entry["url"]: FakeResponse(body, {"Content-Length": str(len(body))})})
    download.download_wordlist(force=True, entry=entry)
    assert wordlist.read_bytes() == body


def test_kept_wordlist_must_match_the_snapshot_pin(data_dir, monkeypatch):
    wordlist = config.ROOT / "domainguard" / "dga" / "wordlist.txt"
    wordlist.parent.mkdir(parents=True)
    wordlist.write_text("old\n", encoding="utf-8")
    _block_downloads(monkeypatch)
    with pytest.raises(download.DownloadError, match="snapshot pins.*--force"):
        download.download_wordlist(entry={
            "repo": "dwyl/english-words", "commit": "c" * 40,
            "url": "https://x/words.txt", "sha256": "0" * 64})


# --- Tranco pinning -----------------------------------------------------------

def _fake_stream(streamed):
    def fake_stream(url, destination, **kwargs):
        streamed.append(url)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("1,example.com\n", encoding="utf-8")
    return fake_stream


def test_pinned_tranco_lists_use_the_id_endpoint(data_dir, monkeypatch):
    requested, streamed = [], []
    _serve(monkeypatch, {
        "https://tranco-list.eu/api/lists/id/PY4VJ": PY4VJ_META,
        "https://tranco-list.eu/api/lists/id/Y82QG": Y82QG_META,
    }, requested)
    monkeypatch.setattr(download, "_stream", _fake_stream(streamed))
    download.download_tranco(list_id="PY4VJ")
    download.download_tranco_subdomains(list_id="Y82QG")

    assert requested == ["https://tranco-list.eu/api/lists/id/PY4VJ",
                         "https://tranco-list.eu/api/lists/id/Y82QG"]
    assert streamed == [PY4VJ_META["download"], Y82QG_META["download"]]
    manifest = download._load_manifest()
    assert manifest["tranco"]["list_id"] == "PY4VJ"
    assert manifest["tranco"]["metadata_url"] == requested[0]
    assert manifest["tranco"]["created_on"] == PY4VJ_META["created_on"]
    assert manifest["tranco_subdomains"]["list_id"] == "Y82QG"
    assert manifest["tranco_subdomains"]["metadata_url"] == requested[1]


def test_unpinned_tranco_lists_follow_latest_and_main_list_date(data_dir, monkeypatch):
    requested, streamed = [], []
    dated = config.TRANCO_SUBDOMAINS_META_URL.format(date="20261128")
    _serve(monkeypatch, {config.TRANCO_META_URL: PY4VJ_META, dated: Y82QG_META}, requested)
    monkeypatch.setattr(download, "_stream", _fake_stream(streamed))
    download.download_tranco(prefix=10_000)
    download.download_tranco_subdomains()
    assert requested == [config.TRANCO_META_URL, dated]
    assert streamed[0] == "https://tranco-list.eu/download/PY4VJ/10000"


@pytest.mark.parametrize("function,list_id,meta,message", [
    (download.download_tranco, "PY4VJ", {**PY4VJ_META, "list_id": "OTHER"}, "returned list"),
    (download.download_tranco, "PY4VJ", {**PY4VJ_META, "available": False}, "not available"),
    (download.download_tranco, "Y82QG", Y82QG_META, "keeps subdomains"),
    (download.download_tranco_subdomains, "PY4VJ", PY4VJ_META, "drops subdomains"),
])
def test_pinned_list_metadata_is_checked_before_download(data_dir, monkeypatch,
                                                          function, list_id, meta, message):
    _serve(monkeypatch, {f"https://tranco-list.eu/api/lists/id/{list_id}": meta})
    monkeypatch.setattr(download, "_stream", _no_network)
    with pytest.raises(download.DownloadError, match=message):
        function(list_id=list_id)
    assert not config.MANIFEST_PATH.exists()


def test_pin_that_differs_from_the_existing_file_asks_for_force(data_dir, monkeypatch):
    _seed("tranco", "tranco.csv", False, list_id="PY4VJ")
    before = config.MANIFEST_PATH.read_bytes()
    _block_downloads(monkeypatch)
    download.download_tranco(list_id="PY4VJ")  # same list: kept without a call
    with pytest.raises(download.DownloadError, match="'PY4VJ', not '8PW6V'.*--force"):
        download.download_tranco(list_id="8PW6V")
    assert config.MANIFEST_PATH.read_bytes() == before


def test_kept_tranco_file_must_be_the_requested_prefix(data_dir, monkeypatch):
    # The old code kept the 1M file but recorded the URL of the prefix asked for.
    _seed("tranco", "tranco.csv", False, list_id="PY4VJ")
    before = config.MANIFEST_PATH.read_bytes()
    _block_downloads(monkeypatch)
    with pytest.raises(download.DownloadError, match="not the top 10000.*--force"):
        download.download_tranco(prefix=10_000)
    assert config.MANIFEST_PATH.read_bytes() == before


def test_list_kind_is_read_from_the_configuration():
    assert download._keeps_subdomains(PY4VJ_META) is False
    assert download._keeps_subdomains(Y82QG_META) is True
    assert download._keeps_subdomains({"configuration": {"filterPLD": True}}) is False
    # Metadata that does not say is not refused for the wrong reason.
    assert download._keeps_subdomains({"list_id": "PY4VJ"}) is None
    download._check_pinned({"list_id": "PY4VJ"}, "PY4VJ", subdomains=False)


def test_cli_uses_the_snapshot_and_requires_one(data_dir, monkeypatch, capsys):
    body = b"1,example.com\n"
    snapshot = _write_snapshot(data_dir, _snapshot_doc(tranco={
        "list_id": "PY4VJ", "url": PY4VJ_META["download"],
        "size_bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
        "created_on": PY4VJ_META["created_on"],
    }))
    requested = []
    _serve(monkeypatch, {
        "https://tranco-list.eu/api/lists/id/PY4VJ": PY4VJ_META,
        PY4VJ_META["download"]: FakeResponse(body, {"Content-Length": str(len(body))}),
    }, requested)
    assert download.main(["--tranco", "--snapshot", str(snapshot)]) == 0
    manifest = download._load_manifest()
    assert requested[0] == "https://tranco-list.eu/api/lists/id/PY4VJ"
    assert requested[1] == PY4VJ_META["download"]
    assert manifest["tranco"]["list_id"] == "PY4VJ"

    config.SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    for path in config.SNAPSHOT_DIR.glob("*.json"):
        path.unlink()
    with pytest.raises(SystemExit) as exit_info:
        download.main(["--tranco"])
    assert exit_info.value.code == 2
    assert "no snapshot descriptor" in capsys.readouterr().err

    bad = _write_snapshot(data_dir, {**_snapshot_doc(), "schema_version": 99})
    with pytest.raises(SystemExit) as exit_info:
        download.main(["--tranco", "--snapshot", str(bad)])
    assert exit_info.value.code == 2
    assert "schema_version" in capsys.readouterr().err


def test_list_id_is_validated_before_it_reaches_a_url(data_dir, monkeypatch):
    _block_downloads(monkeypatch)
    with pytest.raises(ValueError, match="not a Tranco list ID"):
        download.download_tranco(force=True, list_id="a/b")
    with pytest.raises(ValueError, match="not a Tranco list ID"):
        download.download_tranco_subdomains(force=True, list_id="Y82QG#")


def test_kept_file_must_match_the_snapshot_hash(data_dir, monkeypatch):
    body = b"line one\nline two\n"
    _seed("tranco", "tranco.csv", False, list_id="PY4VJ")
    entry = {"list_id": "PY4VJ", "url": PY4VJ_META["download"],
             "size_bytes": len(body), "sha256": "0" * 64,
             "created_on": PY4VJ_META["created_on"]}
    before = config.MANIFEST_PATH.read_bytes()
    _block_downloads(monkeypatch)
    with pytest.raises(download.DownloadError, match="snapshot pins.*--force"):
        download.download_tranco(entry=entry)
    assert config.MANIFEST_PATH.read_bytes() == before


def test_phishing_download_uses_the_snapshot_commit(data_dir, monkeypatch):
    commit = "d" * 40
    links = f"https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/{commit}/phishing-links-ACTIVE.txt"
    domains = f"https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/{commit}/phishing-domains-ACTIVE.txt"
    bodies = {links: b"http://a.example/\n", domains: b"a.example\n"}
    requested = []
    _serve(monkeypatch, {
        url: FakeResponse(body, {"Content-Length": str(len(body))})
        for url, body in bodies.items()
    }, requested)
    spawn = lambda url: {"repo": "Phishing-Database/Phishing.Database",
                         "commit": commit, "url": url,
                         "size_bytes": len(bodies[url]),
                         "sha256": hashlib.sha256(bodies[url]).hexdigest()}
    download.download_phishing_db(entries={
        "phishing_db_links": spawn(links),
        "phishing_db_domains": spawn(domains),
    })
    manifest = download._load_manifest()
    assert requested == [links, domains]
    assert manifest["phishing_db_links"]["commit"] == commit
    assert manifest["phishing_db_domains"]["commit"] == commit


def test_extrahop_pointer_must_match_the_snapshot(data_dir, monkeypatch):
    served = gzip.compress(b"tampered\n")
    oid = hashlib.sha256(served).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {len(served)}\n"
    entry = {"repo": "ExtraHop/DGA-Detection-Training-Dataset",
             "commit": "e" * 40, "pointer_url": "https://x/pointer",
             "lfs_oid": "0" * 64, "lfs_size": len(served),
             "sha256": hashlib.sha256(b"tampered\n").hexdigest(), "row_count": 1}
    _serve(monkeypatch, {entry["pointer_url"]: pointer.encode()})
    with pytest.raises(download.DownloadError, match="snapshot pins"):
        download.download_extrahop(entry=entry)
    assert not config.MANIFEST_PATH.exists()


# --- ExtraHop Git LFS ---------------------------------------------------------

LFS_HREF = "https://lfs.example/object"


def _fake_extrahop(monkeypatch, served: bytes, oid: str, size: int):
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n"
    _serve(monkeypatch, {
        download.EXTRAHOP_POINTER_URL: pointer.encode(),
        LFS_HREF: FakeResponse(served, {"Content-Length": str(len(served))}),
    })
    posted = []

    class Batch:
        def raise_for_status(self):
            pass

        def json(self):
            return {"objects": [{"oid": oid, "size": size,
                                 "actions": {"download": {"href": LFS_HREF}}}]}

    def fake_post(url, json=None, headers=None, timeout=0):
        posted.append(json["objects"])
        return Batch()

    monkeypatch.setattr(requests, "post", fake_post)
    return posted


def test_extrahop_checks_and_records_the_lfs_oid_and_size(data_dir, monkeypatch):
    content = b"# header\n" + b'{"domain": "abc", "threat": "dga"}\n' * 3
    served = gzip.compress(content)
    oid = hashlib.sha256(served).hexdigest()
    posted = _fake_extrahop(monkeypatch, served, oid, len(served))
    download.download_extrahop()
    entry = download._load_manifest()["extrahop"]
    assert posted == [[{"oid": oid, "size": len(served)}]]
    assert entry["lfs_oid"] == oid
    assert entry["lfs_size"] == entry["size_bytes"] == len(served)
    # The manifest's sha256 and row count still describe the decompressed bytes.
    assert entry["sha256"] == hashlib.sha256(content).hexdigest()
    assert entry["row_count"] == 4


@pytest.mark.parametrize("wrong", ["hash", "size"])
def test_extrahop_rejects_a_file_that_does_not_match_the_pointer(data_dir, monkeypatch, wrong):
    served = gzip.compress(b"tampered\n")
    oid = hashlib.sha256(served).hexdigest()
    size = len(served)
    if wrong == "hash":
        oid = hashlib.sha256(b"the real object").hexdigest()
    else:
        size += 1
    _fake_extrahop(monkeypatch, served, oid, size)
    with pytest.raises(download.DownloadError, match="SHA-256" if wrong == "hash" else "expected"):
        download.download_extrahop()
    assert _files(config.RAW_DIR) == []
    assert not config.MANIFEST_PATH.exists()


def test_extrahop_refuses_a_file_that_is_not_an_lfs_pointer():
    with pytest.raises(download.DownloadError, match="not a Git LFS pointer"):
        download._parse_lfs_pointer("version 1\noid md5:abc\nsize 12\n")


# --- the network guard in tests/conftest.py ---------------------------------

def test_network_is_blocked_by_default():
    with pytest.raises(RuntimeError, match="network access is blocked"):
        socket.create_connection(("localhost", 9))
    with pytest.raises(RuntimeError, match="network access is blocked"):
        socket.getaddrinfo("localhost", 80)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with pytest.raises(RuntimeError, match="network access is blocked"):
            sock.connect(("127.0.0.1", 9))
        with pytest.raises(RuntimeError, match="network access is blocked"):
            sock.connect_ex(("127.0.0.1", 9))
    with pytest.raises(RuntimeError, match="network access is blocked"):
        urllib.request.urlopen("http://localhost:9/", timeout=1)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="no Unix domain sockets")
def test_unix_domain_sockets_still_work(tmp_path):
    path = str(tmp_path / "s")
    with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
        server.bind(path)
        server.listen(1)
        client.connect(path)


@pytest.mark.allow_network
def test_allow_network_marker_leaves_sockets_untouched():
    # Only checks which functions are installed; it opens no connection.
    assert "connect" not in vars(socket.socket)
    assert socket.create_connection.__module__ == "socket"
    assert socket.getaddrinfo.__module__ == "socket"


@pytest.mark.parametrize("payload", [b"", b"not gzip at all", b"\x1f\x8b\x08\x00truncated"])
def test_damaged_existing_gzip_asks_for_force(tmp_path, monkeypatch, payload):
    from domainguard.data import download

    path = tmp_path / "extrahop.json.gz"
    path.write_bytes(payload)
    manifest = {"extrahop": {"sha256": "0" * 64, "size_bytes": len(payload)}}
    with pytest.raises(download.DownloadError, match="--force"):
        download._keep_existing(manifest, "extrahop", path, compressed=True)
    manifest["extrahop"]["size_bytes"] = len(payload) + 1  # truncated file
    with pytest.raises(download.DownloadError, match="size"):
        download._keep_existing(manifest, "extrahop", path, compressed=True)


def test_non_ascii_digit_content_length_is_rejected():
    from domainguard.data import download

    class Response:
        headers = {"Content-Length": "²"}

    with pytest.raises(download.DownloadError):
        download._content_length(Response())
