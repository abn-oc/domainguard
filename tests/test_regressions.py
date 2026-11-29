"""Regression tests for bugs found while building and running the pipeline.

Each test here protects a concrete failure that was observed during the build:
an ignored package directory, a missing manifest in smoke clones, a wrong
artifact key in the evaluation script, and the feature-cache optimisation that
had to preserve exact values.
"""

from __future__ import annotations

import json
import subprocess
from difflib import SequenceMatcher
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from domainguard import cli, config
from domainguard.data import build
from domainguard.evasion.rewrite import KINDS, rewrite
from domainguard.features import (PHISH_GROUPS, PHISH_HOST_GROUPS, FeatureExtractor,
                                  _brand_features, _brand_items)
from domainguard.ngram import out_of_fold_scores
from domainguard.normalize import normalize
from scripts import evaluate, make_report


def _reference_brand_features(norm) -> dict[str, float]:
    """Slow but literal implementation used as the cache oracle."""
    registered = norm.registered_domain
    blob = (norm.subdomain + " " + norm.path + " " + norm.query).lower()
    sld = norm.sld_label.lower()
    values = {
        "brand_in_wrong_place": 0.0,
        "brand_in_sld_not_official": 0.0,
        "brand_fuzzy_score": 0.0,
    }
    best = 0.0
    for token, official in _brand_items():
        if registered in official:
            continue
        if token in blob:
            values["brand_in_wrong_place"] = 1.0
        if token in sld:
            values["brand_in_sld_not_official"] = 1.0
        if sld:
            best = max(best, SequenceMatcher(None, sld, token).ratio())
    values["brand_fuzzy_score"] = best
    return values


def test_brand_fuzzy_cache_matches_literal_implementation():
    urls = (
        "http://paypa1-secure.com/login",
        "http://example.co.uk/a?b=1",
        "http://login.bank-of-america.com/verify",
        "not a url at all",
    )
    for raw in urls:
        norm = normalize(raw)
        expected = _reference_brand_features(norm)
        assert _brand_features(norm) == expected
        # Second call exercises the cache; values must be identical.
        assert _brand_features(norm) == expected


def test_rewrite_transforms_are_fixed_string_edits():
    url = "http://Example.com/Login?a=1"
    expected = (
        "http://example.com/Login?a=1",
        "http://EXAMPLE.COM/Login?a=1",
        "http://login.example.com/Login?a=1",
        "http://Example.com/Login?a=1/index.html",
        "http://exa-mple.com/Login?a=1",
        "http://example.c0m/Login?a=1",
    )
    assert tuple(rewrite(url, kind) for kind in KINDS) == expected
    assert rewrite("", "case") == ""  # no host means no transformation
    with pytest.raises(ValueError):
        rewrite(url, "unknown")


def test_train_model_returns_documented_result_contract(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    rows = []
    for label in (0, 1):
        for index in range(20):
            rows.append({
                "domain": f"{'a' if label == 0 else 'x'}{index}zz",
                "registered_domain": f"d{label}{index}.com",
                "family": "benign" if label == 0 else "rand_alnum",
                "source": "tranco" if label == 0 else "generated",
                "label": label,
            })
    frame = pd.DataFrame(rows)
    result = evaluate.models.train_model(
        "dga", seed=42, frames={"train": frame, "val": frame, "test": frame}, save=False
    )
    assert set(("artifact", "sidecar", "x_test", "test_labels")) <= set(result)
    assert "forest" in result["artifact"]
    assert result["x_test"].shape == (40, 11)
    assert result["test_labels"].shape == (40,)


def test_build_smoke_reads_only_limited_lines(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    processed = tmp_path / "processed"
    raw.mkdir()
    (raw / "tranco.csv").write_text(
        "".join(f"{i},name{i}.com\n" for i in range(100)), encoding="utf-8"
    )
    (raw / "phishing-links-ACTIVE.txt").write_text(
        "".join(f"http://phish{i}.com/login\n" for i in range(100)), encoding="utf-8"
    )
    (raw / "tranco-subdomains.csv").write_text(
        "".join(f"{i},name{i}.com\n" for i in range(100)), encoding="utf-8"
    )
    monkeypatch.setattr(config, "RAW_DIR", raw)
    monkeypatch.setattr(config, "PROCESSED_DIR", processed)
    monkeypatch.setattr(config, "MANIFEST_PATH", tmp_path / "missing_manifest.json")
    monkeypatch.setattr(build, "SMOKE_LINE_LIMIT", 10)

    meta = build.build(smoke=True, n_per_class=10, seed=42)
    assert meta["tranco_rows"] == 10
    assert meta["smoke"] is True
    phish_train = pd.read_pickle(processed / "phish_train.pkl")
    assert len(phish_train) <= 20  # balanced 10 per class requested
    assert set(phish_train["label"]) == {0, 1}


def test_evaluate_manifest_is_optional(tmp_path, monkeypatch):
    missing = tmp_path / "missing.json"
    monkeypatch.setattr(config, "MANIFEST_PATH", missing)
    assert evaluate._load_manifest() == {}
    missing.write_text(json.dumps({"tranco": {"list_id": "test"}}), encoding="utf-8")
    assert evaluate._load_manifest() == {"tranco": {"list_id": "test"}}


def test_make_report_requires_scanner_section(tmp_path, monkeypatch):
    results_dir = tmp_path / "docs"
    figures_dir = results_dir / "figures"
    figures_dir.mkdir(parents=True)
    for name in ("a.png", "b.png", "c.png", "d.png", "e.png"):
        (figures_dir / name).write_bytes(b"png")
    monkeypatch.setattr(config, "RESULTS_DIR", results_dir)
    monkeypatch.setattr(config, "FIGURES_DIR", figures_dir)

    markers = ["Main metrics", "Ablations", "Prevalence-aware",
               "Leave-one-family-out", "External real-data test", "Evasion tests"]
    (results_dir / "results.md").write_text("\n".join(markers), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Scanner on simulated"):
        make_report.main([])

    with (results_dir / "results.md").open("a", encoding="utf-8") as handle:
        handle.write("\nScanner on simulated DNS traffic\n")
    assert make_report.main([]) == 0


def test_gitignore_keeps_package_data_but_ignores_downloads():
    text = (config.ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "/data/" in text
    assert "\ndata/\n" not in text

    git_dir = config.ROOT / ".git"
    if not git_dir.exists():
        pytest.skip("not a git checkout")
    package_module = subprocess.run(
        ["git", "check-ignore", "-q", "domainguard/data/build.py"],
        cwd=config.ROOT, capture_output=True,
    )
    assert package_module.returncode != 0, "package module must not be ignored"
    raw_data = subprocess.run(
        ["git", "check-ignore", "-q", "data/raw/tranco.csv"],
        cwd=config.ROOT, capture_output=True,
    )
    assert raw_data.returncode == 0, "downloaded data must be ignored"


def test_cli_exit_codes(monkeypatch):
    fake = {"thresholds": {"threshold_1pct": 0.5, "threshold_0p1pct": 0.9}}
    monkeypatch.setattr(cli.models, "load_model", lambda name: fake)
    monkeypatch.setattr(
        cli.models, "score",
        lambda model, values: [0.9 if "phish" in str(values[0]) else 0.1],
    )
    monkeypatch.setattr(cli.models, "features_for_visualisation", lambda model, raw: [])

    assert cli.main(["check", "http://benign.com", "--json"]) == 0
    assert cli.main(["check", "http://phish.example", "--json"]) == 1
    assert cli.main(["check", "hxxps://bad[.]example/login", "--json"]) == 2


def test_committed_sample_log_is_small():
    if not config.SAMPLE_LOG.exists():
        pytest.skip("sample log not generated yet")
    assert config.SAMPLE_LOG.stat().st_size < 1_000_000
    header = config.SAMPLE_LOG.read_text(encoding="utf-8").splitlines()[:5]
    assert any(line.startswith("#fields") for line in header)


def test_scanner_uses_strict_threshold_even_when_1pct_is_low(tmp_path, monkeypatch):
    from domainguard.scanner import dns_scan

    log = tmp_path / "dns.log"
    log.write_text(
        "#fields\tts\tid.orig_h\tquery\trcode_name\n"
        "1\t10.0.0.1\tone.example\tNOERROR\n"
        "2\t10.0.0.1\ttwo.example\tNOERROR\n"
        "3\t10.0.0.1\tthree.example\tNOERROR\n",
        encoding="utf-8",
    )
    fake = {"thresholds": {"threshold_1pct": 0.1, "threshold_0p1pct": 0.8}}
    monkeypatch.setattr(dns_scan.models, "load_model", lambda name: fake)
    monkeypatch.setattr(dns_scan.models, "score", lambda model, values: [0.5] * len(values))
    report = dns_scan.scan_log(log, min_flags=1)
    assert report["thresholds"]["threshold_key"] == "threshold_0p1pct"
    assert report["ranked_clients"] == []  # 0.5 clears 1% but not 0.1%


@pytest.mark.parametrize("host,sld,registered,subdomain", [
    ("qzxkvj.example", "qzxkvj", "qzxkvj.example", ""),
    ("a.b.qzxkvj.local", "qzxkvj", "qzxkvj.local", "a.b"),
    ("localhost", "localhost", "localhost", ""),
])
def test_unrecognised_suffix_is_not_the_scored_label(host, sld, registered, subdomain):
    norm = normalize(host)
    assert (norm.sld_label, norm.registered_domain, norm.subdomain) == (sld, registered, subdomain)
    assert norm.tld == ""


def test_scanner_gives_dga_model_the_name_not_the_suffix(tmp_path, monkeypatch):
    from domainguard.scanner import dns_scan

    log = tmp_path / "dns.log"
    log.write_text(
        "#fields\tts\tid.orig_h\tquery\trcode_name\n"
        "1\t10.0.0.1\tqzxkvj.example\tNOERROR\n"
        "2\t10.0.0.1\twpfhbn.example\tNOERROR\n",
        encoding="utf-8",
    )
    seen: dict[str, list] = {}

    def load(name):
        return {"name": name, "thresholds": {"threshold_0p1pct": 0.5}}

    def score(model, values):
        seen[model["name"]] = list(values)
        return [0.0] * len(values)

    monkeypatch.setattr(dns_scan.models, "load_model", load)
    monkeypatch.setattr(dns_scan.models, "score", score)
    dns_scan.scan_log(log)
    assert sorted(seen["dga"]) == ["qzxkvj", "wpfhbn"]


def test_simulator_labels_match_the_domains_the_scanner_reports(tmp_path, monkeypatch):
    from domainguard.data import simulate_dns

    def frame(rows):
        return pd.DataFrame(rows, columns=["domain", "registered_domain", "label"])

    phish_test = frame([(None, f"good{i}.com", 0) for i in range(30)]
                       + [(None, f"bad{i}.com", 1) for i in range(10)])
    dga_test = frame([(f"fine{i}", f"fine{i}.com", 0) for i in range(30)]
                     + [(f"qzx{i}", f"qzx{i}", 1) for i in range(10)])
    for prefix in ("phish", "dga"):
        frame([("seen", "seen.com", 0)]).to_pickle(tmp_path / f"{prefix}_train.pkl")
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    monkeypatch.setattr(simulate_dns, "_test_rows", lambda: (phish_test, dga_test))

    summary = simulate_dns.simulate(out_dir=tmp_path / "sim", n_clients=4)
    logged: dict[str, set] = {}
    for line in Path(summary["log"]).read_text(encoding="utf-8").splitlines()[2:]:
        _ts, client, query, _rcode = line.split("\t")
        logged.setdefault(client, set()).add(normalize(query).registered_domain)
    labels = pd.read_csv(summary["labels"]).fillna("")
    infected = labels[labels.label == "infected"]
    assert set(infected.client_type) == {"infected_dga", "infected_phish"}
    for row in infected.itertuples():
        truth = set(row.malicious_domains.split())
        assert truth and truth <= logged[row.client]


def test_ablations_use_only_the_groups_of_each_model(tmp_path, monkeypatch):
    model_groups = {"phish_host": ("length", "ngram", "flags"), "dga": ("length", "ngram")}
    trained: list[tuple[str, tuple[str, ...]]] = []
    frame = pd.DataFrame({"raw_url": ["a.com", "b.com"], "domain": ["a", "b"], "label": [0, 1]})
    for prefix in ("phish", "dga"):
        frame.to_pickle(tmp_path / f"{prefix}_test.pkl")
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    thresholds = {"threshold_1pct": 0.5}

    class Forest:
        def predict_proba(self, x):
            return np.array([[0.9, 0.1], [0.1, 0.9]])

    def train(name, seed, groups, save):
        trained.append((name, groups))
        return {"artifact": {"forest": Forest(), "thresholds": thresholds},
                "x_test": None, "test_labels": frame.label.to_numpy()}

    monkeypatch.setattr(evaluate.models, "load_model",
                        lambda name, seed: {"groups": model_groups[name], "thresholds": thresholds})
    monkeypatch.setattr(evaluate.models, "score", lambda model, values: np.array([0.1, 0.9]))
    monkeypatch.setattr(evaluate.models, "train_model", train)

    rows, _chart = evaluate._ablations(42)
    for name, groups in model_groups.items():
        dropped = [row["dropped"] for row in rows if row["model"] == name]
        assert dropped == list(groups)
        for group, (_name, used) in zip(dropped, [t for t in trained if t[0] == name]):
            assert used == tuple(g for g in groups if g != group)


def test_host_only_features_ignore_path_and_query():
    bare = "http://shop.example.com"
    long = bare + "/paypal/login/verify.php?account=1&update=bank"
    host = FeatureExtractor(PHISH_HOST_GROUPS)
    assert host.extract_one(bare) == host.extract_one(long)
    # Dropping one group (as the ablations do) must stay host-only.
    ablated = FeatureExtractor(tuple(g for g in PHISH_HOST_GROUPS if g != "length"))
    assert ablated.extract_one(bare) == ablated.extract_one(long)
    full = FeatureExtractor(PHISH_GROUPS)
    assert full.extract_one(bare) != full.extract_one(long)


def test_benign_phishing_rows_have_subdomains_and_stay_unseen(tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    processed = tmp_path / "processed"
    raw.mkdir()
    (raw / "tranco.csv").write_text(
        "".join(f"{i},name{i}.com\n" for i in range(200)), encoding="utf-8")
    hosts = [f"{prefix}name{i}.com" for i in range(200) for prefix in ("", "www.", "docs.")]
    hosts += ["unlisted.org", "4.3.2.1.in-addr.arpa"]
    (raw / "tranco-subdomains.csv").write_text(
        "".join(f"{i},{host}\n" for i, host in enumerate(hosts)), encoding="utf-8")
    (raw / "phishing-links-ACTIVE.txt").write_text(
        "".join(f"http://phish{i}.com/login\n" for i in range(100)), encoding="utf-8")
    monkeypatch.setattr(config, "RAW_DIR", raw)
    monkeypatch.setattr(config, "PROCESSED_DIR", processed)
    monkeypatch.setattr(config, "MANIFEST_PATH", tmp_path / "missing_manifest.json")

    build.build(n_per_class=60, seed=42)
    frames = {(prefix, split): pd.read_pickle(processed / f"{prefix}_{split}.pkl")
              for prefix in ("phish", "dga") for split in build.SPLITS}
    domains = {key: set(frame.registered_domain) for key, frame in frames.items()}
    for split in build.SPLITS:
        benign = frames[("phish", split)].query("label == 0")
        assert len(benign) == len(frames[("phish", split)].query("label == 1"))
        assert benign.raw_url.str.startswith("docs.").any()
        assert benign.registered_domain.str.match(r"name\d+\.com$").all()
    for first in build.SPLITS:
        for second in build.SPLITS:
            if first != second:
                assert not domains[("phish", first)] & domains[("phish", second)]
    trained = domains[("phish", "train")] | domains[("dga", "train")]
    assert not trained & (domains[("phish", "test")] | domains[("dga", "test")])


def test_grouped_ngram_folds_never_score_a_relative():
    names = ["zzqx.one.com", "zzqx.two.com"] + [f"plain{i}.net" for i in range(20)]
    groups = ["family", "family"] + [f"g{i}" for i in range(20)]
    # Changing one relative must never change the other's score.
    changed = [names[0], "zzqx.zzqx.zzqx.com", *names[2:]]
    for seed in range(10):
        before = out_of_fold_scores(names, seed=seed, groups=groups)
        after = out_of_fold_scores(changed, seed=seed, groups=groups)
        assert before[0] == after[0]
    # Row-wise folds do leak between relatives, so the check above can fail.
    assert any(out_of_fold_scores(names, seed=s)[0] != out_of_fold_scores(changed, seed=s)[0]
               for s in range(10))
    # Unique groups keep the original row-wise folds (the DGA model relies on this).
    assert out_of_fold_scores(names) == out_of_fold_scores(names, groups=list(range(len(names))))


def test_subdomain_download_follows_main_list_date_and_keeps_provenance(tmp_path, monkeypatch):
    import io

    from domainguard.data import download

    monkeypatch.setattr(config, "ROOT", tmp_path)
    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "RAW_DIR", tmp_path / "raw")
    monkeypatch.setattr(config, "MANIFEST_PATH", tmp_path / "manifest.json")
    config.MANIFEST_PATH.write_text(
        json.dumps({"tranco": {"created_on": "2026-01-02T22:00:00"}}), encoding="utf-8")
    requested = []

    def fake_urlopen(request, timeout=0):
        requested.append(request.full_url)
        return io.BytesIO(json.dumps({"list_id": "SUB1", "download": "https://x/y"}).encode())

    def fake_stream(url, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("1,www.a.com\n", encoding="utf-8")

    monkeypatch.setattr(download, "urlopen", fake_urlopen)
    monkeypatch.setattr(download, "_stream", fake_stream)
    download.download_tranco_subdomains()
    assert "date/20260102?subdomains=true" in requested[0]
    first = config.MANIFEST_PATH.read_text(encoding="utf-8")
    assert json.loads(first)["tranco_subdomains"]["list_id"] == "SUB1"
    download.download_tranco_subdomains()  # existing file: nothing is relabelled
    assert len(requested) == 1
    assert config.MANIFEST_PATH.read_text(encoding="utf-8") == first


def test_hostname_shape_report_counts_each_shape(tmp_path, monkeypatch):
    pd.DataFrame({
        "raw_url": ["a.com", "www.b.com", "x.c.com", "http://y.d.com/p"],
        "label": [0, 0, 0, 1],
    }).to_pickle(tmp_path / "phish_test.pkl")
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    monkeypatch.setattr(evaluate.models, "score",
                        lambda model, values: [0.9 if "x." in str(v) else 0.1 for v in values])
    model = {"thresholds": {"threshold_1pct": 0.5, "threshold_0p1pct": 0.95}}
    shapes, prefixes = evaluate._hostname_shapes(model)
    benign = {row["shape"]: row for row in shapes if row["class"] == "benign"}
    assert [benign[s]["rows"] for s in ("no subdomain", "www only", "other subdomain")] == [1, 1, 1]
    assert benign["other subdomain"]["flagged_1pct"] == "1.0000"
    assert benign["other subdomain"]["flagged_0p1pct"] == "0.0000"
    assert [row["prefix"] for row in prefixes][:2] == ["(none)", "www."]
