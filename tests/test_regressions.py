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
    # The old transforms dropped userinfo and port, put /index.html after the
    # query, left 'percent' as a no-op and turned '.com' into '.c0m'.
    url = "http://user@secure.Example.com:8080/Login?a=1#top"
    expected = (
        "http://user@SECURE.EXAMPLE.COM:8080/Login?a=1#top",        # case
        "http://user@secure.%45xample.com:8080/Login?a=1#top",      # percent
        "http://user@secure.Example.com.:8080/Login?a=1#top",       # trailing_dot
        url,                                                        # unicode_form
        "http://user@secure.Example.com:8080/Login/index.html?a=1#top",  # path_add
        "http://user@Example.com:8080/Login?a=1#top",               # drop_subdomain
        "http://user@login.secure.Example.com:8080/Login?a=1#top",  # subdomain_add
        "http://user@safe.Example.com:8080/Login?a=1#top",          # keyword_swap
        "http://user@secure.Exa-mple.com:8080/Login?a=1#top",       # hyphen
        "http://user@secure.3xample.com:8080/Login?a=1#top",        # sld_digit_sub
        # unicode_confusable: the capital E becomes the Cyrillic capital IE.
        "http://user@secure.\N{CYRILLIC CAPITAL LETTER IE}xample.com:8080/Login?a=1#top",
        "http://user@secure.Example.net:8080/Login?a=1#top",        # tld_swap
    )
    assert tuple(rewrite(url, kind) for kind in KINDS) == expected
    assert rewrite("http://xyz.com/", "sld_digit_sub") == "http://xyz.com/"  # never 'xyz.c0m'
    assert rewrite("", "case") == ""  # no host means no transformation
    for old_kind in ("unknown", "subdomain", "path", "homoglyph"):
        with pytest.raises(ValueError):
            rewrite(url, old_kind)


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
    # Defanged input is refanged at the boundary and scored.
    assert cli.main(["check", "hxxps://phish[.]example/login", "--json"]) == 1
    assert cli.main(["check", "http://a..b/", "--json"]) == 2  # empty middle label
    assert cli.main(["check", "", "--json"]) == 2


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
        return pd.DataFrame(rows, columns=["raw_url", "domain", "registered_domain", "label"])

    phish_test = frame([(f"www{i}.good{i}.com", None, f"good{i}.com", 0) for i in range(30)]
                       + [(f"http://login.bad{i}.com/x", None, f"bad{i}.com", 1) for i in range(10)])
    dga_test = frame([(None, f"fine{i}", f"fine{i}.com", 0) for i in range(30)]
                     + [(None, f"qzx{i}", f"qzx{i}", 1) for i in range(10)])
    for prefix in ("phish", "dga"):
        frame([("seen.com", "seen", "seen.com", 0)]).to_pickle(tmp_path / f"{prefix}_train.pkl")
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    monkeypatch.setattr(simulate_dns, "_test_rows", lambda: (phish_test, dga_test))

    summary = simulate_dns.simulate(out_dir=tmp_path / "sim", n_clients=4)
    logged: dict[str, set] = {}
    queries: set[str] = set()
    for line in Path(summary["log"]).read_text(encoding="utf-8").splitlines()[2:]:
        _ts, client, query, _rcode = line.split("\t")
        queries.add(query)
        logged.setdefault(client, set()).add(normalize(query).registered_domain)
    labels = pd.read_csv(summary["labels"]).fillna("")
    infected = labels[labels.label == "infected"]
    assert set(infected.client_type) == {"infected_dga", "infected_phish"}
    for row in infected.itertuples():
        truth = set(row.malicious_domains.split())
        assert truth and truth <= logged[row.client]
    # Phishing and benign test rows are logged as full hostnames, not domains.
    assert any(query.startswith("login.bad") for query in queries)
    assert not any(query.startswith("bad") for query in queries)
    assert any(query.startswith("www") and ".good" in query for query in queries)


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

    def fake_stream(url, destination, **kwargs):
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


def _fake_scanner_models(monkeypatch, module, flag, dga_flag=lambda label: False):
    """Stand-in models: the phishing model flags values for which flag() is true,
    the DGA model labels for which dga_flag() is true."""
    seen: dict[str, list] = {}

    def load(name, seed=None):
        return {"name": name, "thresholds": {"threshold_0p1pct": 0.5}}

    def score(model, values):
        values = list(values)
        seen.setdefault(model["name"], []).extend(values)
        chosen = dga_flag if model["name"] == "dga" else flag
        return [0.9 if chosen(value) else 0.1 for value in values]

    monkeypatch.setattr(module.models, "load_model", load)
    monkeypatch.setattr(module.models, "score", score)
    return seen


def test_scanner_scores_full_hostnames_and_counts_each_domain_once(tmp_path, monkeypatch):
    from domainguard.scanner import dns_scan

    rows = [
        ("10.0.0.1", "login.evil.com"), ("10.0.0.1", "www.evil.com"),
        ("10.0.0.1", "cdn1.big.com"), ("10.0.0.1", "cdn2.big.com"),
        ("10.0.0.1", "cdn3.big.com"), ("10.0.0.1", "plain.org"),
        ("10.0.0.1", "www.evil.com"), ("10.0.0.1", "www.evil.com"),
        ("10.0.0.1", "LOGIN.EVIL.COM."),
        ("10.0.0.2", "www.evil.com"), ("10.0.0.2", "BIG.com."),
        ("10.0.0.3", "qzxkvj.example"), ("10.0.0.3", "wpfhbn.example"),
        ("10.0.0.3", "wpfhbn.example"), ("10.0.0.3", "www.ok.org"),
        ("10.0.0.3", "login.qzxkvj.example"),
    ]
    log = tmp_path / "dns.log"
    log.write_text("#fields\tts\tid.orig_h\tquery\trcode_name\n" + "".join(
        f"{i}\t{client}\t{query}\tNOERROR\n" for i, (client, query) in enumerate(rows)),
        encoding="utf-8")
    seen = _fake_scanner_models(
        monkeypatch, dns_scan, lambda value: value.startswith(("login.", "cdn")),
        dga_flag=lambda label: label in {"qzxkvj", "wpfhbn"})

    report = dns_scan.scan_log(log, min_flags=2)
    assert sorted(seen["phish_host"]) == sorted(
        {"login.evil.com", "www.evil.com", "cdn1.big.com", "cdn2.big.com",
         "cdn3.big.com", "plain.org", "big.com", "qzxkvj.example", "wpfhbn.example",
         "www.ok.org", "login.qzxkvj.example"})
    assert sorted(seen["dga"]) == ["big", "evil", "ok", "plain", "qzxkvj", "wpfhbn"]
    rows_by_client = {row["client"]: row for row in report["ranked_clients"]}
    # Four flagged hostnames under two registered domains count as two.
    assert set(rows_by_client) == {"10.0.0.1", "10.0.0.3"}
    row = rows_by_client["10.0.0.1"]
    assert row["flagged_domains"] == 2
    assert row["domains"] == ["big.com", "evil.com"]
    assert row["hosts"] == ["cdn1.big.com", "cdn2.big.com", "cdn3.big.com", "login.evil.com"]
    # Queries to flagged hostnames count (login.evil.com twice, whatever its
    # case or trailing dot); the three to www.evil.com do not.
    assert row["flagged_queries"] == 5
    # A DGA flag covers every query to the domain, and a flagged hostname under
    # it is not counted twice.
    row = rows_by_client["10.0.0.3"]
    assert row["domains"] == ["qzxkvj.example", "wpfhbn.example"]
    assert row["hosts"] == ["login.qzxkvj.example"]
    assert row["flagged_queries"] == 4 <= row["total_queries"]
    # 10.0.0.2 queried only unflagged hostnames under the same domains.
    assert "10.0.0.2" not in rows_by_client
    assert report["flagged_domains"] == ["big.com", "evil.com", "qzxkvj.example",
                                         "wpfhbn.example"]
    assert report["flagged_hosts"] == ["cdn1.big.com", "cdn2.big.com", "cdn3.big.com",
                                       "login.evil.com", "login.qzxkvj.example"]
    assert report["phish_input"] == "host"

    # Registered-domain mode reproduces the earlier scanner: the phishing model
    # sees only registered domains and a flag covers every query to the domain.
    seen = _fake_scanner_models(
        monkeypatch, dns_scan, lambda value: value.startswith(("login.", "cdn")) or value == "evil.com",
        dga_flag=lambda label: label in {"qzxkvj", "wpfhbn"})
    baseline = dns_scan.scan_log(log, min_flags=1, phish_input="registered_domain")
    assert sorted(seen["phish_host"]) == ["big.com", "evil.com", "ok.org", "plain.org",
                                          "qzxkvj.example", "wpfhbn.example"]
    assert [(row["client"], row["flagged_domains"], row["flagged_queries"])
            for row in baseline["ranked_clients"]] == [
        ("10.0.0.3", 2, 4), ("10.0.0.2", 1, 1), ("10.0.0.1", 1, 5)]
    assert baseline["flagged_domains"] == ["evil.com", "qzxkvj.example", "wpfhbn.example"]
    assert baseline["flagged_hosts"] == ["evil.com"]
    with pytest.raises(ValueError):
        dns_scan.scan_log(log, phish_input="url")


def test_scanner_evaluation_compares_hostname_and_domain_scoring(tmp_path, monkeypatch):
    log = tmp_path / "sim_dns.log"
    queries = [
        ("10.0.0.1", f"login.phish{i}.com") for i in range(3)
    ] + [
        ("10.0.0.2", "cdn-0123abcd.benign0.net"), ("10.0.0.2", "img.benign1.net"),
        ("10.0.0.2", "cdn-89abcdef.img.benign2.net"), ("10.0.0.2", "img.benign2.net"),
        ("10.0.0.2", "www.quiet.org"), ("10.0.0.3", "bare.org"),
    ]
    log.write_text("#separator \\x09\n#fields\tts\tid.orig_h\tquery\trcode_name\n" + "".join(
        f"{i}\t{client}\t{query}\tNOERROR\n" for i, (client, query) in enumerate(queries)),
        encoding="utf-8")
    labels = tmp_path / "sim_labels.csv"
    labels.write_text(
        "client,label,client_type,malicious_domains\n"
        "10.0.0.1,infected,infected_phish,phish0.com phish1.com phish2.com\n"
        "10.0.0.2,benign,benign_cdn_heavy,\n"
        "10.0.0.3,benign,benign,\n", encoding="utf-8")
    monkeypatch.setattr(evaluate, "simulate",
                        lambda **kwargs: {"log": str(log), "labels": str(labels)})
    # Flags one synthetic-prefix hostname, every login. host, and in
    # registered-domain mode the single domain phish2.com.
    _fake_scanner_models(
        monkeypatch, evaluate,
        lambda value: value.startswith(("login.", "cdn-89abcdef")) or value == "phish2.com")

    result = evaluate._scanner_evaluation(42)
    host, domain = result["modes"]["host"], result["modes"]["registered_domain"]
    assert (host["phish_input"], domain["phish_input"]) == ("host", "registered_domain")
    assert result["client_tp"] == 1 and result["client_fp"] == 0
    assert host["by_type"]["infected_phish"]["flagged_domains"] == 3
    assert domain["by_type"]["infected_phish"]["flagged_domains"] == 1
    assert domain["client_tp"] == 0  # one flagged domain is below min_flags
    # benign2.net is queried both with a real subdomain and with a synthetic
    # prefix; only the synthetic hostname is flagged, and the table says so.
    assert (host["benign_domains_flagged"], host["benign_domains"]) == (1, 5)
    assert (domain["benign_domains_flagged"], domain["benign_domains"]) == (0, 5)
    assert {row["kind"]: (row["flagged"], row["hosts"]) for row in result["benign_hosts"]} == {
        "bare or www": (0, 2),
        "subdomain from the test data": (0, 2),
        "synthetic cdn- prefix": (1, 2),
    }

    text = "\n".join(evaluate._scanner_markdown(result))
    assert "| full hostname | 1 / 1 | 0 / 2 | 0 / 0 | 3 / 3 | 1 / 5 |" in text
    assert "| registered domain | 0 / 1 | 0 / 2 | 0 / 0 | 1 / 3 | 0 / 5 |" in text
    assert "| synthetic cdn- prefix | 2 | 1 | 0.5000 |" in text
    assert "| infected_phish | 1 / 1 | 3 / 3 | 1.0000 |" in text


@pytest.mark.parametrize("row", [
    ("login.seen.com", None, "seen.com", 0),
    ("http://login.seen.com/x", None, "seen.com", 1),
])
def test_simulator_refuses_hostnames_under_a_training_domain(tmp_path, monkeypatch, row):
    from domainguard.data import simulate_dns

    def frame(rows):
        return pd.DataFrame(rows, columns=["raw_url", "domain", "registered_domain", "label"])

    phish_test = frame([(f"good{i}.com", None, f"good{i}.com", 0) for i in range(30)]
                       + [(f"bad{i}.com", None, f"bad{i}.com", 1) for i in range(10)] + [row])
    dga_test = frame([(None, f"fine{i}", f"fine{i}.com", 0) for i in range(30)]
                     + [(None, f"qzx{i}", f"qzx{i}", 1) for i in range(10)])
    for prefix in ("phish", "dga"):
        frame([("seen.com", "seen", "seen.com", 0)]).to_pickle(tmp_path / f"{prefix}_train.pkl")
    monkeypatch.setattr(config, "PROCESSED_DIR", tmp_path)
    monkeypatch.setattr(simulate_dns, "_test_rows", lambda: (phish_test, dga_test))
    with pytest.raises(AssertionError, match="leaked"):
        simulate_dns.simulate(out_dir=tmp_path / "sim", n_clients=4)


def test_chunked_scoring_equals_scoring_at_once(monkeypatch):
    from domainguard import models

    rows = [{"domain": f"{'a' if label == 0 else 'x'}{index}zz",
             "registered_domain": f"d{label}{index}.com",
             "family": "benign" if label == 0 else "rand_alnum",
             "source": "tranco" if label == 0 else "generated", "label": label}
            for label in (0, 1) for index in range(20)]
    frame = pd.DataFrame(rows)
    artifact = models.train_model("dga", seed=42, save=False,
                                  frames={"train": frame, "val": frame, "test": frame})["artifact"]
    artifact["extractor"] = models.DgaFeatureExtractor(
        artifact["groups"], models.CharTrigram.from_dict(artifact["ngram_sld"]))
    names = [f"q{i}zxv" for i in range(11)] + list(frame.domain)  # 51 names
    forest = artifact["forest"]
    whole = forest.predict_proba(artifact["extractor"].extract_many(names))[:, 1]
    batches: list[int] = []

    class Recorder:
        def predict_proba(self, x):
            batches.append(len(x))
            return forest.predict_proba(x)

    artifact["forest"] = Recorder()
    monkeypatch.setattr(models, "SCORE_CHUNK", 4)
    chunked = models.score(artifact, names)
    assert batches == [4] * 12 + [3]  # the last, partial batch is scored too
    # The forest adds tree votes across threads in varying order, so even two
    # unchunked calls can differ in the last bit (about 2e-16).
    assert chunked.shape == whole.shape
    assert np.allclose(chunked, whole, rtol=0, atol=1e-12)
    assert models.score(artifact, []).shape == (0,)
