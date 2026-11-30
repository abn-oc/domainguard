# Decisions and deviations from the handout

Fixed decisions from the handout are not re-litigated here. This file records
assumptions and places where the observed world differed from the handout.

1. **Python version.** The handout says Python 3.11. The build environment has
   Python 3.14.7 (and 3.12) but no 3.11 interpreter, so the project was built
   and tested on 3.14. `requirements.txt` is pinned to the versions that
   passed the test suite there. No 3.11-specific behaviour is used. The 2026-11-29
   results were produced on Python 3.14.10; the current snapshot results on
   Python 3.14.7 on Windows.
2. **Tranco download URL and pinning.** The API metadata field `download`
   already includes the 1M prefix (`.../download/<id>/1000000`). Appending
   another `/1000000` returns 404, so the downloader uses the field directly.
   The list is **pinned by ID** in the committed snapshot: `648JX` for the main
   list and `8PN2V` for the subdomain list in `snapshots/2026-11-30.json`. The
   downloader no longer resolves the latest list at run time.
3. **Tranco API instead of the `tranco` package.** The handout allows either.
   Direct HTTP calls to the documented API avoid an extra dependency and make
   the exact URL and list ID available for the manifest.
4. **ExtraHop filename and delivery.** The repository contains
   `dga-training-data-encoded.json.gz` (not `...-v3...`), stored in Git LFS.
   The downloader resolves the LFS pointer via GitHub's batch API. The
   decompressed file has a six-line copyright header followed by plain-text
   JSON lines; `domain` values are plain strings without TLDs. File name in
   the README is inconsistent with the repository — recorded in the audit.
5. **Historical phishing list unavailable.** `ALL-phishing-links.lst` is not in
   the GitHub repository and the official phish.co.za mirror returned HTTP
   503. We did not substitute an unverified mirror. Both ACTIVE files (links
   and domains) are used at a pinned commit. The ACTIVE links file's last
   commit is 2025-12-22, so staleness is reported rather than hidden.
   Optional feeds that only expose a rolling window are not used, because they
   cannot be reconstructed later (item 34).
6. **Phishing deduplication.** Full normalized URL deduplication is followed by
   keeping one row per registered domain, preferring link rows over bare domain
   rows. This is a stronger form of the handout's "within each split" rule and
   guarantees the grouped-split invariant.
7. **Split assignment.** Domain groups are shuffled with the global seed and
   greedily assigned to the split with the most remaining capacity until the
   70/15/15 targets are met. This keeps class sizes near the requested count
   without splitting a registered domain across partitions.
8. **DGA benign side.** DGA benign rows come from the Tranco train partition,
   then are split 70/15/15 by registered domain. DGA test benign names are
   therefore unseen by DGA training, which the simulator's leakage test
   verifies. ExtraHop benign names are never used in training.
9. **Simulation TLD.** DGA labels are TLD-less by design. For DNS log realism,
   simulated DGA queries append the reserved `.example` suffix. This is a log
   formatting choice only; the DGA model scores the label before the suffix
   (see item 20).
10. **Check threshold.** `domainguard check` and `/check` display verdicts at
    `threshold_1pct` (the proposal's headline operating point). The DNS scanner
    uses the stricter `threshold_0p1pct` by default, as required. `check` and
    `/check` pass only the hostname to the phishing models, so a path or query
    never affects their verdicts, including `check --model phish_full`.
11. **Feature contributions.** `check` ranks the top five features by
    value × global forest importance. It is an approximate, global explanation,
    not a per-prediction causal attribution. SHAP remains a stretch goal.
12. **Ablation and LOFO thresholds.** Ablated models use their own validation
    thresholds, so the reported F1/FPR change reflects a fully retrained
    model. Leave-one-family-out uses the full model's fixed validation
    threshold, as the handout specifies. Each ablation drops one group from the
    model's own groups, so `phish_host` has no `path` row.
13. **Word list.** `dwyl/english-words` is The Unlicense, so the file is
    committed. Words of length 3–9 are used, with brand tokens and common TLDs
    filtered out.
14. **No team ownership.** As directed, no owners are assigned to any task.
15. **Per-split class balance.** The cleaned phishing source produced about
    150,000 unique domains. With a requested 150,000 per class this gives
    105,000 / 22,500 / 22,500 malicious rows per split. Benign rows in the
    phishing frames are sampled down to the same counts, so every split is
    50/50. No malicious rows are invented. The actual counts are in
    `data/processed/build_meta.json` and `docs/results.md`.
16. **Feature-cache optimisation.** Brand fuzzy similarity is cached by
    (`sld`, `registered_domain`) and precomputed normalisation is reused when
    building training matrices. This changes no feature value; it only avoids
    repeating identical work across models. Model artefacts are joblib-compressed
    to keep them out of disk trouble; loading behaviour is unchanged.
17. **Smoke run.** `run_all.py --smoke` reads only the first 50,000 lines of
    each raw source and uses a 2,000-row external sample drawn from the first
    100,000 ExtraHop lines. This is a pipeline check, not a result: the full
    run uses all rows. Measured smoke runtime was 88 seconds. A smoke run overwrites
    `data/processed`, the seed-42 models, `docs/results.md` and the figures.
18. **Simulator volume.** The committed sample log and the scanner evaluation
    use 60 malicious queries per infected client (CLI default remains 8). At the
    scanner's strict 0.1% threshold the phishing model detects bare registered
    domains poorly, so this volume is needed for the minimum-evidence rule to
    produce ranked clients. The resulting recall is reported honestly in
    `docs/results.md`. At this volume every infected client is ranked, so the
    domain-level numbers are the informative ones (see item 27).
19. **Host-only features.** When a phishing model has no `path` group, the path
    and query are blanked before any feature is computed, because the length,
    character, keyword and brand groups also read them. `len_path`, `len_query`
    and `entropy_path` are therefore always zero in `phish_host`.
20. **Unrecognised suffixes.** For a name such as `abc.example` or `host.local`
    the last label is treated as the suffix (the Public Suffix List default
    rule), so the scored label is `abc` or `host`. `tld` stays empty. This
    changed the features of 2 phishing training rows.
21. **Percent-encoding rewrite does nothing.** The `percent` evasion transform
    encodes a letter, and standard encoding leaves letters unchanged. Its zero
    drop was not evidence of robustness. Fixed in item 31.
22. **Free-hosting rows.** All 13 free-hosting registered domains found in the
    phishing sources are also in the Tranco list, so overlap removal drops them.
    No phishing row in the splits is on a free host, and there is no separate
    free-host result. Some benign hosts are (78 in training, 11 in validation,
    none in test).
23. **Manifest after a skipped download.** A file that already exists is kept
    without a network call, but only after its size, SHA-256, manifest entry and
    snapshot pins are checked. Nothing is relabelled. A mismatch asks for
    `--force`; it never records a newer list ID over an older file. This fixes
    the behaviour described in earlier drafts of this item.
24. **Corrections made 2026-11-29.** Three bugs affected earlier results:
    - The scanner scored `example` instead of each simulated DGA name, and the
      simulator labels omitted the suffix, so no DGA detection was counted.
    - `phish_host` ablations added the path features back.
    - `phish_host` read the path and query through other feature groups. No
      benign training row has either (42.5% of phishing training rows do). In a
      one-off check of the old seed-42 model, adding `/index.html` to benign
      test domains raised the false-positive rate to 100%.

    | Measure (1% threshold unless noted) | First published (`8PW6V`) | Re-run before fixes (`PY4VJ`) | After fixes (`PY4VJ`) |
    |---|---|---|---|
    | `phish_host` F1 | 0.8101 | 0.8107 | 0.5793 |
    | `phish_host` recall | 0.6879 | 0.6877 | 0.4115 |
    | Scanner infected clients ranked (of 20) | 10 | 9 | 19 |
    | Scanner DGA-infected clients ranked (of 10) | not reported | 0 | 10 |
    | Scanner domain recall | 0.0395 | 0.0412 | 0.3538 |

    `docs/results.md` for the corrected run was generated from commit `bca2524`,
    which contains the fixes.
25. **Benign hosts for the phishing models (departs from the handout's source).**
    Benign phishing rows were bare registered domains, so the model flagged every
    benign test host given a `blog.`, `docs.` or `en.` prefix. They now come from
    the Tranco list that keeps subdomains, currently pinned as `8PN2V` in the
    2026-11-30 snapshot.
    - Hosts are sampled uniformly. Keeping one per registered domain would have
      cut the non-`www` subdomain share to about 10% or less; in training it is
      now 21%, against 24% for phishing.
    - Only hosts under a domain in the main list are used, so the phishing rows
      and overlap removal are unchanged. Reverse-DNS (`.arpa`) names are dropped.
    - Several benign rows may share a registered domain (88,837 domains across
      105,000 training rows). A domain's hosts stay in one split.
    - Domains in the DGA validation and test sets are excluded from phishing
      training. Before, this overlap was avoided only because two samplers used
      the same seed.
    - The n-gram model counts each domain's label once and holds all hosts of a
      domain out together.
    - The DGA data and model are unchanged.
26. **Effect of item 25.** One-off comparison of the seed-42 `phish_host` models
    on the new test split (not part of `results.md`):

    | | Bare-domain benign data | Subdomain benign data |
    |---|---|---|
    | Benign FPR at the model's own 1% threshold | 0.2206 | 0.0097 |
    | Benign hosts with a subdomain flagged | 1.0000 | 0.0182 |
    | Recall | 0.4121 | 0.2490 |
    | Precision | 0.6513 | 0.9625 |
    | AUC | 0.6960 | 0.8242 |

    The old model could not reach 1% FPR on this split: the lowest rate found by
    re-choosing its threshold on the new validation data was 0.0871, because many
    scores tie at 1.0. Headline recall and F1 are lower than in item 24 because
    those were measured on benign data without subdomains.

    `docs/results.md` was generated from commit `ac99e3b`, which contains the
    changes for item 25.
27. **Scanner scores full hostnames.** `phish_host` is trained on hostnames,
    but the scanner gave it only registered domains, discarding subdomains. It
    now scores each queried hostname, as `check` does.
    - A registered domain is flagged for a client when the DGA model flags its
      label or the phishing model flags a hostname under it that *this* client
      queried. Ranking still counts registered domains, so many hostnames under
      one domain count once.
    - "Flagged queries" counts every query to a DGA-flagged domain, plus only
      the queries to flagged hostnames. Each ranked client lists its flagged
      hostnames.
    - The simulator logs full test hostnames for phishing and phishing-side
      benign names; labels still name registered domains.
    - `docs/results.md` §11.7 scans the same log both ways:

    | Phishing model input | Phishing domains flagged | Benign domains flagged | Infected clients ranked |
    |---|---|---|---|
    | Registered domain (before) | 50 / 596 | 1 / 967 | 20 / 20 |
    | Full hostname (now) | 75 / 596 | 3 / 967 | 20 / 20 |

    Both extra benign flags come from the simulator's random `cdn-` prefixes;
    none of the 91 benign hostnames with real test subdomains was flagged.
    `scan_log(..., phish_input="registered_domain")` keeps the old behaviour for
    this comparison only.
28. **Batched scoring and last-bit noise.** `models.score` scores 10,000 values
    at a time so memory does not grow with the input. With `n_jobs=-1` the
    random forest adds tree votes across threads in varying order, so a score
    can differ in the last bit (about 2e-16) between two calls; batching does
    not add to this. A row whose score equals a threshold exactly could in
    principle flip.

    `docs/results.md` was generated from commit `9bc27f0`, which contains the
    changes for items 27 and 28.
29. **URL canonicalisation.** `normalize` reads URLs as browsers do
    (backslashes, percent-encoded and Unicode hosts, numeric IPv4) and marks
    unusable hosts with `invalid_reason`. `check` and the web form also accept
    defanged input. No training row changed. One validation row and one raw
    phishing line now count as invalid, so a rebuild would drop that domain and
    reshuffle the grouped splits. The splits behind the current results were
    built before this change.
30. **Model files and scores.** Artefacts are written atomically with a hash and
    size in the sidecar, checked on load; `scripts.train --backfill` upgrades
    older ones and `--skip-existing` resumes a run. `models.score` sums trees in
    a fixed order, which removes the last-bit noise in item 28 (the evaluation's
    ablation and leave-one-family-out steps still call the forest directly).
31. **Evasion transforms.** Each edits only what it says (never the suffix except
    `tld_swap`; userinfo and port are kept). They are split into five invariance
    checks and seven attacks. `percent` now writes a real escape (replaces
    item 21).
32. **DNS logs.** Invalid clients, non-DNS names and IP queries are counted and
    skipped, and a mostly unusable log produces a warning.
33. **Downloads and CI.** Downloads are atomic, a kept file is checked against
    the manifest without network access or relabelling (fixes item 23), all
    sources are pinned by a snapshot (item 34), and GitHub Actions runs the
    tests.

    Not done: the committed sample log still comes from the older simulator.

    `docs/results.md` was generated from commit `427605f`.
34. **Reproducible snapshot.** A run now starts from
    `snapshots/2026-11-30.json`, which pins the Tranco list IDs, the
    Phishing.Database commit, the ExtraHop commit and LFS object, and the word
    list, plus the size and SHA-256 of every file.
    - The descriptor contains no raw data, so it is committed and pushed. Raw
      files stay in gitignored `data/`, and old snapshots are left alone.
    - `download --all` uses the newest descriptor by default. There is no
      fallback to Tranco "latest", GitHub `master` or a floating LFS pointer; a
      mismatch is a hard error.
    - `build` re-hashes `data/raw`, checks every manifest pin and the committed
      word list, and records the descriptor name and hash in
      `data/processed/build_meta.json`. Model sidecars copy that record.
    - Optional feeds with no historical endpoint are not used: pinning a
      rolling window would be misleading, and the handout makes them optional.
      Phishing.Database supplies both phishing files.
    - The word-list pin is line-ending independent because a git checkout may
      convert CRLF. The ExtraHop LFS oid hashes the `.gz`; `sha256` and
      `row_count` describe the decompressed bytes.
    - Rotating the snapshot means a new dated file and regenerated results; see
      `snapshots/README.md`.
