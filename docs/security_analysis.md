# Security analysis

This analysis is written from the measured outputs in `docs/results.md`. No
number below is estimated or copied from a paper. The evaluation script is the
source, except where a figure is marked as a one-off check. The dataset snapshot is described in `docs/data_audit.md`.

## What the prototype does

DomainGuard scores **strings only**. It parses a URL or domain with a bundled
public-suffix list, extracts fixed numeric features, and applies one of three
random forests. It never resolves, fetches, or contacts a scored name. A unit
test patches sockets and HTTP libraries and confirms the check and scan paths
work with all network access blocked.

The DNS scanner gives the phishing model each queried hostname and the DGA
model each registered domain's label. A registered domain counts as flagged for
a client when the DGA model flags it or the phishing model flags a hostname
under it that the client queried. A client is ranked only after at least three
flagged domains (the default `--min-flags`). NXDOMAIN rate is displayed but is never a feature, never part of
ranking, and never part of an accuracy number.

## Targets: measured, met or missed

The table is filled from `docs/results.md` after the full multi-seed run.

| Proposal target | Measured value | Met? |
|---|---|---|
| Phishing F1 above 0.95 at about 1% FPR | `phish_host` F1 0.3814 ± 0.0032, recall 0.2381 at test FPR 0.0104 ± 0.0002 (5 seeds) | Missed |
| DGA works on unseen families at about 1% FPR | Leave-one-family-out mean recall 0.3141 (rand_alnum 0.4139, hex 0.1843, cv_pronounceable 0.0016, sparse_digits 0.9703, dict_join 0.0007); benign FPR 0.0068–0.0129 | Missed |
| Evasion tests reported honestly | 12 URL rewrites (5 invariance checks, 7 attacks) and 4 dictionary-style DGA families reported in §11.6 | Met, with limits |
| CLI, DNS scanner and web demo run offline | 630 tests pass, including sockets and HTTP blocked during check/scan; web demo binds 127.0.0.1 with debug off | Met |

## What does not work

- **Phishing F1 target missed by a wide margin.** `phish_host` detects 24% of
  phishing test rows at the 1% threshold and 10% at the 0.1% threshold. The
  measured test FPR at 0.1% (0.0009) is below target, but recall is too low for
  the F1 target. At 1% attack prevalence its computed precision at the 1%
  threshold is 0.1876. A hostname alone carries limited evidence in this
  feature set.
- **Subdomains still matter more than they should** (`results.md` §11.8, seed
  42). Benign test hosts are flagged at 0.84% without a subdomain and 2.17% with
  one. Phishing hosts are flagged at 17.3% and 44.29%. Prefixes added to benign
  domains give false-positive rates of 9.06% for `blog.`, 9.44% for `docs.` and
  12.83% for `login.`. Added prefixes are artificial combinations, so those
  rates are stress tests rather than traffic estimates.
- **The benign data is popular hostnames, not browsing.** The Tranco subdomain
  list mixes websites with service and content-delivery hostnames, so the
  measured FPR may differ on real traffic. Benign rows still have no path,
  query, port or userinfo.
- **Ablations.** The largest F1 drops for `phish_host` are n-gram (0.0403),
  length (0.0382), brand (0.0290), keywords (0.0167) and character statistics
  (0.0140).
- **`phish_full` is a comparison only.** It reaches F1 0.7331 against 0.3814.
  The training data has no benign path or query, so this gain does not show
  better detection.
- **External DGA gap.** Recall on the held-out ExtraHop sample is 0.2813,
  against 0.8066 on our generated test families, with benign FPR 0.0210, about
  twice the target. The generated families are shape templates, not real malware
  output.
- **Dictionary-style DGAs are almost entirely missed.** Recall is 0.0000–0.0140
  for three of the four evasion families and 0.4320 for `dict_join_three`; the
  syllable-based random family reaches 0.0620.
- **Some string edits evade the model.** All five invariance checks (case,
  percent-encoding, trailing dot, Unicode form, added path) leave detection at
  0.2485, as they should. Of the seven attacks, three lower it: dropping the
  subdomain (to 0.1625), replacing keywords (to 0.2315) and swapping the suffix
  (0.2155). The other four raise it: added subdomain (0.4420), hyphen (0.3740),
  digit look-alike (0.3455) and Cyrillic look-alike (0.5210). These rates are
  over all sampled rows, including rows a transform does not apply to, use one
  seed, and test one edit at a time, so they understate what an attacker can do.
- **The scanner is much weaker on phishing than on DGAs.** On the simulated log
  it ranked 18 of 20 infected clients and no benign client. It flagged 69.7% of
  DGA domains but only 8.6% of phishing domains (51 of 596). Scoring full
  hostnames instead of registered domains raised that from 34 to 51, and benign
  domains flagged from 2 to 5 of 975. Of the benign hostnames, none of 763 bare
  or `www` names, none of 78 real test subdomains and 4 of 154 names with the
  simulator's random `cdn-` prefix were flagged. Each infected client made 60
  malicious queries, so the two missed phishing clients reflect weak
  domain-level detection rather than query volume; fewer queries would rank
  fewer clients. Only 8 of the 10 phishing-infected clients were ranked,
  against all 10 DGA-infected clients.
- **Simulated traffic is not real traffic.** The DNS log is generated from the
  held-out test partition with a fixed set of client archetypes. Its `cdn-`
  prefixes are random strings, not real CDN names. These results say nothing
  about real networks, encrypted DNS, resolver behaviour, or genuine infection
  prevalence.
- **No per-input attribution in the tools.** Feature contributions shown by
  `check` are value × global forest importance, not per-prediction causes.
  `models.explain` computes an approximate tree-path attribution but `check`
  and the web demo do not use it yet.

## Misuse and safety considerations

- The only artefacts emitted are scores, thresholds and domain-name strings.
  The DGA generators produce names, not executables or network tooling, and
  evasion transforms are plain string edits.
- A false positive can wrongly implicate a domain or a client. The minimum
  evidence rule reduces one-off false alarms but does not remove them; a human
  must review any flag before action.
- Raw Tranco, phishing-list and ExtraHop data are gitignored. Only the
  `snapshots/` descriptors — source IDs, URLs and hashes — are committed. No
  downloaded dataset, trained model or raw DNS log is in git.
- The Flask demo binds to `127.0.0.1` by default, has debug off, autoescaping
  on, CSRF tokens, a 20 MB upload cap, and deletes temporary uploads before the
  response. It is a local demo, not an internet-facing service.

## Lessons learned

1. Fixed 1%/0.1% FPR thresholds make precision look excellent even when recall
   is weak; both numbers must always be shown together.
2. Grouped splits and a held-out real dataset expose gaps that random splits
   and synthetic test families hide.
3. Caching repeated feature work and compressing model artefacts changed only
   runtime and disk use, not any measured value.
4. A scanner that sees only DNS names cannot inherit the performance of a URL
   classifier that saw paths and query strings.
5. A model's name does not show what it reads. `phish_host` used paths until a
   test compared its features with and without one.
6. A combined metric hid a complete miss: the scanner caught no DGA client, and
   tests with stand-in models passed. Report each class separately.
7. A low false-positive rate on benign data that looks unlike real traffic is
   not a low false-positive rate in use. With bare benign domains the model
   scored well and flagged every benign subdomain.

## Reproduce

See `README.md`. All reported numbers are regenerated by
`python -m scripts.evaluate`; figures and `docs/results.md` are overwritten on
each run.
