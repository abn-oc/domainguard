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
| Phishing F1 above 0.95 at about 1% FPR | `phish_host` F1 0.3965 ± 0.0017, recall 0.2497 at test FPR 0.0097 ± 0.0002 (5 seeds) | Missed |
| DGA works on unseen families at about 1% FPR | Leave-one-family-out mean recall 0.3006 (rand_alnum 0.3615, hex 0.1816, cv_pronounceable 0.0000, sparse_digits 0.9586, dict_join 0.0013); benign FPR 0.0064–0.0127 | Missed |
| Evasion tests reported honestly | 12 URL rewrites (5 invariance checks, 7 attacks) and 4 dictionary-style DGA families reported in §11.6 | Met, with limits |
| CLI, DNS scanner and web demo run offline | 624 tests pass, including sockets and HTTP blocked during check/scan; web demo binds 127.0.0.1 with debug off | Met |

## What does not work

- **Phishing F1 target missed by a wide margin.** `phish_host` detects 25% of
  phishing test rows at the 1% threshold and 12% at the 0.1% threshold, where
  the test FPR (0.0013) is also above target. At 1% attack prevalence its
  computed precision at the 1% threshold is 0.21. A hostname alone carries
  limited evidence in this feature set.
- **Subdomains still matter more than they should** (`results.md` §11.8, seed
  42). Benign test hosts are flagged at 0.75% without a subdomain and 1.82% with
  one. Phishing hosts are flagged at 18% and 45%. Prefixes added to benign
  domains give false-positive rates of 8–9% for `blog.` and `docs.` and 16% for
  `login.`. Added prefixes are artificial combinations, so those rates are
  stress tests rather than traffic estimates.
- **The benign data is popular hostnames, not browsing.** The Tranco subdomain
  list mixes websites with service and content-delivery hostnames, so the
  measured FPR may differ on real traffic. Benign rows still have no path,
  query, port or userinfo.
- **Ablations.** The largest F1 drops for `phish_host` are n-gram (0.043),
  length (0.039), brand (0.025) and keywords (0.013).
- **`phish_full` is a comparison only.** It reaches F1 0.7405 against 0.3965.
  The training data has no benign path or query, so this gain does not show
  better detection.
- **External DGA gap.** Recall on the held-out ExtraHop sample is 0.2026,
  against 0.8009 on our generated test families, with benign FPR 0.0183, about
  twice the target. The generated families are shape templates, not real malware
  output.
- **Dictionary-style DGAs are almost entirely missed.** Recall is 0.0000–0.0120
  for three of the four evasion families and 0.4350 for `dict_join_three`.
- **Some string edits evade the model.** All five invariance checks (case,
  percent-encoding, trailing dot, Unicode form, added path) leave detection at
  0.2625, as they should. Of the seven attacks, three lower it: dropping the
  subdomain (to 0.1800), swapping the suffix (0.2340) and replacing keywords
  (0.2410). The other four raise it: added subdomain (0.4750), hyphen (0.3795),
  digit look-alike (0.3290) and Cyrillic look-alike (0.5330). These rates are
  over all sampled rows, including rows a transform does not apply to, use one
  seed, and test one edit at a time, so they understate what an attacker can do.
- **The scanner is much weaker on phishing than on DGAs.** On the simulated log
  it ranked all 20 infected clients and no benign client. It flagged 62% of DGA
  domains but only 13% of phishing domains (75 of 596). Scoring full hostnames
  instead of registered domains raised that from 50 to 75, and benign domains
  flagged from 1 to 3 of 967. Of the benign hostnames, 1 of 750 bare or `www`
  names, none of 91 real test subdomains and 2 of 154 names with the
  simulator's random `cdn-` prefix were flagged. Each infected client made 60
  malicious queries, so every one of them was ranked under both kinds of
  scoring; fewer queries would rank fewer clients.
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
- OpenPhish's feed was downloaded under academic-research terms and is never
  committed or redistributed. Raw Tranco, phishing lists and ExtraHop data are
  gitignored. No downloaded dataset, trained model or raw DNS log is in git.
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
