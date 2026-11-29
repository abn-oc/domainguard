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

The DNS scanner applies two detectors to each unique registered domain and
ranks a client only after at least three flagged domains (the default
`--min-flags`). NXDOMAIN rate is displayed but is never a feature, never part of
ranking, and never part of an accuracy number.

## Targets: measured, met or missed

The table is filled from `docs/results.md` after the full multi-seed run.

| Proposal target | Measured value | Met? |
|---|---|---|
| Phishing F1 above 0.95 at about 1% FPR | `phish_host` F1 0.5793 ± 0.0007, recall 0.4115 at test FPR 0.0091 ± 0.0002 (5 seeds) | Missed |
| DGA works on unseen families at about 1% FPR | Leave-one-family-out mean recall 0.3006 (rand_alnum 0.3615, hex 0.1816, cv_pronounceable 0.0000, sparse_digits 0.9586, dict_join 0.0013); benign FPR 0.0064–0.0127 | Missed |
| Evasion tests reported honestly | 6 URL rewrites and 4 dictionary-style DGA families reported in §11.6; 3 of the rewrites cannot change the score | Met, with limits |
| CLI, DNS scanner and web demo run offline | 54 tests pass, including sockets and HTTP blocked during check/scan; web demo binds 127.0.0.1 with debug off | Met |

## What does not work

- **Phishing F1 target missed by a wide margin.** `phish_host` detects 41% of
  phishing test rows at the 1% threshold and 32% at the 0.1% threshold. At 1%
  attack prevalence its computed precision at the 1% threshold is 0.31.
- **The phishing model mostly separates data shapes.** Benign rows are bare
  registered domains. In one-off checks of the seed-42 model (not part of
  `results.md`):
  - Every phishing test host with a subdomain was flagged at the 1% threshold,
    against 23% of those without one.
  - Benign test domains were flagged at 0.9% as they are, 100% with `blog.`,
    `docs.` or `en.` prefixed, and 20% with `www.`.

  So the measured FPR does not apply to real traffic, where benign subdomains
  are normal, and the 41% recall overstates what the model learned about names.
  Fixing this needs benign data with realistic hostnames.
- **Ablations do not isolate that effect.** The largest F1 drops for
  `phish_host` are n-gram (0.028), length (0.025) and brand (0.012). Dropping
  the `subdomain` group changes F1 by under 0.002, because length features also
  reveal a subdomain.
- **`phish_full` is a comparison only.** It reaches F1 0.8083 against 0.5793.
  The training data has no benign path or query, so this gain does not show
  better detection.
- **External DGA gap.** Recall on the held-out ExtraHop sample is 0.2026,
  against 0.8009 on our generated test families, with benign FPR 0.0183, about
  twice the target. The generated families are shape templates, not real malware
  output.
- **Dictionary-style DGAs are almost entirely missed.** Recall is 0.0000–0.0120
  for three of the four evasion families and 0.4350 for `dict_join_three`.
- **Evasion rewrites show less than their number suggests.** `percent` does not
  change the string, and `case` and `path` cannot change a host-only score.
  `hyphen` (0.4190 to 0.4980) and `homoglyph` (0.4190 to 0.5120) increased
  detection. `subdomain` raised it to 1.0000, which reflects the data problem
  above rather than resistance to evasion.
- **The scanner is much weaker on phishing than on DGAs.** On the simulated log
  it ranked 19 of 20 infected clients and no benign client. It flagged 62% of
  DGA domains (10 of 10 clients) but only 9% of phishing domains (9 of 10
  clients). It scores registered domains only, which removes the subdomain that
  `phish_host` relies on. Each infected client made 60 malicious queries; fewer
  queries would rank fewer clients.
- **Simulated traffic is not real traffic.** The DNS log is generated from the
  held-out test partition with a fixed set of client archetypes. Its benign names
  are scored as bare registered domains, so it does not expose the subdomain
  false positives. These results say nothing about real networks, encrypted DNS,
  resolver behaviour, or genuine infection prevalence.
- **No attribution.** Feature contributions shown by `check` are value × global
  forest importance. They are approximate global explanations, not per-prediction
  causal reasons.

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
   not a low false-positive rate in use.

## Reproduce

See `README.md`. All reported numbers are regenerated by
`python -m scripts.evaluate`; figures and `docs/results.md` are overwritten on
each run.
