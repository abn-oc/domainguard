# DomainGuard results

Generated 2026-11-29T13:42:54.383155+00:00 by `scripts/evaluate.py`.

## Run metadata

| Item | Value |
|---|---|
| Git commit | bca2524cdef34c15f25a3cbf1f576f4991127622 |
| Data manifest SHA-256 | 37c4a9b8e0a991dc069fece488f692c4df49692ca853c22b911f121608f40d3d |
| Tranco list ID | PY4VJ |
| Manifest download dates | extrahop: 2026-11-29, openphish: 2026-11-29, phishing_db_domains: 2026-11-29, phishing_db_links: 2026-11-29, tranco: 2026-11-29 |
| Python | 3.14.10 |
| scikit-learn | 1.9.1 |
| pandas | 3.1.1 |
| numpy | 2.5.5 |
| Seeds | 42, 43, 44, 45, 46 |
| Runtime (seconds) | 1964.0 |
| Dataset sizes | {"test": {"dga_benign": 22500, "dga_malicious": 22500, "phish_benign": 22500, "phish_malicious": 22500}, "train": {"dga_benign": 105000, "dga_malicious": 105000, "phish_benign": 105000, "phish_malicious": 105000}, "val": {"dga_benign": 22500, "dga_malicious": 22500, "phish_benign": 22500, "phish_malicious": 22500}} |
| Phishing overlap removed | 4337 |
| DGA collisions discarded | 0 |

## Data notes

The historical `ALL-phishing-links.lst` was unavailable (HTTP 503 on the official mirror and absent from the GitHub repository); the ACTIVE Phishing.Database files were used instead. Unique phishing rows before cleaning: 339350; duplicates removed: 26778; benign overlap removed: 4337; free-host rows in the split: 0.

## 11.1 Main metrics (test split)

Values are mean ± standard deviation over the configured seeds. Thresholds were set on benign validation scores only. Proposal targets: phishing F1 above 0.95 at about 1% FPR; DGA at about 1% FPR.

### phish_host — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9784 ± 0.0004 | 0.4115 ± 0.0007 | 0.5793 ± 0.0007 | 0.8463 ± 0.0002 | 0.0091 ± 0.0002 | 9258.0000 ± 15.4013 | 204.6000 ± 3.8262 | 22295.4000 ± 3.8262 | 13242.0000 ± 15.4013 | 0.7919 | 0.0100 |

### phish_host — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9971 ± 0.0001 | 0.3189 ± 0.0018 | 0.4832 ± 0.0021 | 0.8463 ± 0.0002 | 0.0009 ± 0.0000 | 7175.0000 ± 41.5837 | 20.6000 ± 1.0198 | 22479.4000 ± 1.0198 | 15325.0000 ± 41.5837 | 0.9049 | 0.0010 |

### phish_full — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9872 ± 0.0004 | 0.6843 ± 0.0005 | 0.8083 ± 0.0004 | 0.9228 ± 0.0001 | 0.0089 ± 0.0003 | 15397.4000 ± 10.6508 | 199.4000 ± 6.7409 | 22300.6000 ± 6.7409 | 7102.6000 ± 10.6508 | 0.6950 | 0.0100 |

### phish_full — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9986 ± 0.0001 | 0.6238 ± 0.0016 | 0.7680 ± 0.0012 | 0.9228 ± 0.0001 | 0.0009 ± 0.0001 | 14036.6000 ± 36.3296 | 19.2000 ± 1.4697 | 22480.8000 ± 1.4697 | 8463.4000 ± 36.3296 | 0.8530 | 0.0010 |

### dga — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9890 ± 0.0004 | 0.8009 ± 0.0015 | 0.8850 ± 0.0008 | 0.9839 ± 0.0001 | 0.0089 ± 0.0003 | 18020.0000 ± 33.1240 | 201.2000 ± 7.4673 | 22298.8000 ± 7.4673 | 4480.0000 ± 33.1240 | 0.8693 | 0.0100 |

### dga — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9986 ± 0.0002 | 0.6092 ± 0.0072 | 0.7567 ± 0.0055 | 0.9839 ± 0.0001 | 0.0008 ± 0.0001 | 13707.4000 ± 161.6819 | 18.8000 ± 2.1354 | 22481.2000 ± 2.1354 | 8792.6000 ± 161.6819 | 0.9938 | 0.0010 |

## 11.2 Ablations (seed 42, threshold_1pct)

| Model | Dropped group | F1 | F1 drop | FPR | FPR change |
|---|---|---|---|---|---|
| phish_host | length | 0.5546 | +0.0253 | 0.0098 | +0.0007 |
| phish_host | charstats | 0.5741 | +0.0058 | 0.0096 | +0.0005 |
| phish_host | keywords | 0.5747 | +0.0052 | 0.0094 | +0.0002 |
| phish_host | brand | 0.5683 | +0.0116 | 0.0090 | -0.0001 |
| phish_host | ngram | 0.5519 | +0.0280 | 0.0083 | -0.0008 |
| phish_host | subdomain | 0.5814 | -0.0015 | 0.0090 | -0.0001 |
| phish_host | flags | 0.5792 | +0.0007 | 0.0092 | +0.0000 |
| dga | length | 0.8787 | +0.0076 | 0.0097 | +0.0004 |
| dga | charstats | 0.7927 | +0.0935 | 0.0084 | -0.0010 |
| dga | ngram | 0.8177 | +0.0685 | 0.0095 | +0.0001 |

![Ablation F1 drops](figures/ablation_f1_drop.png)

## 11.3 Prevalence-aware precision

Computed from measured test recall and FPR, not measured directly.

| Model | Threshold | Prevalence | Precision | Recall | FPR |
|---|---|---|---|---|---|
| phish_host | 1pct | 1.00% | 0.3137 | 0.4115 | 0.0091 |
| phish_host | 1pct | 0.10% | 0.0433 | 0.4115 | 0.0091 |
| phish_host | 1pct | 0.01% | 0.0045 | 0.4115 | 0.0091 |
| phish_host | 0p1pct | 1.00% | 0.7787 | 0.3189 | 0.0009 |
| phish_host | 0p1pct | 0.10% | 0.2585 | 0.3189 | 0.0009 |
| phish_host | 0p1pct | 0.01% | 0.0337 | 0.3189 | 0.0009 |
| phish_full | 1pct | 1.00% | 0.4382 | 0.6843 | 0.0089 |
| phish_full | 1pct | 0.10% | 0.0717 | 0.6843 | 0.0089 |
| phish_full | 1pct | 0.01% | 0.0077 | 0.6843 | 0.0089 |
| phish_full | 0p1pct | 1.00% | 0.8807 | 0.6238 | 0.0009 |
| phish_full | 0p1pct | 0.10% | 0.4226 | 0.6238 | 0.0009 |
| phish_full | 0p1pct | 0.01% | 0.0681 | 0.6238 | 0.0009 |
| dga | 1pct | 1.00% | 0.4750 | 0.8009 | 0.0089 |
| dga | 1pct | 0.10% | 0.0823 | 0.8009 | 0.0089 |
| dga | 1pct | 0.01% | 0.0089 | 0.8009 | 0.0089 |
| dga | 0p1pct | 1.00% | 0.8805 | 0.6092 | 0.0008 |
| dga | 0p1pct | 0.10% | 0.4219 | 0.6092 | 0.0008 |
| dga | 0p1pct | 0.01% | 0.0680 | 0.6092 | 0.0008 |

![Precision by prevalence](figures/precision_by_prevalence.png)

## 11.4 Leave-one-family-out DGA

Trained on four families, tested on the held-out family at the full model's validation threshold. FPR on benign test rows is roughly constant.

| Held out | Train rows | Held-out test rows | Recall | Benign FPR | Threshold |
|---|---|---|---|---|---|
| rand_alnum | 167906 | 4484 | 0.3615 | 0.0103 | 0.8657 |
| hex | 168386 | 4564 | 0.1816 | 0.0127 | 0.8657 |
| cv_pronounceable | 167782 | 4444 | 0.0000 | 0.0092 | 0.8657 |
| sparse_digits | 168030 | 4513 | 0.9586 | 0.0119 | 0.8657 |
| dict_join | 167896 | 4495 | 0.0013 | 0.0064 | 0.8657 |
| average | - | - | 0.3006 | - | 0.8657 |

![LOFO recall](figures/lofo_recall.png)

## 11.5 External real-data test (ExtraHop, test only)

Balanced fixed-seed sample: 200000 rows (100000 per class). Not used for training or tuning.

| Metric | Value |
|---|---|
| DGA recall | 0.2026 |
| Benign FPR | 0.0183 |
| Threshold | 0.8657 |
| Source rows read | 16246006 |
| Source lines read | 16246006 |

Flagged external benign names by simple shape:

| Shape | Rows | Flagged | Flag rate |
|---|---|---|---|
| random-looking | 97480 | 1823 | 0.0187 |
| word-like | 2520 | 9 | 0.0036 |

## 11.6 Evasion tests

### URL rewrites on phishing test rows

Detection rate uses the 1% threshold of `phish_host` (seed 42).

| Transform | Before | After | Drop |
|---|---|---|---|
| percent | 0.4190 | 0.4190 | 0.0000 |
| case | 0.4190 | 0.4190 | 0.0000 |
| subdomain | 0.4190 | 1.0000 | -0.5810 |
| path | 0.4190 | 0.4190 | 0.0000 |
| hyphen | 0.4190 | 0.4980 | -0.0790 |
| homoglyph | 0.4190 | 0.5120 | -0.0930 |

### Dictionary-style DGAs

| Evasion family | Recall |
|---|---|
| dict_join_hyphen | 0.0000 |
| dict_join_digits | 0.0120 |
| dict_join_three | 0.4350 |
| rand_alnum_syllable | 0.0060 |

![Evasion detection rate](figures/evasion_detection_rate.png)

## 11.7 Scanner on simulated DNS traffic

Measured on a labelled simulated log generated from the test partition (`simulate_dns.py`, fixed seed). Scanner uses the strict 0.1% thresholds; NXDOMAIN is display-only. These are simulated-traffic numbers, not real-world accuracy.

| Metric | Value |
|---|---|
| Clients / infected clients | 40 / 20 |
| Ranked clients (min flags = 3) | 19 |
| Client TP / FP / FN / TN | 19 / 0 / 1 / 20 |
| Client precision | 1.0000 |
| Client recall | 0.9500 |
| Flagged / true malicious domains | 422 / 1190 |
| Domain precision | 0.9976 |
| Domain recall | 0.3538 |

By infection type:

| Client type | Clients ranked | Malicious domains flagged | Domain recall |
|---|---|---|---|
| infected_dga | 10 / 10 | 369 / 594 | 0.6212 |
| infected_phish | 9 / 10 | 52 / 596 | 0.0872 |

## Figures

- [ROC curves](figures/roc.png)
- [Ablation F1 drops](figures/ablation_f1_drop.png)
- [Leave-one-family-out recall](figures/lofo_recall.png)
- [Evasion detection rate](figures/evasion_detection_rate.png)
- [Precision by prevalence](figures/precision_by_prevalence.png)
