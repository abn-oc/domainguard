# DomainGuard results

Generated 2026-11-30T18:30:41.118446+00:00 by `scripts/evaluate.py`.

## Run metadata

| Item | Value |
|---|---|
| Git commit | 2689d44ec106237f8af9dff6fed0137d682b8e85 |
| Data manifest SHA-256 | 07650ca67c81e1362e6af8774132c52e3a146e9c7bd6ddaaa72e79c3f347f8f3 |
| Data snapshot | 2026-11-30 |
| Snapshot descriptor SHA-256 | 7a37918937ca50d626d2e4058ea573758c96d412bb592328d1f81d5b29161899 |
| Tranco list IDs | 648JX / 8PN2V |
| Manifest download dates | extrahop: 2026-11-30, phishing_db_domains: 2026-11-30, phishing_db_links: 2026-11-30, tranco: 2026-11-30, tranco_subdomains: 2026-11-30 |
| Python | 3.14.7 |
| scikit-learn | 1.9.1 |
| pandas | 3.1.1 |
| numpy | 2.5.5 |
| Seeds | 42, 43, 44, 45, 46 |
| Runtime (seconds) | 13432.5 |
| Dataset sizes | {"test": {"dga_benign": 22500, "dga_malicious": 22500, "phish_benign": 22500, "phish_benign_domains": 20130, "phish_malicious": 22500}, "train": {"dga_benign": 105000, "dga_malicious": 105000, "phish_benign": 105000, "phish_benign_domains": 89144, "phish_malicious": 105000}, "val": {"dga_benign": 22500, "dga_malicious": 22500, "phish_benign": 22500, "phish_benign_domains": 18784, "phish_malicious": 22500}} |
| Phishing overlap removed | 4328 |
| DGA collisions discarded | 0 |

## Data notes

The historical `ALL-phishing-links.lst` was unavailable (HTTP 503 on the official mirror and absent from the GitHub repository); the ACTIVE Phishing.Database files were used instead. Unique phishing rows before cleaning: 339298; duplicates removed: 26778; benign overlap removed: 4328; free-host rows in the split: 0.

## 11.1 Main metrics (test split)

Values are mean ± standard deviation over the configured seeds. Thresholds were set on benign validation scores only. Proposal targets: phishing F1 above 0.95 at about 1% FPR; DGA at about 1% FPR.

### phish_host — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9581 ± 0.0008 | 0.2381 ± 0.0025 | 0.3814 ± 0.0032 | 0.8071 ± 0.0002 | 0.0104 ± 0.0002 | 5357.4000 ± 56.0914 | 234.4000 ± 4.8415 | 22265.6000 ± 4.8415 | 17142.6000 ± 56.0914 | 0.8498 | 0.0100 |

### phish_host — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9917 ± 0.0011 | 0.1035 ± 0.0040 | 0.1874 ± 0.0065 | 0.8071 ± 0.0002 | 0.0009 ± 0.0001 | 2328.2000 ± 89.2578 | 19.6000 ± 3.0067 | 22480.4000 ± 3.0067 | 20171.8000 ± 89.2578 | 0.9385 | 0.0010 |

### phish_full — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9828 ± 0.0001 | 0.5845 ± 0.0012 | 0.7331 ± 0.0009 | 0.9032 ± 0.0001 | 0.0102 ± 0.0001 | 13151.6000 ± 26.1427 | 230.0000 ± 2.0000 | 22270.0000 ± 2.0000 | 9348.4000 ± 26.1427 | 0.7787 | 0.0100 |

### phish_full — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9983 ± 0.0002 | 0.4927 ± 0.0023 | 0.6597 ± 0.0020 | 0.9032 ± 0.0001 | 0.0008 ± 0.0001 | 11085.2000 ± 52.4648 | 19.0000 ± 2.4495 | 22481.0000 ± 2.4495 | 11414.8000 ± 52.4648 | 0.9042 | 0.0010 |

### dga — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9881 ± 0.0003 | 0.8066 ± 0.0008 | 0.8881 ± 0.0004 | 0.9841 ± 0.0001 | 0.0098 ± 0.0003 | 18147.8000 ± 17.2557 | 219.4000 ± 5.8172 | 22280.6000 ± 5.8172 | 4352.2000 ± 17.2557 | 0.8469 | 0.0100 |

### dga — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9973 ± 0.0002 | 0.6915 ± 0.0064 | 0.8167 ± 0.0044 | 0.9841 ± 0.0001 | 0.0018 ± 0.0002 | 15559.0000 ± 142.9559 | 41.6000 ± 3.9294 | 22458.4000 ± 3.9294 | 6941.0000 ± 142.9559 | 0.9811 | 0.0010 |

## 11.2 Ablations (seed 42, threshold_1pct)

| Model | Dropped group | F1 | F1 drop | FPR | FPR change |
|---|---|---|---|---|---|
| phish_host | length | 0.3436 | +0.0382 | 0.0105 | -0.0001 |
| phish_host | charstats | 0.3678 | +0.0140 | 0.0117 | +0.0012 |
| phish_host | keywords | 0.3651 | +0.0167 | 0.0104 | -0.0002 |
| phish_host | brand | 0.3528 | +0.0290 | 0.0105 | -0.0000 |
| phish_host | ngram | 0.3415 | +0.0403 | 0.0098 | -0.0008 |
| phish_host | subdomain | 0.3779 | +0.0039 | 0.0100 | -0.0006 |
| phish_host | flags | 0.3821 | -0.0003 | 0.0108 | +0.0003 |
| dga | length | 0.8805 | +0.0082 | 0.0100 | +0.0002 |
| dga | charstats | 0.8037 | +0.0850 | 0.0109 | +0.0011 |
| dga | ngram | 0.8322 | +0.0565 | 0.0110 | +0.0012 |

![Ablation F1 drops](figures/ablation_f1_drop.png)

## 11.3 Prevalence-aware precision

Computed from measured test recall and FPR, not measured directly.

| Model | Threshold | Prevalence | Precision | Recall | FPR |
|---|---|---|---|---|---|
| phish_host | 1pct | 1.00% | 0.1876 | 0.2381 | 0.0104 |
| phish_host | 1pct | 0.10% | 0.0224 | 0.2381 | 0.0104 |
| phish_host | 1pct | 0.01% | 0.0023 | 0.2381 | 0.0104 |
| phish_host | 0p1pct | 1.00% | 0.5454 | 0.1035 | 0.0009 |
| phish_host | 0p1pct | 0.10% | 0.1063 | 0.1035 | 0.0009 |
| phish_host | 0p1pct | 0.01% | 0.0117 | 0.1035 | 0.0009 |
| phish_full | 1pct | 1.00% | 0.3661 | 0.5845 | 0.0102 |
| phish_full | 1pct | 0.10% | 0.0541 | 0.5845 | 0.0102 |
| phish_full | 1pct | 0.01% | 0.0057 | 0.5845 | 0.0102 |
| phish_full | 0p1pct | 1.00% | 0.8549 | 0.4927 | 0.0008 |
| phish_full | 0p1pct | 0.10% | 0.3687 | 0.4927 | 0.0008 |
| phish_full | 0p1pct | 0.01% | 0.0551 | 0.4927 | 0.0008 |
| dga | 1pct | 1.00% | 0.4552 | 0.8066 | 0.0098 |
| dga | 1pct | 0.10% | 0.0765 | 0.8066 | 0.0098 |
| dga | 1pct | 0.01% | 0.0082 | 0.8066 | 0.0098 |
| dga | 0p1pct | 1.00% | 0.7907 | 0.6915 | 0.0018 |
| dga | 0p1pct | 0.10% | 0.2724 | 0.6915 | 0.0018 |
| dga | 0p1pct | 0.01% | 0.0361 | 0.6915 | 0.0018 |

![Precision by prevalence](figures/precision_by_prevalence.png)

## 11.4 Leave-one-family-out DGA

Trained on four families, tested on the held-out family at the full model's validation threshold. FPR on benign test rows is roughly constant.

| Held out | Train rows | Held-out test rows | Recall | Benign FPR | Threshold |
|---|---|---|---|---|---|
| rand_alnum | 167906 | 4484 | 0.4139 | 0.0103 | 0.8463 |
| hex | 168386 | 4564 | 0.1843 | 0.0124 | 0.8463 |
| cv_pronounceable | 167782 | 4444 | 0.0016 | 0.0100 | 0.8463 |
| sparse_digits | 168030 | 4513 | 0.9703 | 0.0129 | 0.8463 |
| dict_join | 167896 | 4495 | 0.0007 | 0.0068 | 0.8463 |
| average | - | - | 0.3141 | - | 0.8463 |

![LOFO recall](figures/lofo_recall.png)

## 11.5 External real-data test (ExtraHop, test only)

Balanced fixed-seed sample: 200000 rows (100000 per class). Not used for training or tuning.

| Metric | Value |
|---|---|
| DGA recall | 0.2813 |
| Benign FPR | 0.0210 |
| Threshold | 0.8463 |
| Source rows read | 16246006 |
| Source lines read | 16246006 |

Flagged external benign names by simple shape:

| Shape | Rows | Flagged | Flag rate |
|---|---|---|---|
| random-looking | 97480 | 2091 | 0.0215 |
| word-like | 2520 | 8 | 0.0032 |

## 11.6 Evasion tests

### URL rewrites on phishing test rows

Detection rate uses the 1% threshold of `phish_host` (seed 42).

| Transform | Before | After | Drop |
|---|---|---|---|
| case | 0.2485 | 0.2485 | 0.0000 |
| percent | 0.2485 | 0.2485 | 0.0000 |
| trailing_dot | 0.2485 | 0.2485 | 0.0000 |
| unicode_form | 0.2485 | 0.2485 | 0.0000 |
| path_add | 0.2485 | 0.2485 | 0.0000 |
| drop_subdomain | 0.2485 | 0.1625 | 0.0860 |
| subdomain_add | 0.2485 | 0.4420 | -0.1935 |
| keyword_swap | 0.2485 | 0.2315 | 0.0170 |
| hyphen | 0.2485 | 0.3740 | -0.1255 |
| sld_digit_sub | 0.2485 | 0.3455 | -0.0970 |
| unicode_confusable | 0.2485 | 0.5210 | -0.2725 |
| tld_swap | 0.2485 | 0.2155 | 0.0330 |

### Dictionary-style DGAs

| Evasion family | Recall |
|---|---|
| dict_join_hyphen | 0.0000 |
| dict_join_digits | 0.0140 |
| dict_join_three | 0.4320 |
| rand_alnum_syllable | 0.0620 |

![Evasion detection rate](figures/evasion_detection_rate.png)

## 11.7 Scanner on simulated DNS traffic

Measured on a labelled simulated log generated from the test partition (`simulate_dns.py`, fixed seed). Scanner uses the strict 0.1% thresholds; NXDOMAIN is display-only. These are simulated-traffic numbers, not real-world accuracy. The first three tables describe the scanner as it runs: the phishing model scores each queried hostname.

| Metric | Value |
|---|---|
| Clients / infected clients | 40 / 20 |
| Ranked clients (min flags = 3) | 18 |
| Client TP / FP / FN / TN | 18 / 0 / 2 / 20 |
| Client precision | 1.0000 |
| Client recall | 0.9000 |
| Flagged / true malicious domains | 470 / 1190 |
| Domain precision | 0.9894 |
| Domain recall | 0.3908 |
| Benign domains flagged | 5 / 975 |

By infection type:

| Client type | Clients ranked | Malicious domains flagged | Domain recall |
|---|---|---|---|
| infected_dga | 10 / 10 | 414 / 594 | 0.6970 |
| infected_phish | 8 / 10 | 51 / 596 | 0.0856 |

Benign hostnames flagged by the phishing model, by kind. Synthetic `cdn-` prefixes are added by the simulator's CDN-heavy clients; other subdomains come from the test hostnames.

| Benign hostname kind | Hostnames | Flagged | Rate |
|---|---|---|---|
| bare or www | 763 | 0 | 0.0000 |
| subdomain from the test data | 78 | 0 | 0.0000 |
| synthetic cdn- prefix | 154 | 4 | 0.0260 |

Same log, phishing model given full hostnames (the scanner's behaviour) or registered domains only:

| Phishing model input | Infected clients ranked | Benign clients ranked | DGA domains flagged | Phishing domains flagged | Benign domains flagged |
|---|---|---|---|---|---|
| full hostname | 18 / 20 | 0 / 20 | 414 / 594 | 51 / 596 | 5 / 975 |
| registered domain | 18 / 20 | 0 / 20 | 414 / 594 | 34 / 596 | 2 / 975 |

## 11.8 Hostname shape (phish_host, seed 42, test split)

Share of rows flagged. For benign rows this is the false-positive rate.

| Class | Shape | Rows | Flagged at 1pct | Flagged at 0p1pct |
|---|---|---|---|---|
| benign | no subdomain | 17536 | 0.0084 | 0.0009 |
| benign | www only | 1239 | 0.0073 | 0.0008 |
| benign | other subdomain | 3725 | 0.0217 | 0.0008 |
| phishing | no subdomain | 15782 | 0.1730 | 0.0796 |
| phishing | www only | 1317 | 0.1845 | 0.0888 |
| phishing | other subdomain | 5401 | 0.4429 | 0.1863 |

Benign test hosts without a subdomain, with a prefix added:

| Prefix | Rows | Flagged at 1pct | Flagged at 0p1pct |
|---|---|---|---|
| (none) | 17536 | 0.0084 | 0.0009 |
| www. | 17536 | 0.0143 | 0.0022 |
| blog. | 17536 | 0.0906 | 0.0151 |
| docs. | 17536 | 0.0944 | 0.0150 |
| en. | 17536 | 0.0212 | 0.0025 |
| login. | 17536 | 0.1283 | 0.0336 |

## Figures

- [ROC curves](figures/roc.png)
- [Ablation F1 drops](figures/ablation_f1_drop.png)
- [Leave-one-family-out recall](figures/lofo_recall.png)
- [Evasion detection rate](figures/evasion_detection_rate.png)
- [Precision by prevalence](figures/precision_by_prevalence.png)
