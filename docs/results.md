# DomainGuard results

Generated 2026-11-30T07:58:03.913642+00:00 by `scripts/evaluate.py`.

## Run metadata

| Item | Value |
|---|---|
| Git commit | 427605f17689b3a5c09baaacd7bed00ae8b71b36 |
| Data manifest SHA-256 | fb6debcc14affaa8ab51dc65838db76e8f06cda9c347bdc7c7f677086af30734 |
| Tranco list ID | PY4VJ |
| Manifest download dates | extrahop: 2026-11-29, openphish: 2026-11-29, phishing_db_domains: 2026-11-29, phishing_db_links: 2026-11-29, tranco: 2026-11-29 |
| Python | 3.14.10 |
| scikit-learn | 1.9.1 |
| pandas | 3.1.1 |
| numpy | 2.5.5 |
| Seeds | 42, 43, 44, 45, 46 |
| Runtime (seconds) | 2011.1 |
| Dataset sizes | {"test": {"dga_benign": 22500, "dga_malicious": 22500, "phish_benign": 22500, "phish_benign_domains": 19136, "phish_malicious": 22500}, "train": {"dga_benign": 105000, "dga_malicious": 105000, "phish_benign": 105000, "phish_benign_domains": 88837, "phish_malicious": 105000}, "val": {"dga_benign": 22500, "dga_malicious": 22500, "phish_benign": 22500, "phish_benign_domains": 19671, "phish_malicious": 22500}} |
| Phishing overlap removed | 4337 |
| DGA collisions discarded | 0 |

## Data notes

The historical `ALL-phishing-links.lst` was unavailable (HTTP 503 on the official mirror and absent from the GitHub repository); the ACTIVE Phishing.Database files were used instead. Unique phishing rows before cleaning: 339350; duplicates removed: 26778; benign overlap removed: 4337; free-host rows in the split: 0.

## 11.1 Main metrics (test split)

Values are mean ± standard deviation over the configured seeds. Thresholds were set on benign validation scores only. Proposal targets: phishing F1 above 0.95 at about 1% FPR; DGA at about 1% FPR.

### phish_host — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9625 ± 0.0006 | 0.2497 ± 0.0014 | 0.3965 ± 0.0017 | 0.8240 ± 0.0001 | 0.0097 ± 0.0002 | 5617.8000 ± 30.6881 | 219.0000 ± 4.4272 | 22281.0000 ± 4.4272 | 16882.2000 ± 30.6881 | 0.8404 | 0.0100 |

### phish_host — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9897 ± 0.0010 | 0.1223 ± 0.0042 | 0.2176 ± 0.0066 | 0.8240 ± 0.0001 | 0.0013 ± 0.0002 | 2751.2000 ± 94.0264 | 28.6000 ± 3.6111 | 22471.4000 ± 3.6111 | 19748.8000 ± 94.0264 | 0.9280 | 0.0010 |

### phish_full — threshold_1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9836 ± 0.0006 | 0.5938 ± 0.0009 | 0.7405 ± 0.0006 | 0.9119 ± 0.0002 | 0.0099 ± 0.0004 | 13360.0000 ± 20.7171 | 223.0000 ± 9.0995 | 22277.0000 ± 9.0995 | 9140.0000 ± 20.7171 | 0.7603 | 0.0100 |

### phish_full — threshold_0p1pct

| Precision | Recall | F1 | AUC | FPR | TP | FP | TN | FN | Threshold | Validation FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.9981 ± 0.0003 | 0.4942 ± 0.0028 | 0.6611 ± 0.0025 | 0.9119 ± 0.0002 | 0.0009 ± 0.0002 | 11120.4000 ± 63.1588 | 21.2000 ± 3.4293 | 22478.8000 ± 3.4293 | 11379.6000 ± 63.1588 | 0.8974 | 0.0010 |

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
| phish_host | length | 0.3565 | +0.0392 | 0.0099 | +0.0002 |
| phish_host | charstats | 0.3910 | +0.0046 | 0.0092 | -0.0004 |
| phish_host | keywords | 0.3826 | +0.0131 | 0.0100 | +0.0003 |
| phish_host | brand | 0.3708 | +0.0248 | 0.0094 | -0.0003 |
| phish_host | ngram | 0.3532 | +0.0425 | 0.0102 | +0.0005 |
| phish_host | subdomain | 0.3937 | +0.0020 | 0.0095 | -0.0002 |
| phish_host | flags | 0.3968 | -0.0011 | 0.0096 | -0.0001 |
| dga | length | 0.8787 | +0.0076 | 0.0097 | +0.0004 |
| dga | charstats | 0.7927 | +0.0935 | 0.0084 | -0.0010 |
| dga | ngram | 0.8177 | +0.0685 | 0.0095 | +0.0001 |

![Ablation F1 drops](figures/ablation_f1_drop.png)

## 11.3 Prevalence-aware precision

Computed from measured test recall and FPR, not measured directly.

| Model | Threshold | Prevalence | Precision | Recall | FPR |
|---|---|---|---|---|---|
| phish_host | 1pct | 1.00% | 0.2058 | 0.2497 | 0.0097 |
| phish_host | 1pct | 0.10% | 0.0250 | 0.2497 | 0.0097 |
| phish_host | 1pct | 0.01% | 0.0026 | 0.2497 | 0.0097 |
| phish_host | 0p1pct | 1.00% | 0.4928 | 0.1223 | 0.0013 |
| phish_host | 0p1pct | 0.10% | 0.0878 | 0.1223 | 0.0013 |
| phish_host | 0p1pct | 0.01% | 0.0095 | 0.1223 | 0.0013 |
| phish_full | 1pct | 1.00% | 0.3770 | 0.5938 | 0.0099 |
| phish_full | 1pct | 0.10% | 0.0566 | 0.5938 | 0.0099 |
| phish_full | 1pct | 0.01% | 0.0060 | 0.5938 | 0.0099 |
| phish_full | 0p1pct | 1.00% | 0.8412 | 0.4942 | 0.0009 |
| phish_full | 0p1pct | 0.10% | 0.3443 | 0.4942 | 0.0009 |
| phish_full | 0p1pct | 0.01% | 0.0498 | 0.4942 | 0.0009 |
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
| case | 0.2625 | 0.2625 | 0.0000 |
| percent | 0.2625 | 0.2625 | 0.0000 |
| trailing_dot | 0.2625 | 0.2625 | 0.0000 |
| unicode_form | 0.2625 | 0.2625 | 0.0000 |
| path_add | 0.2625 | 0.2625 | 0.0000 |
| drop_subdomain | 0.2625 | 0.1800 | 0.0825 |
| subdomain_add | 0.2625 | 0.4750 | -0.2125 |
| keyword_swap | 0.2625 | 0.2410 | 0.0215 |
| hyphen | 0.2625 | 0.3795 | -0.1170 |
| sld_digit_sub | 0.2625 | 0.3290 | -0.0665 |
| unicode_confusable | 0.2625 | 0.5330 | -0.2705 |
| tld_swap | 0.2625 | 0.2340 | 0.0285 |

### Dictionary-style DGAs

| Evasion family | Recall |
|---|---|
| dict_join_hyphen | 0.0000 |
| dict_join_digits | 0.0120 |
| dict_join_three | 0.4350 |
| rand_alnum_syllable | 0.0060 |

![Evasion detection rate](figures/evasion_detection_rate.png)

## 11.7 Scanner on simulated DNS traffic

Measured on a labelled simulated log generated from the test partition (`simulate_dns.py`, fixed seed). Scanner uses the strict 0.1% thresholds; NXDOMAIN is display-only. These are simulated-traffic numbers, not real-world accuracy. The first three tables describe the scanner as it runs: the phishing model scores each queried hostname.

| Metric | Value |
|---|---|
| Clients / infected clients | 40 / 20 |
| Ranked clients (min flags = 3) | 20 |
| Client TP / FP / FN / TN | 20 / 0 / 0 / 20 |
| Client precision | 1.0000 |
| Client recall | 1.0000 |
| Flagged / true malicious domains | 444 / 1190 |
| Domain precision | 0.9932 |
| Domain recall | 0.3706 |
| Benign domains flagged | 3 / 967 |

By infection type:

| Client type | Clients ranked | Malicious domains flagged | Domain recall |
|---|---|---|---|
| infected_dga | 10 / 10 | 366 / 594 | 0.6162 |
| infected_phish | 10 / 10 | 75 / 596 | 0.1258 |

Benign hostnames flagged by the phishing model, by kind. Synthetic `cdn-` prefixes are added by the simulator's CDN-heavy clients; other subdomains come from the test hostnames.

| Benign hostname kind | Hostnames | Flagged | Rate |
|---|---|---|---|
| bare or www | 750 | 1 | 0.0013 |
| subdomain from the test data | 91 | 0 | 0.0000 |
| synthetic cdn- prefix | 154 | 2 | 0.0130 |

Same log, phishing model given full hostnames (the scanner's behaviour) or registered domains only:

| Phishing model input | Infected clients ranked | Benign clients ranked | DGA domains flagged | Phishing domains flagged | Benign domains flagged |
|---|---|---|---|---|---|
| full hostname | 20 / 20 | 0 / 20 | 366 / 594 | 75 / 596 | 3 / 967 |
| registered domain | 20 / 20 | 0 / 20 | 366 / 594 | 50 / 596 | 1 / 967 |

## 11.8 Hostname shape (phish_host, seed 42, test split)

Share of rows flagged. For benign rows this is the false-positive rate.

| Class | Shape | Rows | Flagged at 1pct | Flagged at 0p1pct |
|---|---|---|---|---|
| benign | no subdomain | 16623 | 0.0075 | 0.0009 |
| benign | www only | 1219 | 0.0066 | 0.0008 |
| benign | other subdomain | 4658 | 0.0182 | 0.0024 |
| phishing | no subdomain | 15758 | 0.1839 | 0.0883 |
| phishing | www only | 1326 | 0.2195 | 0.1078 |
| phishing | other subdomain | 5416 | 0.4457 | 0.2125 |

Benign test hosts without a subdomain, with a prefix added:

| Prefix | Rows | Flagged at 1pct | Flagged at 0p1pct |
|---|---|---|---|
| (none) | 16623 | 0.0075 | 0.0009 |
| www. | 16623 | 0.0125 | 0.0013 |
| blog. | 16623 | 0.0827 | 0.0158 |
| docs. | 16623 | 0.0883 | 0.0161 |
| en. | 16623 | 0.0221 | 0.0018 |
| login. | 16623 | 0.1563 | 0.0497 |

## Figures

- [ROC curves](figures/roc.png)
- [Ablation F1 drops](figures/ablation_f1_drop.png)
- [Leave-one-family-out recall](figures/lofo_recall.png)
- [Evasion detection rate](figures/evasion_detection_rate.png)
- [Precision by prevalence](figures/precision_by_prevalence.png)
