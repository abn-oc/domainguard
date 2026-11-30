# Data audit

Audit performed 2026-11-24 and refreshed 2026-11-30. URLs and terms were
checked by web search and by actually downloading the files; sizes and hashes
below come from the pinned URLs and are recorded in
`snapshots/2026-11-30.json`. `data/manifest.json` is written by
`domainguard.data.download` and must agree with the descriptor.

Every run uses that committed snapshot. The downloader has no fallback to the
"latest" Tranco list or to a `master` branch, and `domainguard.data.build`
re-hashes `data/raw` before splitting. Rotating the snapshot is a deliberate
change, documented in `snapshots/README.md`.

## Tranco (benign)

- Metadata URL: <https://tranco-list.eu/api/lists/id/648JX>
- Download URL: <https://tranco-list.eu/download/648JX/1000000>
- List ID pinned: **648JX**, created 2026-11-29T22:00:01 UTC.
- Size: 22,693,205 bytes; 1,000,000 rows; SHA-256
  `9e8b238469ab18bba384b1c661cdc0c4f3ab4a898e0fd02ca39ace5a2b948a71`.
- Format verified: `rank,domain` CSV, no header, bare registrable domains.
- Used for the DGA benign side, for removing overlap from the phishing sources,
  and to limit and split the benign hosts below.
- Terms: the site is a research service; it states no single licence for the
  combined list and credits upstream providers (CrUX CC BY 4.0/CC BY-SA 4.0
  depending on source, Majestic CC BY 3.0, Cloudflare Radar CC BY-NC 4.0,
  Cisco Umbrella free of charge, Farsight default list only). We use the list
  for academic research only, do not redistribute the raw list, and cite the
  list ID. <https://tranco-list.eu/>
- API note: the `download` field already contains the full 1M prefix; appending
  `/1000000` again gives 404. This differs from the handout's assumed URL form.

## Tranco with subdomains (benign hosts for the phishing models)

- Metadata URL: <https://tranco-list.eu/api/lists/id/8PN2V>
- Download URL: <https://tranco-list.eu/download/8PN2V/1000000>
- List ID pinned: **8PN2V**, created 2026-11-29T22:00:02 UTC; same date and
  providers as `648JX`, without the pay-level-domain filter.
- Size: 25,814,597 bytes; 1,000,000 rows; SHA-256
  `88b2baa9e157046cff4352bada0e88176f60f3157276511c3e54e74b153b684e`.
- Format: `rank,hostname` CSV, no header. Only hosts under a `648JX` domain are
  kept, and `.arpa` names are dropped; the exact count is recorded by the
  build.
- Content: popular hostnames, including service and content-delivery names; not a
  sample of web browsing.
- Limitation: rows have no path, query, port or userinfo, while 42.5% of
  phishing training rows have a path or query.
- Terms: as for the Tranco list above; the same providers. Not redistributed.

## Phishing.Database (main phishing source)

- Both files are fetched from the pinned repository commit
  **`12a20bf8dd2b7e78d9d38fc12b3e5c970f79d1a7`**, never from `master`.
- Links URL: <https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/12a20bf8dd2b7e78d9d38fc12b3e5c970f79d1a7/phishing-links-ACTIVE.txt>
  - 65,823,890 bytes; 789,054 rows; SHA-256
    `be4a179b3ac92b7135595b459c2c9867fe681c12209489dd99517db8407a67c6`.
  - Last commit touching this file: **2025-12-22T20:39:14Z** (stale, and
    reported as such).
- Domains URL: <https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/12a20bf8dd2b7e78d9d38fc12b3e5c970f79d1a7/phishing-domains-ACTIVE.txt>
  - 11,023,128 bytes; 392,178 rows; SHA-256
    `70c6c2e24e6b3484e7ace27b079723e55937bc1f4cbd98bea38a472ec8e37326`.
  - Last commit touching this file: **2026-10-02T15:30:28Z**.
- License: MIT.
  <https://github.com/Phishing-Database/Phishing.Database/blob/12a20bf8dd2b7e78d9d38fc12b3e5c970f79d1a7/LICENSE>
- Blocked check: the larger historical `ALL-phishing-links.lst` is not present
  in the GitHub repository; the official mirror
  `https://phish.co.za/latest/ALL-phishing-links.lst` returned HTTP 503.
  Per the handout we did not substitute another source; the two ACTIVE files
  are used instead and the shortfall is recorded in `docs/results.md`.
- Known label noise: some entries are phishing pages on compromised or free
  hosts. The build flags free-host rows, but overlap removal leaves none (see below).

## ExtraHop DGA dataset (external test only)

- Repository: <https://github.com/ExtraHop/DGA-Detection-Training-Dataset>, MIT
  license: <https://github.com/ExtraHop/DGA-Detection-Training-Dataset/blob/aa208020259c6a4e7b9aa838ebd7b48ad6f4a3a3/LICENSE>
- Pinned commit: **`aa208020259c6a4e7b9aa838ebd7b48ad6f4a3a3`**.
- Actual file in the repository: **`dga-training-data-encoded.json.gz`**
  (the README calls it `dga-training-data-encoded-v3.json.gz`; that name does
  not exist in the repository). It is a Git LFS object, resolved via GitHub's
  LFS batch API. LFS oid
  `536c3292c95f405219ee6851fc89d4cb6c36406fe2c0bb89a950bce22aa5d8ab`; size
  170,860,023 bytes. The decompressed file has 16,246,011 newline characters
  including a 6-line copyright header and SHA-256
  `05014290af5dfcdba78a07ac755f7394d46c10b71893ba2fcfe078e16b244235`.
- Verified by inspecting decompressed lines: `domain` values are plain text
  lowercase strings with no TLD, e.g. `{"domain": "hkhqursjnuux", "threat": "dga"}`.
  The "encoded" in the filename is misleading.
- No family labels. Used only as a fixed external test sample; never for
  training. Not committed.

## Word list (DGA dictionary shapes)

- Pinned commit: **`20f5cc9b3f0ccc8ce45d814c532b7c2031bba31c`**, URL
  <https://raw.githubusercontent.com/dwyl/english-words/20f5cc9b3f0ccc8ce45d814c532b7c2031bba31c/words_alpha.txt>.
- License: **The Unlicense**, <https://github.com/dwyl/english-words/blob/20f5cc9b3f0ccc8ce45d814c532b7c2031bba31c/LICENSE.md>.
  Redistribution is permitted, so `domainguard/dga/wordlist.txt` is committed.
- Size: 4,234,910 bytes. The snapshot pin is the SHA-256 of the bytes after
  CRLF -> LF normalisation,
  `643c7f71d5caee9806be56f5ed83ba36e2246a06a04bcf4aaa0576790bb90d66`, so a
  checkout with different line endings still verifies.

## Offline suffix list

- `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)` is used
  everywhere. A unit test confirms the bundled snapshot resolves `co.uk`
  without a network request. Version: see `docs/results.md`.

## Free-hosting list

`domainguard/config.py` lists documented platform domains from providers' own
product pages: Google Blogger/Sites, Wix, Weebly, WordPress.com, GitHub Pages,
Netlify, Vercel, Squarespace, Webflow and 000webhost. It is a curated,
incomplete list, not an authoritative feed. All 13 of these registered domains
that appear in the phishing sources are also in the Tranco list, so overlap
removal drops them from the phishing side. No separate free-host result is
reported. Benign hosts on these domains do occur (78 training, 11 validation).

## Sources deliberately not used

TI-16, DGArchive, HYDRAS and CTU captures were not downloaded: access and terms
were not verified in this build. The CTU conversion remains a stretch goal.
