"""Classify DNS queries and rank client machines.

NXDOMAIN rate is displayed only. It is never a classifier feature and never
enters ranking or accuracy numbers.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .. import config, models
from ..normalize import normalize
from .parse import LogParser


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


PHISH_INPUTS = ("host", "registered_domain")


def scan_log(path: str | Path, fmt: str = "auto", min_flags: int = 3,
             threshold_key: str = "threshold_0p1pct",
             dga_model: dict | None = None,
             phish_model: dict | None = None,
             phish_input: str = "host") -> dict:
    """Scan one log and return ranked clients plus report metadata.

    The phishing model scores each queried hostname, as ``check`` does; the DGA
    model scores the label of each registered domain. A registered domain is
    flagged for a client when the DGA model flags it or the phishing model flags
    a hostname under it that this client queried. Ranking counts flagged
    registered domains, so many hostnames under one domain count once.
    ``phish_input="registered_domain"`` scores registered domains instead, as
    the scanner did before; the evaluation uses it for comparison.
    """
    if phish_input not in PHISH_INPUTS:
        raise ValueError(f"phish_input must be one of {PHISH_INPUTS}")
    path = Path(path)
    dga_model = dga_model or models.load_model("dga")
    phish_model = phish_model or models.load_model("phish_host")
    # The scanner uses the strict threshold from each model's own validation set.
    dga_threshold = dga_model["thresholds"][threshold_key]
    phish_threshold = phish_model["thresholds"][threshold_key]

    parser = LogParser(path, fmt)
    names: dict[str, str] = {}        # one shared copy of each name
    input_domain: dict[str, str] = {}  # phishing-model input -> registered domain
    domain_sld: dict[str, str] = {}
    clients: dict[str, dict] = defaultdict(lambda: {
        "domains": Counter(), "inputs": Counter(), "queries": 0, "nxdomain": 0,
    })
    for record in parser.records():
        client = str(record.get("id.orig_h", ""))
        norm = normalize(str(record.get("query", "")))
        if not client or not norm.registered_domain or norm.is_ip_host:
            continue
        info = clients[client]
        info["queries"] += 1
        if str(record.get("rcode_name", "")).upper() == "NXDOMAIN":
            info["nxdomain"] += 1
        domain = names.setdefault(norm.registered_domain, norm.registered_domain)
        domain_sld.setdefault(domain, norm.sld_label)
        info["domains"][domain] += 1
        if phish_input == "host":
            host = names.setdefault(norm.host, norm.host)
            input_domain.setdefault(host, domain)
            info["inputs"][host] += 1
        else:
            input_domain.setdefault(domain, domain)

    all_domains = sorted(domain_sld)
    all_inputs = sorted(input_domain)
    dga_flagged: set[str] = set()
    phish_flagged: set[str] = set()
    if all_domains:
        dga_scores = models.score(dga_model, [domain_sld[d] for d in all_domains])
        dga_flagged = {d for d, s in zip(all_domains, dga_scores) if s >= dga_threshold}
        phish_scores = models.score(phish_model, all_inputs)
        phish_flagged = {v for v, s in zip(all_inputs, phish_scores) if s >= phish_threshold}

    flagged_domains: set[str] = set()
    flagged_hosts: set[str] = set()
    ranked: list[dict] = []
    for client, info in clients.items():
        # In registered_domain mode the inputs are the domains themselves.
        inputs = info["inputs"] if phish_input == "host" else info["domains"]
        hits = {value for value in inputs if value in phish_flagged}
        dga_hits = {domain for domain in info["domains"] if domain in dga_flagged}
        flagged = dga_hits | {input_domain[value] for value in hits}
        flagged_domains |= flagged
        flagged_hosts |= hits
        # Every query to a DGA-flagged domain counts; otherwise only queries
        # to the hostnames the phishing model flagged.
        flagged_queries = (sum(info["domains"][d] for d in dga_hits)
                           + sum(inputs[v] for v in hits if input_domain[v] not in dga_hits))
        total_unique = len(info["domains"])
        share = len(flagged) / total_unique if total_unique else 0.0
        row = {
            "client": client,
            "flagged_domains": len(flagged),
            "flagged_queries": flagged_queries,
            "flagged_share": round(share, 4),
            "nxdomain_rate": round(info["nxdomain"] / info["queries"], 4) if info["queries"] else 0.0,
            "total_unique_domains": total_unique,
            "total_queries": info["queries"],
        }
        if len(flagged) >= min_flags:
            row["domains"] = sorted(flagged)
            row["hosts"] = sorted(hits)
            ranked.append(row)
    ranked.sort(key=lambda row: (row["flagged_domains"], row["flagged_share"]), reverse=True)

    report = {
        "input_file": str(path).replace("\\", "/"),
        "sha256": _sha256(path),
        "scanned_utc": datetime.now(timezone.utc).isoformat(),
        "format": parser.format,
        "malformed_lines": parser.malformed,
        "total_clients": len(clients),
        "min_flags": min_flags,
        "phish_input": phish_input,
        "thresholds": {
            "dga": dga_threshold,
            "phish_host": phish_threshold,
            "threshold_key": threshold_key,
        },
        "ranked_clients": ranked,
        "flagged_domains": sorted(flagged_domains),
        # Inputs the phishing model flagged: hostnames, or registered domains
        # when phish_input is "registered_domain".
        "flagged_hosts": sorted(flagged_hosts),
    }
    return report


def write_report(report: dict, out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "scan_report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return path


def format_table(report: dict) -> str:
    rows = report["ranked_clients"]
    header = f"{'CLIENT':<18} {'FLAGGED':>7} {'QUERIES':>7} {'SHARE':>7} {'NXDOMAIN':>9}"
    lines = [header, "-" * len(header)]
    for row in rows:
        lines.append(
            f"{row['client']:<18} {row['flagged_domains']:>7} "
            f"{row['flagged_queries']:>7} {row['flagged_share']:>7.3f} "
            f"{row['nxdomain_rate']:>9.3f}"
        )
    if not rows:
        lines.append("(no client reached the minimum evidence threshold)")
    return "\n".join(lines)
