"""Classify DNS queries and rank client machines.

NXDOMAIN rate is displayed only. It is never a classifier feature and never
enters ranking or accuracy numbers. The same holds for the counts of
malformed lines, invalid query names and IP-address queries: they describe
how much of a log could be read, and they never change a score or a rank.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .. import config, models
from ..normalize import normalize
from .parse import LogParser, dns_query_name, is_ip_literal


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

    Records the parser accepts are skipped when the query is an IP address
    (counted in ``ip_queries``) or not a valid DNS name (``invalid_names``);
    the rest are ``usable_records``. ``warning`` is non-empty when no record,
    or fewer than half the counted lines, could be used; callers decide what
    to do with it.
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
    usable = invalid_names = ip_queries = 0
    for record in parser.records():
        client = record["id.orig_h"]  # canonical address, checked by the parser
        query = record["query"]
        # A dotted IPv4 address also passes the name check, so test it first.
        if is_ip_literal(query):
            ip_queries += 1
            continue
        # dns_query_name only decides validity; the name is scored through
        # normalize(), exactly as `check` scores it (including IDNA encoding).
        norm = normalize(query) if dns_query_name(query) else None
        # A valid name always has a registered domain; the second test only
        # makes sure nothing is ever skipped without being counted.
        if norm is None or not norm.registered_domain or norm.is_ip_host:
            invalid_names += 1
            continue
        usable += 1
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
        "invalid_names": invalid_names,
        "ip_queries": ip_queries,
        "usable_records": usable,
        "warning": usable_warning(parser.lines, usable, parser.malformed,
                                  invalid_names, ip_queries),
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


def usable_warning(lines: int, usable: int, malformed: int, invalid_names: int,
                   ip_queries: int) -> str:
    """Warning text when a log was mostly unusable, or "" when it was not.

    ``lines`` counts every line that was not blank, a comment or a header. A
    warning is given when no record was usable, or when fewer than half the
    lines were, so a wrong format or a broken export cannot pass for a quiet
    network.
    """
    if lines == 0:
        return "No usable records: the log contains no DNS records."
    if usable and 2 * usable >= lines:
        return ""
    lead = "No usable records:" if not usable else "Only"
    return (f"{lead} {usable} of {lines} lines could be scanned "
            f"(malformed: {malformed}, invalid query names: {invalid_names}, "
            f"IP-address queries: {ip_queries}).")


def write_report(report: dict, out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "scan_report.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    return path


# Terminal escape sequences (ECMA-48): CSI sequences such as colours and
# cursor moves, terminated strings such as window titles (OSC), and the
# remaining two- or three-character escapes. A string's body stops at any
# control character, so matching stays linear on hostile input.
_ANSI_ESCAPE = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b[\]PX^_]|[\x90\x98\x9d-\x9f])[^\x07\x1b\x80-\x9f]*(?:\x07|\x1b\\|\x9c)"
    r"|\x1b[ -/]*[0-~]"
)


def printable_text(value: object) -> str:
    """Text of a value with escape sequences and non-printable characters removed.

    Whole escape sequences are removed first, so a colour code leaves no
    ``[31m`` behind; then every character Python does not consider printable
    goes (control characters, zero-width and direction marks, line breaks).
    Display only: never used for scoring.
    """
    text = _ANSI_ESCAPE.sub("", str(value))
    return "".join(char for char in text if char.isprintable())


# Numeric columns of the table: report key, format spec, width.
_TABLE_COLUMNS = (
    ("flagged_domains", "", 7),
    ("flagged_queries", "", 7),
    ("flagged_share", ".3f", 7),
    ("nxdomain_rate", ".3f", 9),
)


def format_table(report: dict) -> str:
    """Plain-text table of ranked clients, with the warning line first if any.

    Every printed value goes through ``printable_text``, so a crafted log or
    report cannot send escape sequences to the terminal.
    """
    rows = report["ranked_clients"]
    header = f"{'CLIENT':<18} {'FLAGGED':>7} {'QUERIES':>7} {'SHARE':>7} {'NXDOMAIN':>9}"
    lines = []
    if report.get("warning"):
        lines.append(f"WARNING: {printable_text(report['warning'])}")
    lines += [header, "-" * len(header)]
    for row in rows:
        lines.append(f"{printable_text(row['client']):<18}" + "".join(
            " " + printable_text(format(row[key], spec)).rjust(width)
            for key, spec, width in _TABLE_COLUMNS))
    if not rows:
        lines.append("(no client reached the minimum evidence threshold)")
    return "\n".join(lines)
