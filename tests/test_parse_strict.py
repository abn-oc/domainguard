"""Strict DNS-log validation: client addresses, Zeek headers, CSV detection,
query-name checks, the unusable-log warning and printable table output."""

import csv
import json
import random
import zlib
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from domainguard.normalize import normalize
from domainguard.scanner import dns_scan
from domainguard.scanner.parse import (
    LogParser, canonical_client, dns_query_name, is_ip_literal,
)

ZEEK_HEADER = "#fields\tts\tid.orig_h\tquery\trcode_name\n"


def _stand_in_models(monkeypatch, flag=lambda value: False, dga_flag=lambda label: False):
    """Stand-in models that record what they are asked to score."""
    seen: dict[str, list] = {}

    def load(name, seed=None):
        return {"name": name, "thresholds": {"threshold_0p1pct": 0.5}}

    def score(model, values):
        values = list(values)
        seen.setdefault(model["name"], []).extend(values)
        chosen = dga_flag if model["name"] == "dga" else flag
        return [0.9 if chosen(value) else 0.1 for value in values]

    monkeypatch.setattr(dns_scan.models, "load_model", load)
    monkeypatch.setattr(dns_scan.models, "score", score)
    return seen


def _zeek(tmp_path, rows, header=ZEEK_HEADER):
    log = tmp_path / "dns.log"
    log.write_text(header + "".join(
        f"{i}\t{client}\t{query}\tNOERROR\n" for i, (client, query) in enumerate(rows, 1)),
        encoding="utf-8")
    return log


# --- Client column -----------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("10.0.0.1", "10.0.0.1"),
    ("  10.0.0.1\t", "10.0.0.1"),
    ("2001:DB8:0:0::1", "2001:db8::1"),
    ("[2001:db8::1]", "2001:db8::1"),
    ("fe80::1%eth0", "fe80::1%eth0"),
    ("[FE80::1%3]", "fe80::1%3"),
    ("::ffff:10.0.0.1", "10.0.0.1"),  # IPv4 client seen through a dual-stack socket
])
def test_client_is_canonicalised(raw, expected):
    assert canonical_client(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "laptop-7", "10.0.0.256", "010.0.0.1", "10.0.0.1:53", "[10.0.0.1]",
    "10.0.0.1%eth0", "[2001:db8::1]:53", "fe80::1%", "fe80::1%eth0 x",
    "fe80::1%\x1b[31m", "\x1b[31m10.0.0.1\x1b[0m", "10.0.0.1 10.0.0.2", None, 167772161,
])
def test_invalid_client_is_rejected(raw):
    assert canonical_client(raw) is None


@pytest.mark.parametrize("fmt,text", [
    ("zeek", ZEEK_HEADER + "1\t10.0.0.1\ta.example\t-\n2\thost-7\tb.example\t-\n"
                           "3\t2001:DB8::1\tc.example\t-\n"),
    ("json", '{"ts":1,"id.orig_h":"10.0.0.1","query":"a.example"}\n'
             '{"ts":2,"id.orig_h":"host-7","query":"b.example"}\n'
             '{"ts":3,"id.orig_h":"2001:DB8::1","query":"c.example"}\n'),
    ("csv", "timestamp,client_ip,query\n1,10.0.0.1,a.example\n2,host-7,b.example\n"
            "3,2001:DB8::1,c.example\n"),
])
def test_invalid_client_makes_the_record_malformed(tmp_path, fmt, text):
    log = tmp_path / "dns.log"
    log.write_text(text, encoding="utf-8")
    parser = LogParser(log)
    records = list(parser.records())
    assert parser.format == fmt
    assert [record["id.orig_h"] for record in records] == ["10.0.0.1", "2001:db8::1"]
    assert (parser.lines, parser.malformed) == (3, 1)


def test_one_machine_has_one_client_row(tmp_path, monkeypatch):
    _stand_in_models(monkeypatch)
    log = _zeek(tmp_path, [("2001:DB8::1", "a.example"), ("[2001:db8::1]", "b.example"),
                           ("2001:db8:0::1", "c.example"), ("::ffff:10.0.0.9", "d.example"),
                           ("10.0.0.9", "e.example")])
    report = dns_scan.scan_log(log, min_flags=1)
    assert report["total_clients"] == 2
    assert report["usable_records"] == 5


# --- Zeek headers ------------------------------------------------------------

@pytest.mark.parametrize("declared,separator", [
    ("\\x09", "\t"), ("\\x2c", ","), (",", ","), ("\\x7c", "|"),
])
def test_zeek_honours_the_declared_separator(tmp_path, declared, separator):
    log = tmp_path / "dns.log"
    log.write_text(
        f"#separator {declared}\n"
        + separator.join(["#fields", "ts", "id.orig_h", "query", "rcode_name"]) + "\n"
        + separator.join(["1", "10.0.0.1", "a.example", "NXDOMAIN"]) + "\n",
        encoding="utf-8")
    parser = LogParser(log)
    records = list(parser.records())
    assert parser.format == "zeek"
    assert [(r["id.orig_h"], r["query"], r["rcode_name"]) for r in records] == [
        ("10.0.0.1", "a.example", "NXDOMAIN")]
    assert parser.malformed == 0


def test_zeek_comma_separator_with_declared_unset_and_empty_markers(tmp_path):
    log = tmp_path / "dns.log"
    log.write_text(
        "#separator \\x2c\n#set_separator,|\n#unset_field,NA\n#empty_field,EMPTY\n"
        "#path,dns\n#fields,ts,id.orig_h,query,rcode_name\n#types,time,addr,string,string\n"
        "1,10.0.0.1,a.example,NXDOMAIN\n"
        "2,10.0.0.1,NA,NOERROR\n"            # unset query: malformed
        "3,10.0.0.2,b.example,NA\n"          # unset rcode becomes ""
        "4,10.0.0.2,c.example,EMPTY\n"       # empty rcode becomes ""
        "5,10.0.0.3,d.example,-\n"           # '-' is not this file's unset marker
        "6\t10.0.0.3\te.example\tNOERROR\n"  # tab-separated: one column, malformed
        "#close,2026-11-30-00-00-00\n",
        encoding="utf-8")
    parser = LogParser(log)
    records = list(parser.records())
    assert [(r["query"], r["rcode_name"]) for r in records] == [
        ("a.example", "NXDOMAIN"), ("b.example", ""), ("c.example", ""), ("d.example", "-")]
    assert (parser.lines, parser.malformed) == (6, 2)


def test_zeek_default_markers_blank_unset_and_empty_fields(tmp_path):
    log = tmp_path / "dns.log"
    log.write_text(ZEEK_HEADER + "1\t10.0.0.1\ta.example\t-\n2\t10.0.0.1\tb.example\t(empty)\n"
                   "3\t10.0.0.1\t-\tNOERROR\n4\t10.0.0.1\t(empty)\tNOERROR\n", encoding="utf-8")
    parser = LogParser(log)
    assert [r["rcode_name"] for r in parser.records()] == ["", ""]
    assert parser.malformed == 2


def test_zeek_file_without_fields_header_is_malformed_as_a_whole(tmp_path, monkeypatch):
    log = tmp_path / "dns.log"
    log.write_text("#separator \\x09\n#path\tdns\n"
                   "1\t10.0.0.1\ta.example\tNOERROR\n2\t10.0.0.2\tb.example\tNOERROR\n",
                   encoding="utf-8")
    parser = LogParser(log)
    assert list(parser.records()) == []
    assert parser.format == "zeek"
    assert (parser.lines, parser.malformed) == (2, 2)

    seen = _stand_in_models(monkeypatch)
    report = dns_scan.scan_log(log)
    assert seen == {}  # nothing was guessed, so nothing was scored
    assert (report["malformed_lines"], report["usable_records"]) == (2, 0)
    assert report["warning"] == ("No usable records: 0 of 2 lines could be scanned "
                                 "(malformed: 2, invalid query names: 0, IP-address queries: 0).")


def test_zeek_lines_before_the_fields_header_are_malformed(tmp_path):
    log = tmp_path / "dns.log"
    log.write_text("1\t10.0.0.1\ta.example\n#fields\tts\tid.orig_h\tquery\n"
                   "2\t10.0.0.2\tb.example\n", encoding="utf-8")
    parser = LogParser(log)
    assert [r["query"] for r in parser.records()] == ["b.example"]
    assert parser.malformed == 1


def test_zeek_column_count_must_match_the_header(tmp_path):
    log = tmp_path / "dns.log"
    log.write_text(ZEEK_HEADER + "1\t10.0.0.1\ta.example\tNOERROR\textra\n"
                   "2\t10.0.0.1\tb.example\n3\t10.0.0.1\tc.example\tNOERROR\n", encoding="utf-8")
    parser = LogParser(log)
    assert [r["query"] for r in parser.records()] == ["c.example"]
    assert parser.malformed == 2


def test_zeek_unusable_separator_makes_the_columns_unknown(tmp_path):
    log = tmp_path / "dns.log"
    log.write_text("#separator \\x09\\x09\n" + ZEEK_HEADER + "1\t10.0.0.1\ta.example\tNOERROR\n"
                   "#separator \\x09\n" + ZEEK_HEADER + "2\t10.0.0.1\tb.example\tNOERROR\n",
                   encoding="utf-8")
    parser = LogParser(log)
    assert [r["query"] for r in parser.records()] == ["b.example"]
    assert parser.malformed == 1


# --- CSV ---------------------------------------------------------------------

def test_csv_with_byte_order_mark_and_reordered_columns(tmp_path, monkeypatch):
    log = tmp_path / "dns.csv"
    log.write_bytes("\ufeffrcode_name,query,client_ip,timestamp\r\n"
                    "NXDOMAIN,a.example,10.0.0.1,1\r\n"
                    ",b.example,2001:DB8::2,2\r\n".encode("utf-8"))
    parser = LogParser(log)
    assert parser.format == "csv"
    assert [(r["ts"], r["id.orig_h"], r["query"], r["rcode_name"]) for r in parser.records()] == [
        ("1", "10.0.0.1", "a.example", "NXDOMAIN"), ("2", "2001:db8::2", "b.example", "")]
    assert parser.malformed == 0

    _stand_in_models(monkeypatch)
    report = dns_scan.scan_log(log)
    assert (report["format"], report["usable_records"], report["warning"]) == ("csv", 2, "")


def test_csv_header_names_ignore_case_and_spaces_and_rcode_is_optional(tmp_path):
    log = tmp_path / "dns.csv"
    log.write_text(" Query , CLIENT_IP,Timestamp,extra\na.example,10.0.0.1,1,x\n", encoding="utf-8")
    parser = LogParser(log)
    assert parser.format == "csv"
    assert [(r["query"], r["rcode_name"]) for r in parser.records()] == [("a.example", "")]


def test_csv_rows_with_the_wrong_width_or_missing_fields_are_malformed(tmp_path):
    log = tmp_path / "dns.csv"
    log.write_text("timestamp,client_ip,query,rcode_name\n"
                   "1,10.0.0.1,a.example\n"            # too few columns
                   "2,10.0.0.1,b.example,NOERROR,x\n"  # too many
                   "3,10.0.0.1,,NOERROR\n"             # empty query
                   "\n"                                # blank: not counted
                   '4,10.0.0.1,"c.example\n'           # stray quote: this line only
                   "5,10.0.0.1,d.example,NOERROR\n", encoding="utf-8")
    parser = LogParser(log)
    assert [r["query"] for r in parser.records()] == ["d.example"]
    assert (parser.lines, parser.malformed) == (5, 4)


@pytest.mark.parametrize("fmt", ["auto", "csv"])
def test_csv_without_the_required_columns_is_malformed_as_a_whole(tmp_path, fmt):
    log = tmp_path / "dns.csv"
    log.write_text("time,client,name\n1,10.0.0.1,a.example\n", encoding="utf-8")
    parser = LogParser(log, fmt)
    assert list(parser.records()) == []
    assert (parser.lines, parser.malformed) == (2, 2)


# --- JSON lines --------------------------------------------------------------

def test_json_rejects_non_objects_non_text_fields_and_deep_nesting(tmp_path):
    log = tmp_path / "dns.json"
    log.write_text("\ufeff" + "\n".join([
        '{"ts":1,"id.orig_h":"10.0.0.1","query":"a.example"}',
        "[1, 2]",
        '"just text"',
        '{"ts":2,"id.orig_h":"10.0.0.1","query":123}',
        '{"ts":3,"id.orig_h":167772161,"query":"b.example"}',
        "[" * 100_000,  # would raise RecursionError if it were not caught
        "",
        "# comment",
        '{"ts":0,"id.orig_h":"10.0.0.2","query":"c.example"}',
    ]) + "\n", encoding="utf-8")
    parser = LogParser(log)
    assert parser.format == "json"
    assert [r["query"] for r in parser.records()] == ["a.example", "c.example"]
    assert (parser.lines, parser.malformed) == (7, 5)


@pytest.mark.parametrize("ts,accepted", [
    (0, True), (1700000000.5, True), ("2026-11-30T00:00:00Z", True),
    ("", False), ("  ", False), (None, False), (True, False), ([], False), ({}, False),
])
def test_json_timestamp_must_be_a_number_or_text(tmp_path, ts, accepted):
    log = tmp_path / "dns.json"
    log.write_text(json.dumps({"ts": ts, "id.orig_h": "10.0.0.1", "query": "a.example"}) + "\n",
                   encoding="utf-8")
    parser = LogParser(log)
    assert len(list(parser.records())) == (1 if accepted else 0)
    assert parser.malformed == (0 if accepted else 1)


# --- Query names -------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("  WWW.Example.COM.  ", "www.example.com"),
    ("_dmarc.example.com", "_dmarc.example.com"),
    ("_sip._tcp.example.com", "_sip._tcp.example.com"),
    ("a-b.c_d.example", "a-b.c_d.example"),
    ("localhost", "localhost"),
    ("xn--bcher-kva.de", "xn--bcher-kva.de"),
    ("Bücher.de", "xn--bcher-kva.de"),
    ("café.com", "xn--caf-dma.com"),  # separate accent: same name as café.com
    ("a" * 63 + ".com", "a" * 63 + ".com"),
    (".".join(["a" * 63] * 3 + ["b" * 61]), ".".join(["a" * 63] * 3 + ["b" * 61])),  # 253
])
def test_valid_query_names(raw, expected):
    assert dns_query_name(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   ", ".", "example.com..", ".example.com", "a..b.com",
    "a" * 64 + ".com",
    ".".join(["a" * 63] * 3 + ["b" * 62]),  # 254 characters
    "a b.com", "http://evil.com/login", "evil.com/login", "evil.com:443", "user@evil.com",
    "*.example.com", "<i>x.evil.com", "\x1b[31mevil.com", "evil.com\x00", "ex%61mple.com",
    "bü cher.de", "ü" * 64 + ".de", "ü" * 1_000_000, 123, None,
])
def test_invalid_query_names(raw):
    assert dns_query_name(raw) is None


@pytest.mark.parametrize("raw,expected", [
    ("192.0.2.1", True), ("192.0.2.1.", True), (" 192.0.2.1 ", True),
    ("[2001:db8::1]", True), ("2001:DB8::1", True), ("::ffff:192.0.2.1", True),
    ("1.2.3", False), ("1.2.3.4.5", False), ("1.2.3.4.in-addr.arpa", False),
    ("example.com", False), ("", False), (None, False),
])
def test_ip_literal_queries(raw, expected):
    assert is_ip_literal(raw) is expected


def test_scan_counts_invalid_names_and_ip_queries_and_never_scores_them(tmp_path, monkeypatch):
    rows = [
        ("10.0.0.1", "login.evil.com"), ("10.0.0.1", "_dmarc.evil.com"),
        ("10.0.0.1", "www.ok.org"),
        ("10.0.0.1", "192.0.2.1"), ("10.0.0.1", "[2001:db8::1]"),
        ("10.0.0.1", "2001:db8::2"),  # was once scored as the hostname "2001"
        ("10.0.0.1", "http://evil.com/x"), ("10.0.0.1", "a b.com"),
        ("10.0.0.1", "a" * 64 + ".com"),
        ("laptop-7", "login.other.com"), ("10.0.0.1", "-"),
    ]
    seen = _stand_in_models(monkeypatch, flag=lambda value: value.startswith(("login.", "_")))
    report = dns_scan.scan_log(_zeek(tmp_path, rows), min_flags=1)
    assert sorted(seen["phish_host"]) == ["_dmarc.evil.com", "login.evil.com", "www.ok.org"]
    assert sorted(seen["dga"]) == ["evil", "ok"]
    assert (report["usable_records"], report["malformed_lines"], report["invalid_names"],
            report["ip_queries"]) == (3, 2, 3, 3)
    # Underscore names are legal and scored like any other hostname.
    assert report["ranked_clients"][0]["hosts"] == ["_dmarc.evil.com", "login.evil.com"]
    assert report["ranked_clients"][0]["total_queries"] == 3
    assert report["warning"] == ("Only 3 of 11 lines could be scanned (malformed: 2, "
                                 "invalid query names: 3, IP-address queries: 3).")


def test_mostly_usable_log_has_no_warning(tmp_path, monkeypatch):
    _stand_in_models(monkeypatch)
    log = _zeek(tmp_path, [("10.0.0.1", "a.example"), ("10.0.0.1", "192.0.2.1")])
    report = dns_scan.scan_log(log)
    assert (report["usable_records"], report["ip_queries"], report["warning"]) == (1, 1, "")
    assert dns_scan.format_table(report).startswith("CLIENT")


@pytest.mark.parametrize("text", [
    "",
    "\n\n",
    "#separator \\x09\n" + ZEEK_HEADER,
    "timestamp,client_ip,query\n",
])
def test_empty_log_produces_the_warning(tmp_path, monkeypatch, text):
    seen = _stand_in_models(monkeypatch)
    log = tmp_path / "dns.log"
    log.write_text(text, encoding="utf-8")
    report = dns_scan.scan_log(log)
    assert seen == {}
    assert (report["usable_records"], report["ranked_clients"]) == (0, [])
    assert report["warning"] == "No usable records: the log contains no DNS records."
    assert dns_scan.format_table(report).splitlines()[0] == (
        "WARNING: No usable records: the log contains no DNS records.")


@pytest.mark.parametrize("lines,usable,warned", [
    (0, 0, True), (4, 0, True), (4, 1, True), (4, 2, False), (5, 2, True), (5, 3, False),
    (10, 10, False),
])
def test_warning_when_fewer_than_half_the_lines_are_usable(lines, usable, warned):
    warning = dns_scan.usable_warning(lines, usable, lines - usable, 0, 0)
    assert bool(warning) is warned
    if warned and lines:
        assert f"{usable} of {lines} lines" in warning


# --- Printable output --------------------------------------------------------

@pytest.mark.parametrize("raw,clean", [
    ("\x1b[1;31mred\x1b[0m", "red"),
    ("\x1b]0;title\x07x", "x"),
    ("\x1b]8;;http://e\x1b\\link\x1b]8;;\x1b\\", "link"),
    ("a\x1bcb", "ab"),
    ("\x9b31mc1", "c1"),
    ("tab\tnew\nline\r", "tabnewline"),
    ("zero\u200bwidth\u202e", "zerowidth"),
    ("bücher 10.0.0.1", "bücher 10.0.0.1"),
    (0.25, "0.25"),
])
def test_printable_text(raw, clean):
    assert dns_scan.printable_text(raw) == clean


def test_printable_text_handles_unterminated_escape_strings():
    # Many string starters without a terminator: removed, and matched in
    # linear time (a body that ran past other controls would be quadratic).
    assert dns_scan.printable_text("\x9d" * 30_000 + "ok") == "ok"
    assert dns_scan.printable_text("\x1b]0;title" * 10_000) == "0;title" * 10_000


def test_format_table_strips_non_printable_text_and_prints_the_warning():
    report = {
        "ranked_clients": [{
            "client": "\x1b[31m10.0.0.1\x1b[0m\u202e\x07", "flagged_domains": 3,
            "flagged_queries": 4, "flagged_share": 0.5, "nxdomain_rate": 0.25,
        }],
        "warning": "Only 1 of 9 lines\x1b]0;title\x07 could be scanned\n",
    }
    lines = dns_scan.format_table(report).split("\n")
    assert lines[0] == "WARNING: Only 1 of 9 lines could be scanned"
    assert lines[1].startswith("CLIENT")
    # Same layout as before the values were cleaned.
    assert lines[3] == f"{'10.0.0.1':<18} {3:>7} {4:>7} {0.5:>7.3f} {0.25:>9.3f}"


def test_ansi_escapes_in_client_or_query_never_reach_the_table(tmp_path, monkeypatch):
    rows = [
        ("\x1b[31m10.0.0.1\x1b[0m", "login.a.com"),   # client is not an address
        ("10.0.0.2", "\x1b]0;pwned\x07login.b.com"),  # query is not a DNS name
        ("10.0.0.3", "login.c.com\x1b[2J"),
        ("10.0.0.4", "login.d.com"), ("10.0.0.4", "login.e.com"),
        ("10.0.0.4", "www.f.com"),
    ]
    _stand_in_models(monkeypatch, flag=lambda value: value.startswith("login."))
    report = dns_scan.scan_log(_zeek(tmp_path, rows), min_flags=1)
    assert (report["malformed_lines"], report["invalid_names"], report["usable_records"]) == (1, 2, 3)
    assert [row["client"] for row in report["ranked_clients"]] == ["10.0.0.4"]
    table = dns_scan.format_table(report)
    assert "\x1b" not in table
    assert all(line.isprintable() for line in table.split("\n"))


# --- Differential test against the scanner before strict validation ----------
# _ReferenceParser and _reference_scan are frozen copies of LogParser and of
# scan_log's parsing, aggregation and ranking as they were before this change
# (commit 4aabd41). On valid input the new scanner must agree with them.

class _ReferenceParser:
    def __init__(self, path, fmt="auto"):
        self.path = Path(path)
        self.malformed = 0
        self.lines = 0
        self.format = fmt if fmt != "auto" else self._detect()

    def _detect(self):
        with self.path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith("{"):
                    return "json"
                if stripped.startswith("timestamp,client_ip,query"):
                    return "csv"
                return "zeek"
        return "zeek"

    def records(self):
        yield from {"json": self._json_records, "csv": self._csv_records,
                    "zeek": self._zeek_records}[self.format]()

    def _valid(self, record):
        self.lines += 1
        if not all(record.get(field) for field in ("ts", "id.orig_h", "query")):
            self.malformed += 1
            return False
        return True

    def _json_records(self):
        with self.path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except (ValueError, TypeError):
                    self.lines += 1
                    self.malformed += 1
                    continue
                if isinstance(record, dict) and self._valid(record):
                    yield record

    def _csv_records(self):
        with self.path.open(encoding="utf-8", errors="replace", newline="") as handle:
            for row in csv.DictReader(handle):
                record = {"ts": row.get("timestamp", ""), "id.orig_h": row.get("client_ip", ""),
                          "query": row.get("query", ""), "rcode_name": row.get("rcode_name", "")}
                if self._valid(record):
                    yield record

    def _zeek_records(self):
        fields = None
        defaults = ["ts", "id.orig_h", "query", "rcode_name"]
        with self.path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\r\n")
                if line.startswith("#"):
                    if line.startswith("#fields"):
                        fields = line.split("\t")[1:]
                    continue
                if not line.strip():
                    continue
                parts = ["" if value == "-" else value for value in line.split("\t")]
                record = dict(zip(fields or defaults, parts))
                if self._valid(record):
                    yield record


def _reference_scan(path, min_flags, phish_input, score, threshold):
    parser = _ReferenceParser(path)
    names, input_domain, domain_sld = {}, {}, {}
    clients = defaultdict(lambda: {"domains": Counter(), "inputs": Counter(),
                                   "queries": 0, "nxdomain": 0})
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

    all_domains, all_inputs = sorted(domain_sld), sorted(input_domain)
    dga_flagged, phish_flagged = set(), set()
    if all_domains:
        dga_scores = score({"name": "dga"}, [domain_sld[d] for d in all_domains])
        dga_flagged = {d for d, s in zip(all_domains, dga_scores) if s >= threshold}
        phish_scores = score({"name": "phish_host"}, all_inputs)
        phish_flagged = {v for v, s in zip(all_inputs, phish_scores) if s >= threshold}

    flagged_domains, flagged_hosts, ranked = set(), set(), []
    for client, info in clients.items():
        inputs = info["inputs"] if phish_input == "host" else info["domains"]
        hits = {value for value in inputs if value in phish_flagged}
        dga_hits = {domain for domain in info["domains"] if domain in dga_flagged}
        flagged = dga_hits | {input_domain[value] for value in hits}
        flagged_domains |= flagged
        flagged_hosts |= hits
        flagged_queries = (sum(info["domains"][d] for d in dga_hits)
                           + sum(inputs[v] for v in hits if input_domain[v] not in dga_hits))
        total_unique = len(info["domains"])
        share = len(flagged) / total_unique if total_unique else 0.0
        row = {
            "client": client, "flagged_domains": len(flagged),
            "flagged_queries": flagged_queries, "flagged_share": round(share, 4),
            "nxdomain_rate": round(info["nxdomain"] / info["queries"], 4) if info["queries"] else 0.0,
            "total_unique_domains": total_unique, "total_queries": info["queries"],
        }
        if len(flagged) >= min_flags:
            row["domains"] = sorted(flagged)
            row["hosts"] = sorted(hits)
            ranked.append(row)
    ranked.sort(key=lambda row: (row["flagged_domains"], row["flagged_share"]), reverse=True)
    return {"format": parser.format, "malformed_lines": parser.malformed,
            "total_clients": len(clients), "ranked_clients": ranked,
            "flagged_domains": sorted(flagged_domains), "flagged_hosts": sorted(flagged_hosts)}


CLIENT_POOL = ([f"10.0.0.{i}" for i in range(1, 9)] + ["192.168.7.20", "2001:db8::a",
               "2001:db8:1::5", "fe80::1%eth0"])
SLD_POOL = ["paypa1-login", "qzxkvjwp", "mail", "a1b2c3", "x-y", "shop", "bank0", "cdn"]
SUFFIX_POOL = ["com", "co.uk", "org", "example", "local", "de", "net", "github.io"]
PREFIX_POOL = ["", "", "www.", "login.", "cdn1.", "_dmarc.", "mail.eu.", "a-b.", "x_y.z."]
RCODE_POOL = ["NOERROR", "NOERROR", "NXDOMAIN", "SERVFAIL", ""]


def _random_query(rng: random.Random, domains: list[str]) -> tuple[str, bool]:
    """A valid query (hostname, PTR name or IP literal) and whether it is an IP."""
    roll = rng.random()
    if roll < 0.08:
        n = rng.randrange(1, 250)
        return rng.choice([f"192.0.2.{n}", f"198.51.100.{n}.", f"[2001:db8::{n:x}]"]), True
    if roll < 0.12:
        return f"{rng.randrange(1, 250)}.2.0.192.in-addr.arpa", False
    if roll < 0.15:
        return rng.choice(["localhost", "wpad"]), False
    name = rng.choice(PREFIX_POOL) + rng.choice(domains)
    name = "".join(c.upper() if rng.random() < 0.15 else c for c in name)
    return name + ("." if rng.random() < 0.1 else ""), False


def _random_log(rng: random.Random, fmt: str, path: Path) -> tuple[int, int]:
    """Write a varied valid log; return (counted lines, IP-literal queries)."""
    clients = rng.sample(CLIENT_POOL, rng.randrange(3, len(CLIENT_POOL)))
    domains = [f"{rng.choice(SLD_POOL)}{rng.randrange(3)}.{rng.choice(SUFFIX_POOL)}"
               for _ in range(rng.randrange(6, 14))]
    lines, ip_count = [], 0
    for i in range(rng.randrange(60, 140)):
        client = rng.choice(clients)
        query, is_ip = _random_query(rng, domains)
        rcode = rng.choice(RCODE_POOL)
        ts = f"1700000000.{i}"
        if rng.random() < 0.05:  # a line both scanners count as malformed
            lines.append({"zeek": f"{ts}\t{client}\t-\t{rcode or '-'}", "csv": f"{ts},{client},,{rcode}",
                          "json": "not json"}[fmt])
            continue
        ip_count += is_ip
        if fmt == "zeek":
            lines.append(f"{ts}\t{client}\t{query}\t{rcode or '-'}")
        elif fmt == "csv":
            lines.append(f"{ts},{client},{query},{rcode}")
        else:
            record = {"ts": float(ts), "id.orig_h": client, "query": query}
            if rcode:
                record["rcode_name"] = rcode
            lines.append(json.dumps(record))
    header = {
        "zeek": "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n"
                "#path\tdns\n" + ZEEK_HEADER + "#types\ttime\taddr\tstring\tstring\n",
        "csv": "timestamp,client_ip,query,rcode_name\n",
        "json": "",
    }[fmt]
    path.write_text(header + "\n".join(lines) + "\n", encoding="utf-8")
    return len(lines), ip_count


@pytest.mark.parametrize("phish_input", ["host", "registered_domain"])
@pytest.mark.parametrize("fmt", ["zeek", "json", "csv"])
def test_scan_matches_the_scanner_before_strict_validation_on_valid_logs(
        tmp_path, monkeypatch, fmt, phish_input):
    threshold = 0.6

    def stand_in_score(model, values):
        values = list(values)
        calls.append((model["name"], values))
        return [zlib.crc32(value.encode()) % 1000 / 1000 for value in values]

    monkeypatch.setattr(dns_scan.models, "load_model",
                        lambda name: {"name": name, "thresholds": {"threshold_0p1pct": threshold}})
    monkeypatch.setattr(dns_scan.models, "score", stand_in_score)
    for seed in range(8):
        rng = random.Random(seed)
        log = tmp_path / f"dns_{seed}.{fmt}"
        lines, ip_count = _random_log(rng, fmt, log)
        min_flags = rng.randrange(1, 4)

        calls: list = []
        expected = _reference_scan(log, min_flags, phish_input, stand_in_score, threshold)
        expected_calls, calls = calls, []
        report = dns_scan.scan_log(log, min_flags=min_flags, phish_input=phish_input)

        assert calls == expected_calls  # same values scored, in the same order
        for key, value in expected.items():
            assert report[key] == value, (seed, key)
        assert report["ranked_clients"]  # the comparison covers ranked rows
        assert (report["invalid_names"], report["ip_queries"]) == (0, ip_count)
        assert (report["usable_records"] + report["malformed_lines"]
                + report["invalid_names"] + report["ip_queries"]) == lines
        assert report["warning"] == ""


def test_format_table_cleans_columns_printed_without_a_format_spec():
    report = {"ranked_clients": [{
        "client": "10.0.0.1", "flagged_domains": "3\x1b[2J", "flagged_queries": "4\x07",
        "flagged_share": 0.5, "nxdomain_rate": 0.25,
    }]}
    table = dns_scan.format_table(report)
    assert "\x1b" not in table and "\x07" not in table
