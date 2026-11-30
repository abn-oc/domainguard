"""Streaming readers for Zeek TSV, Zeek JSON lines and simple CSV DNS logs.

Parsers never execute log content and never resolve queried names.

Records are checked strictly, and every rejected data line is counted, so an
unusable log is visible instead of silently producing an empty report:

- The client column must be an IPv4 or IPv6 address. It is replaced by its
  canonical form, so one machine always has one spelling.
- A Zeek file is read with the separator, unset and empty markers its own
  header declares. Without a ``#fields`` header its columns are unknown, so
  every data line is malformed; columns are never guessed.
- A CSV file is recognised by its required column names in any order.
- Blank lines, comment lines (starting with ``#``) and headers are not
  counted. ``lines`` counts every other line; ``malformed`` counts those that
  were rejected.

Query names are checked by ``scan_log`` with ``dns_query_name`` and
``is_ip_literal``, not here, so the parser only rejects lines whose fields
are missing or whose client is not an address.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from pathlib import Path
from typing import IO, Iterator

REQUIRED = ("ts", "id.orig_h", "query")
CSV_REQUIRED = ("timestamp", "client_ip", "query")

# Zeek's defaults when a file does not declare its own markers.
ZEEK_SEPARATOR = "\t"
ZEEK_UNSET = "-"
ZEEK_EMPTY = "(empty)"

MAX_NAME_LENGTH = 253
# Underscores are legal in DNS names (_dmarc, _sip._tcp), so they are allowed.
_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
# An IPv6 zone id names an interface (eth0, en0) or gives its number (3).
_ZONE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_HEX_ESCAPE = re.compile(r"\\x([0-9A-Fa-f]{2})")
_SEPARATOR_LINE = re.compile(r"#separator(?=[ \t]|$)")


def _ip_address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IPv4 or IPv6 address, or return None.

    Brackets are accepted around IPv6 only, as in URLs. A zone id is kept,
    because fe80::1 on two interfaces can be two machines, but only when it
    looks like an interface name or number. An IPv4-mapped IPv6 address
    (::ffff:10.0.0.1) is the IPv4 client seen through a dual-stack socket, so
    it becomes the IPv4 address.
    """
    bracketed = text.startswith("[") and text.endswith("]")
    if bracketed:
        text = text[1:-1]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version == 4:
        return None if bracketed else address
    if address.scope_id is not None and not _ZONE.fullmatch(address.scope_id):
        return None
    return address.ipv4_mapped or address


def canonical_client(value: object) -> str | None:
    """Canonical text of a client address, or None when it is not an address.

    Surrounding whitespace is ignored. IPv6 is written in its compressed
    lowercase form, so 2001:DB8:0::1 and [2001:db8::1] are the same client.
    """
    if not isinstance(value, str):
        return None
    address = _ip_address(value.strip())
    return None if address is None else str(address)


def is_ip_literal(value: object) -> bool:
    """True when a queried name is an IP address rather than a DNS name.

    One trailing dot is ignored, as in ``dns_query_name``.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if text.endswith("."):
        text = text[:-1]
    return _ip_address(text) is not None


def dns_query_name(value: object) -> str | None:
    """Canonical ASCII form of a queried DNS name, or None when it is not one.

    The name is stripped, lowercased and loses one trailing dot. A non-ASCII
    name is IDNA-encoded with Python's built-in codec (IDNA 2003), giving the
    form DNS carries on the wire. Every label must then be 1-63 characters of
    a-z, 0-9, ``_`` or ``-``, and the name at most 253 characters.

    The 253-character limit is also applied before encoding, because Python's
    IDNA encoder slows down sharply on long input and a log line is untrusted.
    Encoding almost never shortens a name; the exception is a name written
    with separate accent characters (e + U+0301), which is rejected if it is
    over the limit as written.

    Call ``is_ip_literal`` first: a dotted IPv4 address also passes this check.
    """
    if not isinstance(value, str):
        return None
    name = value.strip().lower()
    if name.endswith("."):
        name = name[:-1]
    if len(name) > MAX_NAME_LENGTH:
        return None
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
        if len(name) > MAX_NAME_LENGTH:
            return None
    if not all(_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    return name


def _skipped(line: str) -> bool:
    """Blank and comment lines are neither records nor malformed lines."""
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


def _has_timestamp(value: object) -> bool:
    """A timestamp must be a number or non-blank text; its value is not checked.

    Zero counts as present (the old check rejected a JSON ``"ts": 0``), and a
    JSON true, list or object does not.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return True
    return isinstance(value, str) and value.strip() != ""


def _csv_header(line: str) -> tuple[dict[str, int], int] | None:
    """Column positions and width when a line is a CSV header with the required
    names, compared without case or surrounding spaces; otherwise None.

    If a name repeats, its first column is used.
    """
    try:
        names = next(csv.reader([line]))
    except (csv.Error, StopIteration):
        return None
    positions: dict[str, int] = {}
    for position, name in enumerate(names):
        positions.setdefault(name.strip().lower(), position)
    if not all(name in positions for name in CSV_REQUIRED):
        return None
    return positions, len(names)


def _zeek_separator(line: str) -> str | None:
    """Separator declared by a ``#separator`` line, or None if unusable.

    Zeek writes it after a space as a hex escape (``#separator \\x09``); a
    literal character (``#separator ,``) is accepted too. It must be exactly
    one character.
    """
    rest = line[len("#separator"):]
    if not rest or rest[0] not in " \t":
        return None
    separator = _HEX_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), rest[1:])
    return separator if len(separator) == 1 else None


class LogParser:
    """Streaming parser with line and malformed-line counters."""

    def __init__(self, path: str | Path, fmt: str = "auto"):
        self.path = Path(path)
        self.malformed = 0
        self.lines = 0
        self.format = fmt if fmt != "auto" else self._detect()

    def _open(self, **kwargs) -> IO[str]:
        # utf-8-sig drops a byte-order mark, which would otherwise hide the
        # first column name or the opening brace of a JSON line.
        return self.path.open(encoding="utf-8-sig", errors="replace", **kwargs)

    def _detect(self) -> str:
        with self._open() as handle:
            for line in handle:
                if _skipped(line):
                    continue
                stripped = line.strip()
                if stripped.startswith("{"):
                    return "json"
                if _csv_header(stripped) is not None:
                    return "csv"
                return "zeek"
        return "zeek"

    def records(self) -> Iterator[dict]:
        if self.format == "json":
            yield from self._json_records()
        elif self.format == "csv":
            yield from self._csv_records()
        elif self.format == "zeek":
            yield from self._zeek_records()
        else:
            raise ValueError(f"unknown log format: {self.format}")

    def _bad(self) -> None:
        self.lines += 1
        self.malformed += 1

    def _valid(self, record: dict) -> bool:
        """Count one data line and say whether the record can be used.

        The timestamp and query must be present (the query as text) and the
        client must be an address; the client is replaced by its canonical
        form.
        """
        client = canonical_client(record.get("id.orig_h"))
        query = record.get("query")
        if (client is None or not _has_timestamp(record.get("ts"))
                or not isinstance(query, str) or not query.strip()):
            self._bad()
            return False
        self.lines += 1
        record["id.orig_h"] = client
        return True

    def _json_records(self) -> Iterator[dict]:
        with self._open() as handle:
            for line in handle:
                if _skipped(line):
                    continue
                try:
                    record = json.loads(line)
                except (ValueError, RecursionError):  # deep nesting raises RecursionError
                    self._bad()
                    continue
                if not isinstance(record, dict):
                    self._bad()
                    continue
                if self._valid(record):
                    yield record

    def _csv_records(self) -> Iterator[dict]:
        with self._open(newline="") as handle:
            lines = (line for line in handle if not _skipped(line))
            first = next(lines, None)
            if first is None:
                return
            header = _csv_header(first)
            if header is None:
                # Without the required names the columns are unknown, so every
                # line, the first one included, is malformed.
                self._bad()
                for _line in lines:
                    self._bad()
                return
            positions, width = header
            rcode = positions.get("rcode_name")
            for line in lines:
                # One physical line is one record: a stray quote cannot merge
                # the lines after it into one row and hide them from the count.
                try:
                    row = next(csv.reader([line]))
                except (csv.Error, StopIteration):
                    self._bad()
                    continue
                if len(row) != width:
                    self._bad()
                    continue
                record = {
                    "ts": row[positions["timestamp"]],
                    "id.orig_h": row[positions["client_ip"]],
                    "query": row[positions["query"]],
                    "rcode_name": row[rcode] if rcode is not None else "",
                }
                if self._valid(record):
                    yield record

    def _zeek_records(self) -> Iterator[dict]:
        separator: str | None = ZEEK_SEPARATOR
        unset, empty = ZEEK_UNSET, ZEEK_EMPTY
        fields: list[str] | None = None
        with self._open() as handle:
            for line in handle:
                line = line.rstrip("\r\n")
                if _SEPARATOR_LINE.match(line):
                    # An unusable separator makes the following columns
                    # unreadable until the next valid header.
                    separator = _zeek_separator(line)
                    if separator is None:
                        fields = None
                    continue
                if line.startswith("#"):
                    if separator is not None:
                        key, *values = line.split(separator)
                        if key == "#fields":
                            fields = values
                        elif key == "#unset_field" and values:
                            unset = values[0]
                        elif key == "#empty_field" and values:
                            empty = values[0]
                    continue
                if _skipped(line):
                    continue
                if separator is None or fields is None:
                    self._bad()
                    continue
                parts = line.split(separator)
                if len(parts) != len(fields):
                    self._bad()
                    continue
                record = dict(zip(fields, ("" if value in (unset, empty) else value
                                           for value in parts)))
                if self._valid(record):
                    yield record
