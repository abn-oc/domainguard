"""URL rewrite transforms for string-only evasion tests.

Every transform edits characters in an already-known URL string. No network
request, DNS lookup or live infrastructure is involved.

The transforms come in two groups:

- ``INVARIANCE_KINDS`` write the same host another way. A browser reaches the
  same site, so a host-only model should give the same score. Any change in
  detection is a defect of the model or of ``normalize()``, not an evasion.

  - ``case``: upper-case the host.
  - ``percent``: write the first letter of the registrable label as ``%XX``.
  - ``trailing_dot``: add a dot after the host (the fully qualified form).
  - ``unicode_form``: decode ``xn--`` labels to Unicode; others unchanged.
  - ``path_add``: append ``/index.html`` to the path.

- ``ATTACK_KINDS`` are edits an attacker could make while keeping the lure.
  A drop in detection is an evasion.

  - ``drop_subdomain``: remove every label before the registrable label.
  - ``subdomain_add``: put ``login.`` in front of the host.
  - ``keyword_swap``: replace keywords with neutral words (``KEYWORD_SWAPS``).
  - ``hyphen``: insert a hyphen in the middle of the registrable label.
  - ``sld_digit_sub``: one digit look-alike in that label (``DIGIT_SUBS``).
  - ``unicode_confusable``: one Cyrillic look-alike in it (``CONFUSABLES``).
  - ``tld_swap``: replace the suffix by ``com``, or by ``net`` if it is ``com``.

Rules every transform follows:

- The registrable label (``sld_label``) and the suffix are located with
  ``normalize()``. Only ``tld_swap`` edits the suffix. Label edits touch the
  registrable label, never an earlier copy of it in a subdomain.
- Everything outside the host (leading and trailing whitespace, scheme,
  userinfo, port, path, query and fragment) is copied byte for byte. The host
  keeps the case it was written in, apart from the edit itself.
- Host transforms need a domain name with a registrable label and a suffix. IP
  literals, single labels such as ``localhost``, bare suffixes and hosts that
  cannot be located exactly are returned unchanged. ``path_add`` needs only a
  host.
- ``case`` upper-cases ASCII letters only. DNS ignores case for ASCII letters
  alone (RFC 4343), and ``'ß'.upper()`` is ``'SS'``, a different name.
- Labels in IDNA form (``xn--``) are not given letter edits (``keyword_swap``,
  ``hyphen``, ``sld_digit_sub``, ``unicode_confusable``), because changing the
  ASCII form would corrupt the encoding. ``percent`` may encode their first
  letter: browsers decode it before IDNA processing, so the name is the same.
- "The first" letter means the leftmost letter of the label that the table
  has a substitute for, in either case.
- ``applicable(url, kind)`` is true exactly when ``rewrite`` changes the
  string, so paired rates can be reported over the rows a transform touched.

The three tables below are chosen by hand. Small fixed tables make every
rewrite reproducible and easy to audit, and each entry is a substitution a
person can recognise, not one drawn at random.

``KEYWORD_SWAPS`` maps each ``config.KEYWORDS`` token to a neutral English
word: login→home, secure→safe, account→member, verify→check, update→change,
bank→money, signin→join, pay→send. Each word contains no keyword and cannot
join the letters next to it to form one, so a single pass removes every
keyword it touches. Three words considered first failed that check:
'portal' + 'ogin' contains 'login', 'secu' + 'renew' contains 'secure' and
'secur' + 'enter' contains 'secure'. Two kinds of keyword are left alone:

- one in the suffix (the ``.bank`` TLD), because only ``tld_swap`` edits it;
- one inside a brand token from ``brands.json`` ('pay' in 'paypal', 'bank' in
  'citibank'), because removing it would also remove the lure. The keyword
  features still see these, so ``keyword_swap`` cannot clear them.

``DIGIT_SUBS`` holds the digit look-alikes common in phishing names
(``paypa1``, ``micr0soft``): o→0, l→1, e→3, a→4, s→5, i→1. Only the leftmost
letter with a substitute is replaced, so ``paypal`` becomes ``p4ypal``. One
fixed rule keeps the edit predictable; it does not pick the most convincing
letter.

``CONFUSABLES`` maps Latin a, e, o, p and c to the Cyrillic letters that look
the same in common fonts (U+0430, U+0435, U+043E, U+0440, U+0441; capitals
map to the Cyrillic capitals). Unicode's confusables list has thousands of
entries, many of which look different in practice; these five are the
standard homograph examples. The result is returned as Unicode text, not as
an ``xn--`` label, the way the name looks in a link or an address bar.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..config import KEYWORDS
from ..features import _brands
from ..normalize import normalize

INVARIANCE_KINDS = ("case", "percent", "trailing_dot", "unicode_form", "path_add")
ATTACK_KINDS = (
    "drop_subdomain", "subdomain_add", "keyword_swap", "hyphen",
    "sld_digit_sub", "unicode_confusable", "tld_swap",
)
KINDS = INVARIANCE_KINDS + ATTACK_KINDS

KEYWORD_SWAPS = {
    "login": "home",
    "secure": "safe",
    "account": "member",
    "verify": "check",
    "update": "change",
    "bank": "money",
    "signin": "join",
    "pay": "send",
}
DIGIT_SUBS = {"o": "0", "l": "1", "e": "3", "a": "4", "s": "5", "i": "1"}
# Escapes, because the Cyrillic letters cannot be told apart from Latin on screen.
CONFUSABLES = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441"}

ADDED_SUBDOMAIN = "login"
ADDED_PATH = "/index.html"

# The rule normalize() uses to decide whether the text already has a scheme.
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
# No keyword is a prefix of another, so the order of alternatives is free.
_KEYWORD = re.compile("|".join(re.escape(token) for token in KEYWORDS))


@dataclass(frozen=True)
class _Host:
    """A URL cut around its host so everything else can be copied unchanged."""

    head: str                 # whitespace, scheme, '//', userinfo and '@'
    labels: tuple[str, ...]   # host labels as written, trailing dots removed
    dots: str                 # trailing dots, kept after any edit
    tail: str                 # port, path, query, fragment and whitespace
    sld: int                  # index of the registrable label in labels

    @property
    def text(self) -> str:
        return ".".join(self.labels) + self.dots

    def with_labels(self, labels: Iterable[str]) -> str:
        return ".".join(labels) + self.dots

    def with_sld(self, label: str) -> str:
        labels = list(self.labels)
        labels[self.sld] = label
        return self.with_labels(labels)


def _authority_span(text: str) -> tuple[int, int]:
    """Start and end of the part between the scheme and the path.

    Mirrors urlsplit: the authority ends at the first '/', '?' or '#'. A text
    without a scheme starts with its authority, as in normalize().
    """
    match = _SCHEME.match(text)
    start = match.end() if match else 0
    ends = [i for i in (text.find(ch, start) for ch in "/?#") if i >= 0]
    return start, min(ends, default=len(text))


def _cut(url: str) -> _Host | None:
    """Locate the host labels, registrable label and suffix, or return None."""
    norm = normalize(url)
    if not norm.host or norm.is_ip_host:
        return None
    text = url.strip()
    lead = url[: len(url) - len(url.lstrip())]
    trail = url[len(url.rstrip()):]

    start, end = _authority_span(text)
    host_start = start + text[start:end].rfind("@") + 1  # after any userinfo
    written = text[host_start:end].split(":", 1)[0]       # before any port
    stripped = written.strip()
    core = stripped.rstrip(".")
    # The written host must normalise, on its own, to the host normalize()
    # found; that also covers Unicode hosts, which normalize() IDNA-encodes.
    # Percent escapes are refused: an edit could split one.
    if not core or "%" in core or normalize(core).host != norm.host:
        return None
    core_start = host_start + len(written) - len(written.lstrip())
    dots = stripped[len(core):]

    labels = tuple(core.split("."))
    encoded = norm.host.split(".")  # the same labels as normalize() reports them
    if len(labels) != len(encoded):
        return None
    # An unrecognised suffix is the last label, as in normalize().
    suffix_size = norm.tld.count(".") + 1 if norm.tld else 1
    sld = len(labels) - suffix_size - 1
    if sld < 0 or not labels[sld] or encoded[sld] != norm.sld_label:
        return None
    if norm.tld and ".".join(encoded[sld + 1:]) != norm.tld:
        return None
    return _Host(
        head=lead + text[:core_start],
        labels=labels,
        dots=dots,
        tail=text[core_start + len(stripped):] + trail,
        sld=sld,
    )


def _is_idna(label: str) -> bool:
    return label.lower().startswith("xn--")


def _substitute_first(label: str, table: dict[str, str]) -> str:
    """Replace the leftmost letter that has a look-alike in the table."""
    if _is_idna(label):
        return label
    for index, ch in enumerate(label):
        swap = table.get(ch.lower()) if ch.isascii() else None
        if swap is not None:
            swap = swap.upper() if ch.isupper() else swap
            return label[:index] + swap + label[index + 1:]
    return label


def _brand_spans(text: str) -> list[tuple[int, int]]:
    """Every place a brands.json token (the same list the features use) occurs."""
    spans = []
    for token in _brands():
        index = text.find(token)
        while index >= 0:
            spans.append((index, index + len(token)))
            index = text.find(token, index + 1)
    return spans


def _swap_keywords(label: str) -> str:
    """Replace every keyword in one label, except inside a brand token."""
    if _is_idna(label):
        return label
    lower = label.lower()
    brands = _brand_spans(lower)
    pieces, last = [], 0
    for match in _KEYWORD.finditer(lower):
        if any(start <= match.start() and match.end() <= end for start, end in brands):
            continue
        pieces += [label[last:match.start()], KEYWORD_SWAPS[match.group()]]
        last = match.end()
    return "".join(pieces) + label[last:]


def _label_to_unicode(label: str) -> str:
    """Decode one IDNA label, best effort like normalize(); others unchanged."""
    if not _is_idna(label):
        return label
    try:
        return label.lower().encode("ascii").decode("idna")
    except (UnicodeError, LookupError):
        return label


def _case(host: _Host) -> str:
    return "".join(ch.upper() if ch.isascii() else ch for ch in host.text)


def _percent(host: _Host) -> str:
    # The first ASCII letter, written as %XX with upper-case hex digits.
    label = host.labels[host.sld]
    index = next((i for i, ch in enumerate(label) if ch.isascii() and ch.isalpha()), None)
    if index is None:
        return host.text
    return host.with_sld(label[:index] + f"%{ord(label[index]):02X}" + label[index + 1:])


def _trailing_dot(host: _Host) -> str:
    return host.text if host.dots else host.text + "."


def _unicode_form(host: _Host) -> str:
    return host.with_labels(_label_to_unicode(label) for label in host.labels)


def _drop_subdomain(host: _Host) -> str:
    return host.with_labels(host.labels[host.sld:])


def _subdomain_add(host: _Host) -> str:
    return host.with_labels((ADDED_SUBDOMAIN,) + host.labels)


def _keyword_swap(host: _Host) -> str:
    # Subdomain labels and the registrable label; never the suffix.
    edited = [_swap_keywords(label) for label in host.labels[:host.sld + 1]]
    return host.with_labels(edited + list(host.labels[host.sld + 1:]))


def _hyphen(host: _Host) -> str:
    label = host.labels[host.sld]
    if len(label) < 2 or _is_idna(label):
        return host.text
    middle = len(label) // 2
    # Positions 3-4 holding "--" are reserved for xn-- style labels (RFC 5891),
    # so registries refuse them; try the neighbouring positions instead.
    for index in (middle, middle + 1, middle - 1):
        if 0 < index < len(label):
            edited = label[:index] + "-" + label[index:]
            if edited[2:4] != "--":
                return host.with_sld(edited)
    return host.text


def _sld_digit_sub(host: _Host) -> str:
    return host.with_sld(_substitute_first(host.labels[host.sld], DIGIT_SUBS))


def _unicode_confusable(host: _Host) -> str:
    return host.with_sld(_substitute_first(host.labels[host.sld], CONFUSABLES))


def _tld_swap(host: _Host) -> str:
    suffix = ".".join(host.labels[host.sld + 1:]).lower()
    new = "net" if suffix == "com" else "com"
    return host.with_labels(host.labels[:host.sld + 1] + (new,))


_HOST_TRANSFORMS = {
    "case": _case,
    "percent": _percent,
    "trailing_dot": _trailing_dot,
    "unicode_form": _unicode_form,
    "drop_subdomain": _drop_subdomain,
    "subdomain_add": _subdomain_add,
    "keyword_swap": _keyword_swap,
    "hyphen": _hyphen,
    "sld_digit_sub": _sld_digit_sub,
    "unicode_confusable": _unicode_confusable,
    "tld_swap": _tld_swap,
}


def _path_add(url: str) -> str:
    """Append /index.html to the path; the query and fragment stay after it."""
    if not normalize(url).host:
        return url
    text = url.strip()
    lead = url[: len(url) - len(url.lstrip())]
    trail = url[len(url.rstrip()):]
    _, path_start = _authority_span(text)
    ends = [i for i in (text.find(ch, path_start) for ch in "?#") if i >= 0]
    path_end = min(ends, default=len(text))
    path = text[path_start:path_end].rstrip("/") + ADDED_PATH
    return lead + text[:path_start] + path + text[path_end:] + trail


def rewrite(url: str, kind: str) -> str:
    """Return the URL after one fixed transform, or unchanged if it does not apply.

    Raises ValueError for a kind that is not in KINDS.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown rewrite kind: {kind}")
    if kind == "path_add":
        return _path_add(url)
    host = _cut(url)
    if host is None:
        return url
    new = _HOST_TRANSFORMS[kind](host)
    if new == host.text:
        return url
    result = host.head + new + host.tail
    # An attack must leave a name that could exist: an edit that makes the
    # host invalid (a label over 63 characters once IDNA-encoded) does not apply.
    if kind in ATTACK_KINDS and not normalize(result).registered_domain:
        return url
    return result


def applicable(url: str, kind: str) -> bool:
    """Whether rewrite(url, kind) changes the URL.

    Defined from rewrite itself so the two can never disagree. Raises
    ValueError for an unknown kind, like rewrite.
    """
    return rewrite(url, kind) != url
