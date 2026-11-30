"""One canonical parser for every string DomainGuard scores.

No function in this module makes a network request. tldextract is configured
with a bundled suffix snapshot and an empty URL list so it stays offline, and
the idna package works from tables shipped inside it.

normalize() reads a URL the way a browser does (the WHATWG URL standard) before
anything is scored, so a string a browser would send to one host is never
scored as another:

- leading and trailing control characters and spaces are dropped, and tabs and
  newlines are removed anywhere;
- after http, https, ws, wss and ftp any mix of '/' and '\\' is accepted, and
  '\\' counts as '/', so it also ends the host;
- the host is percent-decoded, checked for characters no host may contain,
  converted to punycode when it has non-ASCII characters, and numeric IPv4
  forms such as ``0x7f.1`` are rewritten as dotted quads;
- a host a browser would reject, or one that breaks the DNS length limits,
  gets an ``invalid_reason`` and no registered domain, so no caller scores it.

Ordinary URLs and domains that need none of this give the same result as the
parser this replaced; ``tests/test_canonical.py`` checks that against a frozen
copy of it.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote

import idna
import tldextract

# No runtime suffix fetch and no on-disk cache: uses the bundled snapshot.
EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Longest input that is parsed at all. Real URLs are far shorter; the cap stops
# one hostile log line from costing unbounded work.
MAX_INPUT_CHARS = 8192
# DNS limits, checked on the ASCII (punycode) form of a host name.
MAX_HOST_CHARS = 253
MAX_LABEL_CHARS = 63

_PUNYCODE_LABEL = re.compile(r"(?:^|\.)xn--", re.IGNORECASE)
_PORT = re.compile(r":(\d+)$")
# The URL standard's "special" schemes (file aside): slashes and backslashes
# after the colon are interchangeable, and any number of them, even none, is
# accepted. Matching is anchored at the start of the text.
_SPECIAL_SCHEME = re.compile(r"(?:https?|wss?|ftp):[/\\]*", re.IGNORECASE)
_OTHER_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_SPECIAL_AUTHORITY_END = re.compile(r"[/\\?#]")
_OTHER_AUTHORITY_END = re.compile(r"[/?#]")
_BARE_IPV6_SHAPE = re.compile(r"[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*")
_C0_OR_SPACE = "".join(chr(code) for code in range(0x21))
_DROP_TAB_NEWLINE = str.maketrans("", "", "\t\n\r")
# WHATWG forbidden host code points, plus '%': after percent-decoding a '%'
# is left only by a malformed escape or an encoded '%25'.
_FORBIDDEN_HOST_CHARS = frozenset(" #%/:<>?@[\\]^|")


@dataclass(frozen=True)
class Normalized:
    raw: str
    host: str = ""                 # lowercase ASCII host (as typed when invalid)
    host_unicode: str = ""         # punycode-decoded host, if different
    registered_domain: str = ""    # e.g. example.co.uk
    sld_label: str = ""            # e.g. example
    subdomain: str = ""            # leading www. removed for features
    tld: str = ""                  # public suffix, e.g. co.uk
    path: str = ""
    query: str = ""
    is_ip_host: bool = False
    has_userinfo: bool = False
    has_punycode: bool = False
    has_port: bool = False
    invalid_reason: str = ""       # why the input must not be scored, if set


def _clean(text: str) -> str:
    """Strip the edges and drop tabs and newlines, as WHATWG URL parsing does.

    The edges lose C0 control characters and spaces (the standard) and also any
    other Unicode whitespace such as a pasted no-break space (what str.strip()
    did before, and what address bars do).
    """
    while True:
        stripped = text.strip(_C0_OR_SPACE).strip()
        if stripped == text:
            break
        text = stripped
    return text.translate(_DROP_TAB_NEWLINE)


def _split(text: str) -> tuple[str, str, str]:
    """Split a cleaned URL into (authority, path, query); the fragment is dropped.

    Input without a scheme is read as http. For special schemes '\\' ends the
    authority like '/', so ``http://evil.com\\@paypal.com/`` has the host
    evil.com, and every '\\' in the path becomes '/'. The query is kept as
    typed. Other schemes need '://' and keep their backslashes.

    A whole input that is a bare IPv6 address (``2001:db8::1``) is read as
    ``[2001:db8::1]``. Callers score ``Normalized.host``, which holds IPv6
    addresses without brackets, by passing it back through normalize(); this
    keeps that second pass on the same host.
    """
    if _BARE_IPV6_SHAPE.fullmatch(text) and _ipv6_host(f"[{text}]")[0]:
        return f"[{text}]", "", ""
    if not _SPECIAL_SCHEME.match(text) and not _OTHER_SCHEME.match(text):
        # A relative path such as '/login' names no host; the special-scheme
        # rule below would otherwise swallow its slash and read 'login' as one.
        if text.startswith(("/", "\\")):
            return "", "", ""
        text = "http://" + text
    special = _SPECIAL_SCHEME.match(text)
    if special:
        rest, authority_end = text[special.end():], _SPECIAL_AUTHORITY_END
    else:
        rest, authority_end = text[_OTHER_SCHEME.match(text).end():], _OTHER_AUTHORITY_END
    end = authority_end.search(rest)
    cut = end.start() if end else len(rest)
    authority, rest = rest[:cut], rest[cut:]
    path, _, query = rest.partition("#")[0].partition("?")
    if special:
        path = path.replace("\\", "/")
    return authority, path, query


def _has_forbidden(host: str) -> bool:
    """True when the host holds a forbidden host code point or a control character."""
    return any(
        char in _FORBIDDEN_HOST_CHARS or ord(char) < 0x20 or 0x7F <= ord(char) <= 0x9F
        for char in host
    )


def _idna_encode(host: str) -> str:
    """Punycode a host that has non-ASCII characters; raises if IDNA rejects it.

    The whole host first gets UTS 46 mapping (lowercase, compatibility forms,
    so full-width letters and the ideographic full stop become ASCII). Each
    label that is still non-ASCII is then encoded with the idna package
    (uts46=True, transitional=False). ASCII labels are left alone, so a label
    such as ``_dmarc`` is treated as it is in an ASCII-only host.
    """
    mapped = idna.uts46_remap(host, std3_rules=False, transitional=False)
    return ".".join(
        label if label.isascii()
        else idna.encode(label, uts46=True, transitional=False).decode("ascii")
        for label in mapped.split(".")
    )


def _canonical_host(typed: str) -> tuple[str, str]:
    """Return (ASCII host, invalid reason) for a host written without brackets.

    Order follows the URL standard: percent-decode, reject forbidden
    characters, IDNA-encode, reject forbidden characters again (UTS 46 can map
    a full-width solidus to '/'), then apply the DNS length limits. Trailing
    dots are dropped, as before. An empty first label (``.example.com``) is
    kept as before; an empty label anywhere else (``a..b``) is invalid.
    """
    host = unquote(typed, errors="replace") if "%" in typed else typed
    if _has_forbidden(host):
        return "", "forbidden character in host"
    if not host.isascii():
        try:
            host = _idna_encode(host)
        except Exception:  # defensive: idna raises several error types
            return "", "IDNA encoding failed"
        if _has_forbidden(host):
            return "", "forbidden character in host"
    host = host.lower().rstrip(".")
    labels = host.split(".")
    if len(host) > MAX_HOST_CHARS:
        return "", f"host longer than {MAX_HOST_CHARS} characters"
    if any(len(label) > MAX_LABEL_CHARS for label in labels):
        return "", f"label longer than {MAX_LABEL_CHARS} characters"
    if "" in labels[1:]:
        return "", "empty label in host"
    return host, ""


def _ipv6_host(bracketed: str) -> tuple[str, str]:
    """Return (address, invalid reason) for a host written as ``[...]``.

    The address keeps its typed form, lowercased, as before. Anything that is
    not an IPv6 address (an IPv4 address, a zone ID, text after ']' other than
    a port) is invalid, as in the URL standard.
    """
    inner, closed, after = bracketed[1:].partition("]")
    if not closed or (after and not after.startswith(":")) or "%" in inner:
        return "", "invalid IPv6 address"
    try:
        ipaddress.IPv6Address(inner)
    except ValueError:
        return "", "invalid IPv6 address"
    return inner.lower(), ""


def _ipv4_number(part: str) -> int | None:
    """One WHATWG IPv4 part: 0x/0X means hex, a leading 0 means octal."""
    if not part:
        return None
    radix, digits = 10, "0123456789"
    if part[:2] in ("0x", "0X"):
        radix, digits, part = 16, "0123456789abcdefABCDEF", part[2:]
    elif len(part) > 1 and part[0] == "0":
        radix, digits, part = 8, "01234567", part[1:]
    if not part:
        return 0
    # Labels are already capped at 63 characters, so no length limit is needed.
    if any(char not in digits for char in part):
        return None
    return int(part, radix)


def _parse_ipv4(host: str) -> str | None:
    """Dotted form of a WHATWG numeric IPv4 host, or None when it is not one.

    Accepts one to four parts: decimal (2130706433), hex (0x7f.0.0.1), octal
    (0177.0.0.1) and short forms (127.1, where the last part fills the
    remaining bytes). A host that ends in a number but does not parse, such as
    1.2.3.256, is left to be read as a domain name, as before.
    """
    parts = host.split(".")
    if len(parts) > 4:
        return None
    numbers = [_ipv4_number(part) for part in parts]
    if any(number is None for number in numbers):
        return None
    if any(number > 255 for number in numbers[:-1]):
        return None
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    address = numbers[-1] + sum(n * 256 ** (3 - i) for i, n in enumerate(numbers[:-1]))
    return str(ipaddress.IPv4Address(address))


def _decode_punycode(host: str) -> str:
    """Best-effort IDNA decoding; never raises.

    The idna package (IDNA 2008) is tried first so that labels such as
    ``xn--fa-hia`` (faß) decode; Python's IDNA 2003 codec is the fallback for
    older labels that IDNA 2008 rejects. A label neither can decode is kept.
    """
    parts = []
    for label in host.split("."):
        if label.lower().startswith("xn--"):
            try:
                parts.append(idna.decode(label))
                continue
            except Exception:  # defensive: idna raises several error types
                pass
            try:
                parts.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, LookupError):
                pass
        parts.append(label)
    return ".".join(parts)


def normalize(raw: str) -> Normalized:
    """Parse a URL or bare domain into the shared Normalized record.

    Malformed input never raises: callers receive mostly-empty fields and can
    skip the row. When ``invalid_reason`` is set the host is one a browser
    would refuse, or the input is longer than MAX_INPUT_CHARS and was not
    parsed at all. ``host`` and ``host_unicode`` then hold the host as typed
    (lowercased), for display only, or nothing for over-long input; and
    ``registered_domain``, ``sld_label``, ``subdomain`` and ``tld`` are empty
    so the row is not scored.

    Defanged text (``hxxp``, ``[.]``) is not undone here: a log line is scored
    as written. Callers that take analyst input apply refang() first.
    """
    if raw is None:
        return Normalized(raw="")
    text = str(raw)
    if len(text) > MAX_INPUT_CHARS:
        return Normalized(raw=_clean(text[:MAX_INPUT_CHARS]),
                          invalid_reason=f"input longer than {MAX_INPUT_CHARS} characters")
    text = _clean(text)
    if not text:
        return Normalized(raw="")

    authority, path, query = _split(text)
    has_userinfo = "@" in authority
    hostport = authority.rpartition("@")[2]
    has_port = bool(_PORT.search(hostport))

    is_ip = False
    if hostport.startswith("["):
        typed = hostport.partition("]")[0] + "]" if "]" in hostport else hostport
        host, reason = _ipv6_host(hostport)
        is_ip = not reason
    else:
        typed = hostport.partition(":")[0]
        host, reason = _canonical_host(typed)
        dotted = _parse_ipv4(host) if host and not reason else None
        if dotted:
            host, is_ip = dotted, True

    if reason:
        shown = typed.lower().rstrip(".")
        return Normalized(
            raw=text, host=shown, host_unicode=shown, path=path, query=query,
            has_userinfo=has_userinfo, has_punycode=bool(_PUNYCODE_LABEL.search(shown)),
            has_port=has_port, invalid_reason=reason,
        )

    has_punycode = bool(_PUNYCODE_LABEL.search(host))
    host_unicode = _decode_punycode(host) if has_punycode else host

    registered_domain = sld_label = subdomain = tld = ""
    if host and not is_ip:
        try:
            ext = EXTRACTOR(host)
            sld_label = ext.domain or ""
            tld = ext.suffix or ""
            if sld_label and tld:
                registered_domain = f"{sld_label}.{tld}"
                subdomain = ext.subdomain or ""
            elif not tld and "." in host and host.split(".")[-2]:
                # Unrecognised suffix (.example, .local, ...): apply the Public
                # Suffix List default rule and treat the last label as the
                # suffix. ``tld`` stays empty to mark it as unrecognised.
                labels = host.split(".")
                sld_label = labels[-2]
                registered_domain = ".".join(labels[-2:])
                subdomain = ".".join(labels[:-2])
            else:
                # Single label or bare public suffix: use the whole host.
                registered_domain = host
                sld_label = sld_label or host.split(".")[0]
        except Exception:  # defensive: tldextract must never break scoring
            registered_domain = host
            sld_label = host.split(".")[0]

    if subdomain.lower().startswith("www."):
        subdomain = subdomain[4:]
    elif subdomain.lower() == "www":
        subdomain = ""

    return Normalized(
        raw=text,
        host=host,
        host_unicode=host_unicode,
        registered_domain=registered_domain,
        sld_label=sld_label,
        subdomain=subdomain,
        tld=tld,
        path=path,
        query=query,
        is_ip_host=is_ip,
        has_userinfo=has_userinfo,
        has_punycode=has_punycode,
        has_port=has_port,
    )


_REFANG_SCHEME = re.compile(r"\bhxxp(s?)\b", re.IGNORECASE)
_REFANG_DOT = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE)


def refang(text: str) -> str:
    """Undo common analyst defanging in a pasted indicator.

    hxxp and hxxps (any case) become http and https; ``[.]``, ``(.)``, ``{.}``,
    ``[dot]`` and ``(dot)`` (any case) become '.'; ``[://]`` becomes '://' and
    ``[:]`` becomes ':'. Call it only where a person types or pastes an
    indicator (a CLI argument, a web form). normalize() never calls it, because
    a log line that literally contains ``[.]`` must be scored as written.
    """
    text = "" if text is None else str(text)
    text = _REFANG_SCHEME.sub(lambda match: "https" if match.group(1) else "http", text)
    text = _REFANG_DOT.sub(".", text)
    return text.replace("[://]", "://").replace("[:]", ":")


def defang(raw: str) -> str:
    """Display-only defanging; never used for scoring."""
    text = str(raw).strip()
    text = re.sub(r"(?i)^http", "hxxp", text)
    return text.replace(".", "[.]")


def for_dga(name: str) -> str:
    """DGA model input: second-level label only, never a TLD."""
    norm = normalize(name)
    return norm.sld_label
