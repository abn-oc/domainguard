"""Browser-style URL canonicalisation in normalize(), and refang().

Each block below covers one rule of the canonicalisation change. The
differential test compares the new parser with a frozen copy of the one it
replaced, so ordinary URLs and domains are proven to give the same record.
"""

from __future__ import annotations

import ipaddress
import random
import re
from dataclasses import replace
from urllib.parse import quote, urlsplit

import numpy as np
import pytest

from domainguard.features import PHISH_FEATURES, PHISH_HOST_GROUPS, FeatureExtractor
from domainguard.ngram import CharTrigram
from domainguard.normalize import (EXTRACTOR, MAX_INPUT_CHARS, Normalized, defang,
                                   normalize, refang)

SCORING_FIELDS = ("registered_domain", "sld_label", "subdomain", "tld")


def _assert_unscored(norm: Normalized) -> None:
    assert norm.invalid_reason
    assert all(getattr(norm, name) == "" for name in SCORING_FIELDS)
    assert norm.is_ip_host is False


def _same_except_raw(a: Normalized, b: Normalized) -> bool:
    return replace(a, raw="") == replace(b, raw="")


# --- Frozen copy of the parser before canonicalisation (commit 4aabd41). ---
# Kept verbatim apart from names so the differential test does not depend on
# git history. It builds the current Normalized, whose extra field
# ``invalid_reason`` defaults to "".

_LEGACY_PUNYCODE_LABEL = re.compile(r"(?:^|\.)xn--", re.IGNORECASE)
_LEGACY_PORT = re.compile(r":(\d+)$")


def _legacy_decode_punycode(host: str) -> str:
    parts = []
    for label in host.split("."):
        if label.lower().startswith("xn--"):
            try:
                parts.append(label.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, LookupError):
                pass
        parts.append(label)
    return ".".join(parts)


def _legacy_is_ip(host: str) -> bool:
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _legacy_normalize(raw: str) -> Normalized:
    if raw is None:
        return Normalized(raw="")
    text = str(raw).strip()
    if not text:
        return Normalized(raw="")

    candidate = text if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text) else "http://" + text
    try:
        split = urlsplit(candidate)
        netloc = split.netloc
        has_userinfo = "@" in netloc
        has_port = bool(_LEGACY_PORT.search(netloc.rsplit("@", 1)[-1]))
        host = (split.hostname or "").strip().rstrip(".").lower()
        path = split.path or ""
        query = split.query or ""
    except (ValueError, UnicodeError):
        return Normalized(raw=text)

    has_punycode = bool(_LEGACY_PUNYCODE_LABEL.search(host))
    host_unicode = _legacy_decode_punycode(host) if has_punycode else host
    is_ip = _legacy_is_ip(host)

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
                labels = host.split(".")
                sld_label = labels[-2]
                registered_domain = ".".join(labels[-2:])
                subdomain = ".".join(labels[:-2])
            else:
                registered_domain = host
                sld_label = sld_label or host.split(".")[0]
        except Exception:
            registered_domain = host
            sld_label = host.split(".")[0]

    if subdomain.lower().startswith("www."):
        subdomain = subdomain[4:]
    elif subdomain.lower() == "www":
        subdomain = ""

    return Normalized(
        raw=text, host=host, host_unicode=host_unicode,
        registered_domain=registered_domain, sld_label=sld_label,
        subdomain=subdomain, tld=tld, path=path, query=query, is_ip_host=is_ip,
        has_userinfo=has_userinfo, has_punycode=has_punycode, has_port=has_port,
    )


# --- Rule 8: ordinary inputs do not change. ---

ORDINARY = [
    "example.com",
    "www.example.com",
    "EXAMPLE.COM",
    "WWW.EXAMPLE.CO.UK",
    "Example.Com/Path",
    "http://example.com",
    "http://example.com/",
    "https://example.com/login",
    "https://www.example.com/a/b/c.html",
    "HTTP://EXAMPLE.COM/Path?X=1",
    "https://example.com/search?q=phishing&lang=en",
    "https://example.com/a?b=1#frag",
    "https://example.com#top",
    "https://example.com/path;params?x=1",
    "https://example.com/very/deep/path/to/resource.htm",
    "http://www.example.com/index.html",
    "http://example.com/path with spaces",
    "http://example.com/%7Euser/index.php",
    "http://example.com/a%20b?c=%2F",
    "https://example.com/?redirect=http://evil.example",
    "https://example.com/a@b",
    "example.com/été",
    "http://example.com:8080/",
    "https://example.com:443/secure",
    "https://example.com:8080",
    "example.com:8443/login",
    "localhost",
    "localhost:3000/dashboard",
    "user@example.com",
    "user:pass@example.com:8443/login",
    "https://user:pass@login.example.com/",
    "mailto:someone@example.com",
    "ftp://files.example.org/pub/file.txt",
    "ws://chat.example.net/socket",
    "wss://chat.example.net:9443/socket",
    "shop.example.co.uk",
    "https://www.news.bbc.co.uk/a",
    "http://login.secure.bank.example.co.uk/verify?id=7",
    "example.co.jp",
    "foo.bar.baz.example.com.au/x",
    "a.b.c.d.e.example.com",
    "co.uk",
    "github.io",
    "user.github.io/project",
    "sites.google.com/view/x",
    "https://docs.google.com/forms/d/e/abc/viewform?usp=sf_link",
    "bit.ly/3xYz",
    "example.com.",
    "www.example.com./path",
    "https://example.com./",
    "192.168.1.1",
    "http://192.168.1.1/x",
    "http://10.0.0.1:8080/admin",
    "http://203.0.113.5/login.php",
    "8.8.8.8",
    "http://[2001:db8::1]/",
    "http://[2001:DB8::1]:8443/path",
    "[::1]",
    "http://[::ffff:192.0.2.1]/",
    "xn--bcher-kva.example",
    "http://xn--80ak6aa92e.com/login",
    "https://www.xn--fiqs8s.cn/",
    "xn--e1afmkfd.xn--p1ai",
    "paypa1-secure.com/login",
    "http://paypal.com.secure-login.example.net/webscr?cmd=_login",
    "login-microsoftonline.example.org",
    "my-site123.example.io",
    "123abc.example.com",
    "abc.example",
    "host.local",
    "_dmarc.example.com",
    "r3---sn-abc.googlevideo.com",
    "  https://example.com/padded  ",
    "example.com\u00a0",
]


def test_ordinary_list_is_varied():
    assert len(ORDINARY) >= 60
    joined = " ".join(ORDINARY)
    for marker in ("/", "?", ":8", "@", "[", "xn--", ".co.uk", "www.", "HTTP", ".com."):
        assert marker in joined, marker
    assert len(set(ORDINARY)) == len(ORDINARY)


@pytest.mark.parametrize("raw", ORDINARY)
def test_ordinary_inputs_match_previous_parser(raw):
    new = normalize(raw)
    assert new == _legacy_normalize(raw)
    assert new.invalid_reason == ""


@pytest.mark.parametrize("raw", ORDINARY)
def test_scored_host_parses_back_to_the_same_host(raw):
    # The CLI, web demo and scanner score ``norm.host``, and FeatureExtractor
    # normalizes that string again, so the second pass must find the same host.
    norm = normalize(raw)
    again = normalize(norm.host)
    assert (again.host, again.is_ip_host, again.registered_domain) == (
        norm.host, norm.is_ip_host, norm.registered_domain)


# --- Rule 1: control characters, spaces, tabs and newlines. ---

def test_edge_controls_and_spaces_are_stripped():
    plain = normalize("http://example.com/a")
    assert normalize("\x00\x1f http://example.com/a \x01") == plain
    assert normalize("\x0b\x0c\x1b  http://example.com/a\x00") == plain


def test_tab_and_newline_removed_anywhere():
    norm = normalize("ht\ttp://exa\nmple.c\rom/a\tb?c=\n1")
    assert norm.host == "example.com"
    assert norm.registered_domain == "example.com"
    assert norm.path == "/ab"
    assert norm.query == "c=1"
    assert not set("\t\n\r") & set(norm.raw)


# --- Rule 2: special schemes, slashes and backslashes. ---

@pytest.mark.parametrize("scheme", ["http", "HTTPS", "ws", "Wss", "ftp"])
@pytest.mark.parametrize("sep", ["", "/", "//", "///", "\\", "\\\\", "/\\", "\\/", "//\\\\"])
def test_special_scheme_accepts_any_slash_mix(scheme, sep):
    norm = normalize(f"{scheme}:{sep}example.com/a")
    assert norm.host == "example.com"
    assert norm.registered_domain == "example.com"
    assert norm.path == "/a"


def test_backslash_becomes_slash_in_path_but_not_query():
    norm = normalize("http://example.com\\a\\b?x=\\y#frag\\z")
    assert norm.host == "example.com"
    assert norm.path == "/a/b"
    assert norm.query == "x=\\y"


@pytest.mark.parametrize("raw", [
    "http://evil.com\\@paypal.com/",
    "HTTPS:\\\\evil.com\\@paypal.com",
    "evil.com\\@paypal.com/login",
])
def test_backslash_ends_the_authority(raw):
    norm = normalize(raw)
    assert norm.host == "evil.com"
    assert norm.registered_domain == "evil.com"
    assert norm.has_userinfo is False


def test_real_userinfo_still_moves_the_host():
    norm = normalize("http://paypal.com@evil.com/")
    assert norm.host == "evil.com"
    assert norm.has_userinfo is True


def test_other_schemes_keep_backslashes():
    norm = normalize("foo://a.com/x\\y")
    assert norm.host == "a.com"
    assert norm.path == "/x\\y"


def test_input_without_scheme_is_read_as_http():
    assert _same_except_raw(normalize("example.com/x?y=1"),
                            normalize("http://example.com/x?y=1"))


# --- Rule 3: percent-decoded host and forbidden code points. ---

def test_host_is_percent_decoded():
    assert _same_except_raw(normalize("http://ex%61mple.com/"), normalize("http://example.com/"))
    norm = normalize("http://paypal%2Ecom/login")
    assert norm.host == "paypal.com"
    assert norm.registered_domain == "paypal.com"


@pytest.mark.parametrize("char", list(" #%/:<>?@[\\]^|") + ["\x00", "\x01", "\x1f", "\x7f"])
def test_percent_encoded_forbidden_char_makes_host_invalid(char):
    norm = normalize(f"http://exa{quote(char, safe='')}mple.com/x")
    _assert_unscored(norm)
    assert norm.invalid_reason == "forbidden character in host"
    assert norm.path == "/x"


@pytest.mark.parametrize("raw", [
    "http://exa mple.com/", "exa<mple.com", "exa>mple.com", "exa^mple.com",
    "exa|mple.com", "a[b].com", "exa\x01mple.com", "exa\x7fmple.com", "exa%zzmple.com",
])
def test_literal_forbidden_char_makes_host_invalid(raw):
    _assert_unscored(normalize(raw))


def test_invalid_host_is_kept_for_display():
    norm = normalize("http://EXA%20MPLE.com./x?y=1")
    _assert_unscored(norm)
    assert norm.host == "exa%20mple.com"
    assert norm.host_unicode == "exa%20mple.com"
    assert norm.path == "/x"
    assert norm.query == "y=1"


# --- Rule 4: IDNA. ---

# Tiny stand-in n-gram model so the n-gram features are not all zero.
_STAND_IN_NGRAM = CharTrigram.fit(["example", "paypal", "google", "bank"])


IDN_PAIRS = [
    ("bücher.example", "xn--bcher-kva.example"),
    ("https://BÜCHER.de/login?x=1", "https://xn--bcher-kva.de/login?x=1"),
    ("faß.de", "xn--fa-hia.de"),
    ("http://пример.рф/", "http://xn--e1afmkfd.xn--p1ai/"),
    ("\u0430pple.com", "xn--pple-43d.com"),
    ("login.exämple.co.uk/path", "login.xn--exmple-cua.co.uk/path"),
    ("http://b%C3%BCcher.example/", "http://xn--bcher-kva.example/"),
    ("\uff50\uff41\uff59\uff50\uff41\uff4c.com", "paypal.com"),
    ("paypal\u3002com", "paypal.com"),
    ("pay\u00adpal.com", "paypal.com"),
]


@pytest.mark.parametrize(("unicode_form", "ascii_form"), IDN_PAIRS)
def test_unicode_host_matches_its_punycode_form(unicode_form, ascii_form):
    uni, asc = normalize(unicode_form), normalize(ascii_form)
    assert _same_except_raw(uni, asc)
    assert uni.host.isascii()
    assert uni.invalid_reason == ""
    for groups in (PHISH_HOST_GROUPS, tuple(PHISH_FEATURES)):
        extractor = FeatureExtractor(groups=groups, ngram_sld=_STAND_IN_NGRAM,
                                     ngram_host=_STAND_IN_NGRAM)
        assert extractor.extract_one(unicode_form) == extractor.extract_one(ascii_form)


def test_unicode_host_keeps_decoded_form():
    norm = normalize("http://bücher.example/x")
    assert norm.host == "xn--bcher-kva.example"
    assert norm.host_unicode == "bücher.example"
    assert norm.has_punycode is True
    assert normalize("faß.de").host_unicode == "faß.de"


@pytest.mark.parametrize("raw", [
    "\u2603.com",                 # a symbol IDNA 2008 does not allow
    "http://%FF.example/",         # not UTF-8 after decoding
    "a\u200db.com",               # joiner outside its allowed context
    "ab\u0663.com",               # mixed-direction label (bidi rule)
    "paypal.com\uff0fevil.com",   # full-width solidus maps to '/'
])
def test_idna_failure_makes_host_invalid(raw):
    norm = normalize(raw)
    _assert_unscored(norm)
    assert norm.host  # kept for display


def test_ascii_labels_beside_unicode_are_left_alone():
    norm = normalize("_sip.bücher.de")
    assert norm.host == "_sip.xn--bcher-kva.de"
    assert norm.registered_domain == "xn--bcher-kva.de"


# --- Rule 5: numeric IPv4 forms. ---

@pytest.mark.parametrize(("raw", "dotted"), [
    ("2130706433", "127.0.0.1"),
    ("0x7f.0.0.1", "127.0.0.1"),
    ("0X7F000001", "127.0.0.1"),
    ("0177.0.0.1", "127.0.0.1"),
    ("127.1", "127.0.0.1"),
    ("127.0.1", "127.0.0.1"),
    ("http://0x7f.1/admin", "127.0.0.1"),
    ("3232235521", "192.168.0.1"),
    ("0300.0250.0.01", "192.168.0.1"),
    ("0xc0.0xa8.0x00.0x01", "192.168.0.1"),
    ("192.168.1.1.", "192.168.1.1"),
    ("http://%31%32%37.0.0.1/", "127.0.0.1"),
    ("\uff11\uff12\uff17.0.0.1", "127.0.0.1"),
    ("0x.0", "0.0.0.0"),
])
def test_numeric_ipv4_forms_become_dotted(raw, dotted):
    norm = normalize(raw)
    assert norm.host == dotted
    assert norm.host_unicode == dotted
    assert norm.is_ip_host is True
    assert norm.registered_domain == ""
    assert norm.invalid_reason == ""


@pytest.mark.parametrize("raw", ["1.2.3.256", "4294967296", "1.2.3.4.5", "0x7g.1", "08.1",
                                 "256.1.1.1", "example.123"])
def test_non_ipv4_numbers_stay_names(raw):
    norm = normalize(raw)
    assert norm.is_ip_host is False
    assert norm.invalid_reason == ""


def test_ipv6_must_be_a_real_address():
    for raw in ("http://[1.2.3.4]/", "http://[fe80::1%25eth0]/", "http://[zz::1]/",
                "http://[::1", "http://[::1]x/"):
        _assert_unscored(normalize(raw))


@pytest.mark.parametrize("raw", ["2001:db8::1", "::1", "::ffff:192.0.2.1", "FE80::1"])
def test_bare_ipv6_address_is_read_as_one(raw):
    norm = normalize(raw)
    assert norm.host == raw.lower()
    assert norm.is_ip_host is True
    assert norm.has_port is False
    assert norm == replace(normalize(f"http://[{raw}]"), raw=raw)


# --- Rule 6: invalid_reason and limits. ---

def test_new_field_is_empty_for_ordinary_input():
    assert normalize("https://example.com/").invalid_reason == ""
    assert Normalized(raw="x").invalid_reason == ""


def test_input_over_the_cap_is_not_parsed():
    long_url = "http://example.com/" + "a" * MAX_INPUT_CHARS
    norm = normalize(long_url)
    assert norm.invalid_reason == f"input longer than {MAX_INPUT_CHARS} characters"
    assert norm.host == ""
    assert norm.raw == long_url[:MAX_INPUT_CHARS]
    _assert_unscored(norm)


def test_input_at_the_cap_is_parsed():
    raw = "http://example.com/"
    raw += "a" * (MAX_INPUT_CHARS - len(raw))
    norm = normalize(raw)
    assert len(raw) == MAX_INPUT_CHARS
    assert norm.invalid_reason == ""
    assert norm.registered_domain == "example.com"


def test_host_length_limit():
    host = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 57, "com"])
    assert len(host) == 253
    assert normalize(host).invalid_reason == ""
    assert normalize(host + ".").invalid_reason == ""   # trailing dot is not counted
    norm = normalize("x" + host)
    _assert_unscored(norm)
    assert "253" in norm.invalid_reason


def test_label_length_limit():
    assert normalize("a" * 63 + ".com").registered_domain == "a" * 63 + ".com"
    norm = normalize("http://" + "a" * 64 + ".com/")
    _assert_unscored(norm)
    assert "63" in norm.invalid_reason


@pytest.mark.parametrize("raw", ["a..b.com", "http://login..example.com/", "..example.com"])
def test_empty_middle_label_is_invalid(raw):
    norm = normalize(raw)
    _assert_unscored(norm)
    assert norm.invalid_reason == "empty label in host"


def test_trailing_and_single_leading_dot_keep_old_behaviour():
    assert normalize("example.com..").registered_domain == "example.com"
    assert normalize(".example.com") == _legacy_normalize(".example.com")


def test_invalid_rows_still_give_finite_features():
    extractor = FeatureExtractor(groups=tuple(PHISH_FEATURES))
    raws = ["http://exa mple.com/", "a..b.com", "\u2603.com", "x" * (MAX_INPUT_CHARS + 1)]
    matrix = extractor.extract_many(raws)
    assert np.isfinite(matrix).all()


# --- Rule 7: refang() for analysts' input; defang() unchanged. ---

@pytest.mark.parametrize(("defanged", "plain"), [
    ("hxxp://evil[.]example[.]com", "http://evil.example.com"),
    ("HXXPS://evil(.)example{.}com/x", "https://evil.example.com/x"),
    ("hXXps[://]login[dot]example(DOT)com", "https://login.example.com"),
    ("hxxp://10[.]0[.]0[.]1[:]8080/a", "http://10.0.0.1:8080/a"),
    ("evil[.]example[.]com", "evil.example.com"),
])
def test_refang_undoes_common_defanging(defanged, plain):
    assert refang(defanged) == plain


def test_refang_leaves_ordinary_text_alone():
    for text in ("https://example.com/a?b=[1]&c=(2)", "hxxpx.example.com", "", "shxxp.com"):
        assert refang(text) == text
    assert refang(None) == ""


def test_refang_inverts_defang_for_scoring():
    for url in ("https://Example.com/login?x=1", "http://a.b.example.co.uk/", "paypa1-secure.com"):
        assert _same_except_raw(normalize(refang(defang(url))), normalize(url))


def test_normalize_does_not_refang():
    for raw in ("hxxp://evil[.]com", "evil[.]com", "evil[dot]com"):
        norm = normalize(raw)
        assert norm.registered_domain != "evil.com"
    _assert_unscored(normalize("hxxp://evil[.]com"))


def test_defang_unchanged():
    assert defang("http://evil.example.com") == "hxxp://evil[.]example[.]com"
    assert defang("  HTTPS://a.b/c  ") == "hxxpS://a[.]b/c"


# --- Never raises: fuzz. ---

_FUZZ_PIECES = (
    list("abcxyzABC019.-_~/\\:@?#[]%^|<> !$&'()*+,;=")
    + ["\t", "\n", "\r", "\x00", "\x1f", "\x7f", "\x85", "\xa0",
       "ü", "ß", "\u0430", "\u03bf", "\u3002", "\uff0e", "\uff0f", "\uff20", "\uff50", "\u200b",
       "\u200d", "\u00ad", "\ufffd", "\ud800", "\u2603", "\u0663", "\U0001f600"]
    + ["http://", "https:", "HTTP:\\\\", "ftp:/", "ws:", "foo://", "xn--", "xn--bcher-kva",
       "0x", "0x7f", "0177", "2130706433", "%2e", "%40", "%2F", "%C3%BC", "%ff", "%",
       "[::1]", "[", "]", "..", "www.", ".com", ".co.uk", "hxxp", "[.]", "::", "@@"]
)


def _fuzz_strings(count: int, seed: int = 3002):
    rng = random.Random(seed)
    for _ in range(count):
        yield "".join(rng.choice(_FUZZ_PIECES) for _ in range(rng.randint(0, 30)))


def test_fuzz_never_raises():
    strings = list(_fuzz_strings(2000))
    assert len(strings) == 2000
    for raw in strings:
        norm = normalize(raw)
        assert isinstance(norm.raw, str)
        if norm.invalid_reason:
            _assert_unscored(norm)
            continue
        assert norm.host.isascii()
        if not norm.host:
            continue
        # A canonical host parses back to itself.
        assert normalize(norm.host).host == norm.host
        if ":" not in norm.host:   # IPv6 addresses keep their colons
            assert len(norm.host) <= 253
            assert not set(norm.host) & set(" #%/:<>?@[\\]^|")


def test_relative_path_names_no_host():
    for raw in ("/login", "//evil.com", "\\evil.com", "/\\evil.com"):
        assert normalize(raw).host == "", raw


def test_zero_padded_numeric_ipv4_is_an_address():
    # Leading zeros mean octal (0...0127 is 87) and 0x0...07f is hex 127, as in browsers.
    assert normalize("http://" + "0" * 40 + "127.0.0.1/").host == "87.0.0.1"
    norm = normalize("http://0x" + "0" * 40 + "7f.0.0.1/")
    assert norm.is_ip_host and norm.host == "127.0.0.1"
