"""URL evasion transforms edit only what they say.

Each host transform must find the registrable label and the suffix with
normalize(), leave the suffix alone (except tld_swap) and copy the scheme,
userinfo, port, path, query and fragment exactly. applicable() must say
whether rewrite() changed the URL, so the evaluation can pair rates over the
rows a transform really touched.
"""

from __future__ import annotations

import random
import re
from collections import Counter
import unicodedata
from urllib.parse import urlsplit

import pandas as pd
import pytest

from domainguard import config
from domainguard.evasion.rewrite import (ATTACK_KINDS, CONFUSABLES, DIGIT_SUBS,
                                         INVARIANCE_KINDS, KEYWORD_SWAPS, KINDS,
                                         applicable, rewrite)
from domainguard.features import _brands
from domainguard.normalize import normalize

# Named, because these letters cannot be told apart from Latin ones on screen.
CYRILLIC_ER = "\N{CYRILLIC SMALL LETTER ER}"
CYRILLIC_A = "\N{CYRILLIC SMALL LETTER A}"
CYRILLIC_CAPITAL_IE = "\N{CYRILLIC CAPITAL LETTER IE}"

URLS = (
    "http://example.com/",
    "https://Example.COM/Login?a=1#top",
    "example.com",
    "www.example.com",
    "http://www.example.com/index.php?id=7",
    "https://login.secure.example.com/verify?next=/account#frag",
    "http://user:pass@example.com:8080/path?q=1#f",
    "http://user@login.example.co.uk:8443/a/b/?x=y",
    "https://shop.example.co.uk/basket",
    "example.co.uk",
    "http://a.b.c.example.com.au/deep/path.html",
    "https://paypal.paypal-login.com/signin",           # brand twice
    "http://example.example.com/",                       # label twice
    "https://amazon.com.amazon-verify.co.uk/update?acct=1",
    "http://paypal.com-accountreview.com/",
    "secure-bank-login.xyz",
    "https://my.secure.bank/login",                      # keyword suffix
    "http://signin.bankofamerica.com.evil.net/",
    "https://citibank-update.top/pay",
    "http://xn--bcher-kva.de/buch",
    "https://login.xn--80ak6aa92e.com/",                 # IDNA registrable label
    "http://Bücher.de/x",                                # Unicode host as typed
    "http://EXAMPLE.ORG./",                               # trailing dot already
    "https://example.com:443",
    "ftp://files.example.net/pub/file.txt",
    "http://abc.example/",                                # unrecognised suffix
    "host.local:3000/admin",
    "http://192.168.1.1/login",                           # IPv4 literal
    "http://[2001:db8::1]:8080/x",                        # IPv6 literal
    "localhost:5000/",                                    # single label
    "https://xyz.com/",                                   # no look-alike letters
    "http://123.com/",                                    # no letter at all
    "http://a-b.com/?q=paypal.com",
    "https://mail.google.com.sec-update.info/#/inbox",
    "http://user:p%40ss@verify.account-update.example.org:81/p;x?q#frag",
    "steamcommunity.com-trade.ru/offer?id=1",
    "https://www.verify-trustwallet.usalez.com",
    "metamask.verify.io-yxzzy.xyz",
    "http://secursignin.loginogin.example.com/",          # swap edges
    "  http://padded.example.com/x  ",
)

# percent is not here: normalize() decodes the escape, so the label is unchanged.
LABEL_EDITS = ("hyphen", "sld_digit_sub", "unicode_confusable")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def _outside_host(url: str) -> dict[str, str] | None:
    """Everything a host transform must keep, read with the standard library."""
    text = url.strip()
    match = _SCHEME.match(text)
    try:
        split = urlsplit(text if match else "http://" + text)
    except ValueError:
        return None
    userinfo, _, hostinfo = split.netloc.rpartition("@")
    return {
        "whitespace": url[: len(url) - len(url.lstrip())] + "|" + url[len(url.rstrip()):],
        "scheme": match.group() if match else "",
        "userinfo": userinfo,
        "port": hostinfo.rsplit("]", 1)[-1].partition(":")[2],
        "path": split.path,
        "query": split.query,
        "fragment": split.fragment,
    }


def _expected_outside_host(url: str, kind: str) -> dict[str, str] | None:
    expected = _outside_host(url)
    if kind == "path_add" and expected is not None and normalize(url).host:
        expected["path"] = expected["path"].rstrip("/") + "/index.html"
    return expected


def _suffix(url: str) -> str:
    """The suffix normalize() found, or the last label when it is unrecognised."""
    norm = normalize(url)
    return norm.tld or norm.host.rpartition(".")[2]


def _keeps_suffix_userinfo_and_port(url: str, after: str) -> bool:
    before_norm, after_norm = normalize(url), normalize(after)
    before_out, after_out = _outside_host(url), _outside_host(after)
    return (
        _suffix(after) == _suffix(url)
        and after_norm.has_userinfo == before_norm.has_userinfo
        and after_norm.has_port == before_norm.has_port
        and after_out["userinfo"] == before_out["userinfo"]
        and after_out["port"] == before_out["port"]
    )


def test_url_list_is_varied():
    assert len(URLS) >= 30
    norms = [normalize(url) for url in URLS]
    assert any(n.has_port for n in norms) and any(n.has_userinfo for n in norms)
    assert any(n.tld.count(".") >= 1 for n in norms)          # co.uk, com.au
    assert any(n.subdomain for n in norms)
    assert any(_outside_host(url)["fragment"] for url in URLS)
    # The brand or label also appears in a subdomain in front of it.
    assert any(n.subdomain.split(".")[-1:] == [n.sld_label.split("-")[0]] for n in norms)


def test_kinds_are_invariance_checks_then_attacks():
    assert INVARIANCE_KINDS == ("case", "percent", "trailing_dot", "unicode_form", "path_add")
    assert ATTACK_KINDS == ("drop_subdomain", "subdomain_add", "keyword_swap", "hyphen",
                            "sld_digit_sub", "unicode_confusable", "tld_swap")
    assert KINDS == INVARIANCE_KINDS + ATTACK_KINDS
    assert len(set(KINDS)) == len(KINDS)


@pytest.mark.parametrize("url", ["http://example.com/", ""])
@pytest.mark.parametrize("kind", ["homoglyph", "subdomain", "unknown"])
def test_unknown_kind_raises(url, kind):
    with pytest.raises(ValueError):
        rewrite(url, kind)
    with pytest.raises(ValueError):
        applicable(url, kind)


@pytest.mark.parametrize("kind", [k for k in ATTACK_KINDS if k != "tld_swap"])
def test_attacks_keep_suffix_userinfo_and_port(kind):
    for url in URLS:
        after = rewrite(url, kind)
        assert _keeps_suffix_userinfo_and_port(url, after), (kind, url, after)


@pytest.mark.parametrize("kind", KINDS)
def test_every_transform_keeps_scheme_path_query_and_fragment(kind):
    for url in URLS:
        after = rewrite(url, kind)
        assert _outside_host(after) == _expected_outside_host(url, kind), (kind, url, after)


@pytest.mark.parametrize("kind", KINDS)
def test_applicable_matches_whether_rewrite_changed_the_url(kind):
    for url in URLS:
        assert applicable(url, kind) == (rewrite(url, kind) != url), (kind, url)


def test_applicable_examples():
    assert not applicable("http://example.com/", "drop_subdomain")
    assert applicable("http://www.example.com/", "drop_subdomain")
    assert not applicable("http://example.com/", "unicode_form")
    assert applicable("http://xn--bcher-kva.de/", "unicode_form")
    assert not applicable("http://EXAMPLE.COM/", "case")
    assert not applicable("http://example.com./", "trailing_dot")
    assert not applicable("http://example.com/", "keyword_swap")
    assert not applicable("http://xyz.com/", "sld_digit_sub")       # was "xyz.c0m"
    assert not applicable("http://xyz.com/", "unicode_confusable")  # ".com" stays Latin
    assert not applicable("http://123.com/", "percent")             # no letter to encode
    assert not applicable("http://a.com/", "hyphen")                # no middle
    assert not applicable("http://192.168.1.1/", "subdomain_add")
    assert applicable("http://192.168.1.1/", "path_add")


@pytest.mark.parametrize("bad", ["", "   ", "http://", "http:///"])
def test_no_host_means_no_change(bad):
    for kind in KINDS:
        assert rewrite(bad, kind) == bad
        assert not applicable(bad, kind)


def test_host_transforms_skip_ip_literals_and_single_labels():
    # normalize() finds a host in each, but not a registrable label and suffix.
    urls = ("http://192.168.1.1/login", "http://[2001:db8::1]:8080/x", "localhost:5000/",
            "!!!!!", "http://co.uk/")
    for url in urls:
        for kind in KINDS:
            assert applicable(url, kind) == (kind == "path_add"), (kind, url)


def test_invariance_checks_keep_the_host_normalize_sees():
    for url in URLS:
        before = normalize(url)
        for kind in ("case", "trailing_dot", "path_add"):
            assert normalize(rewrite(url, kind)).host == before.host, (kind, url)
        # normalize() decodes %XX and lower-cases, as a browser does.
        assert normalize(rewrite(url, "percent")).host == before.host, url
        unicode = normalize(rewrite(url, "unicode_form"))
        assert unicode.host_unicode == before.host_unicode, url
        assert not unicode.has_punycode or unicode.host == before.host, url


def test_case_upper_cases_ascii_letters_only():
    assert rewrite("http://user:pw@Shop.Example.co.uk:81/a", "case") == \
        "http://user:pw@SHOP.EXAMPLE.CO.UK:81/a"
    # 'ß'.upper() is 'SS', which would be another name.
    assert rewrite("http://straße.de/Path", "case") == "http://STRAßE.DE/Path"


def test_percent_writes_a_real_escape_in_the_registrable_label():
    changed = 0
    for url in URLS:
        if not applicable(url, "percent"):
            continue
        changed += 1
        after_url = rewrite(url, "percent")
        before, after = normalize(url), normalize(after_url)
        # One more %XX in the text than before, with upper-case hex digits.
        assert len(re.findall(r"%[0-9A-F]{2}", after_url)) == \
            len(re.findall(r"%[0-9A-F]{2}", url)) + 1, url
        added = Counter(re.findall(r"%([0-9A-F]{2})", after_url)) - Counter(re.findall(r"%([0-9A-F]{2})", url))
        assert len(added) == 1 and chr(int(next(iter(added)), 16)).isalpha(), url
        # normalize() decodes the escape, so the host is unchanged.
        assert after.host == before.host and after.sld_label == before.sld_label, url
    assert changed >= 25
    assert rewrite("http://user@Example.com:8080/x", "percent") == "http://user@%45xample.com:8080/x"
    # Browsers decode before IDNA processing, so an xn-- label may be encoded.
    assert rewrite("http://xn--bcher-kva.de/", "percent") == "http://%78n--bcher-kva.de/"
    assert normalize("http://%78n--bcher-kva.de/").host == "xn--bcher-kva.de"


def test_label_edits_change_only_the_registrable_label():
    for kind in LABEL_EDITS:
        for url in URLS:
            if not applicable(url, kind):
                continue
            before, after = normalize(url), normalize(rewrite(url, kind))
            assert after.subdomain == before.subdomain, (kind, url)
            assert after.tld == before.tld, (kind, url)
            assert after.sld_label != before.sld_label, (kind, url)


def test_edits_hit_the_registrable_label_not_an_earlier_copy():
    assert rewrite("http://example.example.com/", "hyphen") == "http://example.exa-mple.com/"
    assert rewrite("https://paypal.paypal-login.com/signin", "sld_digit_sub") == \
        "https://paypal.p4ypal-login.com/signin"
    assert rewrite("https://paypal.paypal-login.com/signin", "unicode_confusable") == \
        f"https://paypal.{CYRILLIC_ER}aypal-login.com/signin"


def test_unicode_confusable_yields_a_non_ascii_host():
    changed = 0
    for url in URLS:
        if not applicable(url, "unicode_confusable"):
            continue
        changed += 1
        before = normalize(url).host_unicode
        result = normalize(rewrite(url, "unicode_confusable"))
        after = result.host_unicode
        assert not after.isascii(), url
        # Exactly one letter changed, to a Cyrillic one, and the name is a
        # real IDN: normalize() encodes it to an xn-- label.
        changed_letters = [b for a, b in zip(before, after) if a != b]
        assert len(after) == len(before), url
        assert [unicodedata.name(ch).split()[0] for ch in changed_letters] == ["CYRILLIC"], url
        assert result.has_punycode and "xn--" in result.host, url
    assert changed >= 20


def test_look_alike_tables():
    assert set(DIGIT_SUBS) == set("oleasi")
    assert set(DIGIT_SUBS.values()) <= set("0123456789")
    names = {latin: unicodedata.name(cyrillic) for latin, cyrillic in CONFUSABLES.items()}
    assert names == {
        "a": "CYRILLIC SMALL LETTER A",
        "e": "CYRILLIC SMALL LETTER IE",
        "o": "CYRILLIC SMALL LETTER O",
        "p": "CYRILLIC SMALL LETTER ER",
        "c": "CYRILLIC SMALL LETTER ES",
    }
    assert rewrite("http://EXAMPLE.ORG/", "unicode_confusable") == f"http://{CYRILLIC_CAPITAL_IE}XAMPLE.ORG/"
    assert rewrite("http://Bücher.de/x", "unicode_confusable") == "http://Bü\N{CYRILLIC SMALL LETTER ES}her.de/x"
    assert rewrite("https://amazon.com/", "unicode_confusable") == f"https://{CYRILLIC_A}mazon.com/"


def test_keyword_swap_table_covers_keywords_and_cannot_rebuild_one():
    assert set(KEYWORD_SWAPS) == set(config.KEYWORDS)
    for word in KEYWORD_SWAPS.values():
        for token in config.KEYWORDS:
            assert token not in word and word not in token
            for cut in range(1, len(token)):
                # A keyword must not run across either edge of the new word.
                assert not word.startswith(token[cut:]), (word, token)
                assert not word.endswith(token[:cut]), (word, token)


def test_keyword_swap_removes_keywords_outside_brands_and_suffix():
    for url in URLS:
        after = normalize(rewrite(url, "keyword_swap"))
        if after.is_ip_host or not after.registered_domain:
            continue
        labels = after.subdomain.split(".") + [after.sld_label]
        for label in labels:
            if label.startswith("xn--"):
                continue
            for token in _brands():
                label = label.replace(token, "#")
            assert not any(token in label for token in config.KEYWORDS), (url, after.host)
    assert rewrite("https://my.secure.bank/login", "keyword_swap") == "https://my.safe.bank/login"
    assert rewrite("http://signin.bankofamerica.com.evil.net/", "keyword_swap") == \
        "http://join.bankofamerica.com.evil.net/"
    assert rewrite("secure-bank-login.xyz", "keyword_swap") == "safe-money-home.xyz"
    assert rewrite("http://secursignin.loginogin.example.com/", "keyword_swap") == \
        "http://securjoin.homeogin.example.com/"
    assert not applicable("https://paypal.com/", "keyword_swap")  # 'pay' is the lure


def test_subdomain_transforms():
    assert rewrite("http://user@a.b.example.co.uk:81/x", "drop_subdomain") == \
        "http://user@example.co.uk:81/x"
    assert rewrite("example.co.uk", "subdomain_add") == "login.example.co.uk"
    for url in URLS:
        before = normalize(url)
        if applicable(url, "drop_subdomain"):
            assert normalize(rewrite(url, "drop_subdomain")).host == before.registered_domain
        if applicable(url, "subdomain_add"):
            assert normalize(rewrite(url, "subdomain_add")).host == "login." + before.host


def test_tld_swap_replaces_only_the_suffix():
    assert rewrite("https://shop.example.co.uk/basket", "tld_swap") == "https://shop.example.com/basket"
    assert rewrite("http://user:pw@Example.COM:8080/x#f", "tld_swap") == "http://user:pw@Example.net:8080/x#f"
    assert rewrite("http://abc.example/", "tld_swap") == "http://abc.com/"
    for url in URLS:
        if not applicable(url, "tld_swap"):
            continue
        before, after = normalize(url), normalize(rewrite(url, "tld_swap"))
        assert after.tld == ("net" if before.tld == "com" else "com"), url
        assert (after.subdomain, after.sld_label) == (before.subdomain, before.sld_label), url


def test_unicode_form_decodes_idna_labels_only():
    assert rewrite("http://xn--bcher-kva.de/buch", "unicode_form") == "http://bücher.de/buch"
    assert rewrite("https://login.xn--80ak6aa92e.com/", "unicode_form") == \
        "https://login.\N{CYRILLIC SMALL LETTER A}\N{CYRILLIC SMALL LETTER ER}" \
        "\N{CYRILLIC SMALL LETTER ER}\N{CYRILLIC SMALL LETTER PALOCHKA}" \
        "\N{CYRILLIC SMALL LETTER IE}.com/"
    assert rewrite("http://xn--invalid-.com/", "unicode_form") == "http://xn--invalid-.com/"


def test_rules_hold_on_phishing_test_urls():
    """The same rules on the URLs the evaluation rewrites (data permitting)."""
    path = config.PROCESSED_DIR / "phish_test.pkl"
    if not path.exists():
        pytest.skip("processed data not built yet")
    test = pd.read_pickle(path)
    malicious = test[test.label == 1]["raw_url"].astype(str).tolist()
    sample = random.Random(config.SEED).sample(malicious, min(2000, len(malicious)))
    for url in sample:
        for kind in KINDS:
            after = rewrite(url, kind)
            assert applicable(url, kind) == (after != url), (kind, url)
            assert _outside_host(after) == _expected_outside_host(url, kind), (kind, url, after)
            if kind in ATTACK_KINDS and kind != "tld_swap":
                assert _keeps_suffix_userinfo_and_port(url, after), (kind, url, after)


def test_attacks_never_leave_an_invalid_or_reserved_name():
    long_label = "c" + "e" * 61  # 62 characters; a Cyrillic swap pushes its xn-- form past 63
    url = f"http://{long_label}.com/"
    assert normalize(url).registered_domain
    assert not applicable(url, "unicode_confusable")
    # A hyphen in the middle would give "ab--cd"; the 3rd-4th position pair is
    # reserved for xn-- style labels, so a neighbouring position is used.
    for label in ("ab-cd", "abc-d", "xy-z"):
        edited = normalize(rewrite(f"http://{label}.com/", "hyphen")).sld_label
        assert edited[2:4] != "--" and edited.count("-") == label.count("-") + 1, edited


def test_keyword_swap_only_spares_keywords_inside_a_brand():
    # 'login' overlaps 'paypal' only at the shared 'l'; it is not inside it.
    assert rewrite("http://paypalogin.com/", "keyword_swap") == "http://paypahome.com/"
    assert rewrite("http://paypal-secure.com/", "keyword_swap") == "http://paypal-safe.com/"
    assert not applicable("http://paypal.com/", "keyword_swap")
