import datetime
import io

import freezegun
import pytest

from vulnix.derivation import Derive
from vulnix.output import Filtered
from vulnix.vulnerability import Vulnerability
from vulnix.whitelist import Whitelist, WhitelistRule

V = Vulnerability


def only(rules):
    """The single rule of a package selector."""
    (rule,) = rules
    return rule


@freezegun.freeze_time("2018-02-28")
def check_whitelist_entries(wl):
    assert len(wl) == 6

    entry = only(wl["*"])
    assert entry.cve == {"CVE-2015-2504", "CVE-2015-7696"}
    assert entry.issue_url == set()
    assert entry.comment == []
    assert not hasattr(entry, "status")

    assert only(wl["libxslt"]).comment == ["broken, won't fix"]
    assert only(wl["libxslt-2.0"]).until == datetime.date(2018, 3, 1)
    assert only(wl["unzip"]).cve == {"CVE-2015-7696"}
    assert only(wl["audiofile-0.3.2"]) is not None

    entry = only(wl["audiofile-0.3.6"])
    assert entry.issue_url == {"https://fb.flyingcircus.io/f/cases/26909/"}
    assert entry.cve == {"CVE-2017-6827", "CVE-2017-6834", "CVE-2017-6828"}


def test_from_yaml(whitelist_yaml):
    check_whitelist_entries(Whitelist.load(whitelist_yaml))


def test_from_toml(whitelist_toml):
    check_whitelist_entries(Whitelist.load(whitelist_toml))


def test_neither_name_nor_cve():
    with pytest.raises(RuntimeError):
        Whitelist.load(io.StringIO("-\n  comment: invalid entry\n"))


def test_parse_until():
    wl = Whitelist.load(io.StringIO('["libarchive"]\nuntil = "2019-03-10"\n'))
    assert len(wl.entries) == 1
    assert only(wl.entries["libarchive"]).until == datetime.date(2019, 3, 10)


def test_match_pname_version():
    rule = WhitelistRule(pname="libxslt", version="2.0")
    assert rule.covers(Derive(name="libxslt-2.0"))
    assert not rule.covers(Derive(name="libxslt-2.1"))


def test_match_pname_only():
    rule = WhitelistRule(pname="libxslt", version="*")
    assert rule.covers(Derive(name="libxslt-2.0"))
    assert rule.covers(Derive(name="libxslt-2.1"))
    assert not rule.covers(Derive(name="libxml2-2.0"))


def test_match_pname_version_cve():
    rule = WhitelistRule(pname="cpio", version="2.12", cve=["CVE-2015-1197"])
    assert rule.covers(Derive(name="cpio-2.12"), {V("CVE-2015-1197")})
    assert not rule.covers(Derive(name="cpio-2.12"), {V("CVE-2015-1198")})


def test_match_cve_only():
    rule = WhitelistRule(cve=["CVE-2015-1197", "CVE-2016-2037"])
    assert rule.covers(Derive(name="cpio-2.12"), {V("CVE-2015-1197")})
    assert not rule.covers(Derive(name="cpio-2.12"), {V("CVE-2016-2038")})


def test_match_partial():
    rule = WhitelistRule(cve=["CVE-2015-1197", "CVE-2016-2037"])
    assert rule.covers(
        Derive(name="cpio-2.12"), {V("CVE-2015-1197"), V("CVE-2015-1198")}
    )


def test_until():
    rule = WhitelistRule(pname="libxslt", until="2018-04-12")
    d = Derive(name="libxslt-2.0")
    with freezegun.freeze_time("2018-04-11"):
        assert rule.covers(d)
    with freezegun.freeze_time("2018-04-12"):
        assert not rule.covers(d)


def test_not_whitelisted(whitelist):
    filtered = whitelist.find(Derive(name="cpio-2.12"), {V("CVE-2016-2037")})
    assert filtered.rules == []
    assert filtered.report == {V("CVE-2016-2037")}


def test_filter(whitelist):
    affected = {
        # not filtered
        Derive(name="cpio-2.12"): {V("CVE-2016-2037")},
        # partially filtered
        Derive(name="audiofile-0.3.6"): {V("CVE-2017-6826"), V("CVE-2017-6827")},
        # fully filtered
        Derive(name="unzip-6.0"): {V("CVE-2015-7696")},
        # fully filtered w/o specific CVEs
        Derive(name="audiofile-0.3.2"): {V("CVE-2018-2668")},
    }
    f = whitelist.filter(affected)
    assert f[0].report == {V("CVE-2016-2037")}
    assert f[1].report == {V("CVE-2017-6826")}
    assert f[2].report == set()
    assert f[3].report == set()


def test_merge(whitelist):
    new = Whitelist.load(
        io.StringIO(
            """\
["libxslt-2.0"]
until = "2018-02-25"
comment = "latest date wins"

["audiofile-0.3.6"]
cve = ["CVE-2017-6827", "CVE-2017-6839"]
comment = "new stuff should be appended"
issue_url = "https://github.com/NixOS/nixpkgs/issues/30959"

["libtasn1-4.12"]
cve = ["CVE-2017-10790"]
"""
        )
    )
    whitelist.merge(new)
    assert len(whitelist) == 7

    libxslt = only(whitelist["libxslt-2.0"])
    assert libxslt.until == datetime.date(2018, 3, 1)
    assert libxslt.comment == ["latest date wins"]

    audiofile = only(whitelist["audiofile-0.3.6"])
    assert audiofile.cve == {
        "CVE-2017-6827",
        "CVE-2017-6834",
        "CVE-2017-6828",
        "CVE-2017-6839",
    }
    assert audiofile.comment == [
        "some issues not fixed upstream",
        "new stuff should be appended",
    ]
    assert audiofile.issue_url == {
        "https://fb.flyingcircus.io/f/cases/26909/",
        "https://github.com/NixOS/nixpkgs/issues/30959",
    }

    libtasn1 = only(whitelist["libtasn1-4.12"])
    assert libtasn1.cve == {"CVE-2017-10790"}


def test_merge_into_empty():
    wl = Whitelist()
    new = Whitelist.load(
        io.StringIO(
            """\
["libxslt"]
["audiofile-0.3.6"]
"""
        )
    )
    wl.merge(new)
    assert set(wl.entries.keys()) == {"libxslt", "audiofile-0.3.6"}


def test_until_latest_wins(whitelist):
    new = Whitelist.load(
        io.StringIO(
            """\
["libxslt-2.0"]
until = "2018-03-02"

["audiofile-0.3.2"]
until = "2018-04-01"
"""
        )
    )
    whitelist.merge(new)
    assert only(whitelist["libxslt-2.0"]).until == datetime.date(2018, 3, 2)
    assert only(whitelist["audiofile-0.3.2"]).until == datetime.date(2018, 4, 1)


@freezegun.freeze_time("2018-02-28")
def test_dump_str(whitelist):
    assert (
        str(whitelist)
        == """\
["*"]
cve = [ "CVE-2015-2504", "CVE-2015-7696" ]

[libxslt]
comment = "broken, won't fix"

[unzip]
cve = "CVE-2015-7696"

["libxslt-2.0"]
cve = [ "CVE-2015-9019", "CVE-2017-2477" ]
until = "2018-03-01"

["audiofile-0.3.2"]

["audiofile-0.3.6"]
cve = [ "CVE-2017-6827", "CVE-2017-6828", "CVE-2017-6834" ]
comment = "some issues not fixed upstream"
issue_url = "https://fb.flyingcircus.io/f/cases/26909/"
"""
    )


@freezegun.freeze_time("2018-03-01")
def test_dump_str_remove_outdated(whitelist):
    assert (
        str(whitelist)
        == """\
["*"]
cve = [ "CVE-2015-2504", "CVE-2015-7696" ]

[libxslt]
comment = "broken, won't fix"

[unzip]
cve = "CVE-2015-7696"

["audiofile-0.3.2"]

["audiofile-0.3.6"]
cve = [ "CVE-2017-6827", "CVE-2017-6828", "CVE-2017-6834" ]
comment = "some issues not fixed upstream"
issue_url = "https://fb.flyingcircus.io/f/cases/26909/"
"""
    )


@freezegun.freeze_time("2018-02-28")
def test_dump_add_cve(whitelist):
    whitelist.add_from(
        Filtered(
            Derive(name="libxslt-2.0"),
            {
                V("CVE-2019-13118"),
            },
        )
    )
    assert """\
["libxslt-2.0"]
cve = [ "CVE-2015-9019", "CVE-2017-2477", "CVE-2019-13118" ]
until = "2018-03-01"
""" in str(whitelist)


def test_toml_missing_quote():
    t = io.StringIO(
        """\
[libxslt-2.0.1]
comment = "unquoted, triggers TOML's table syntax inadvertently"
"""
    )
    with pytest.raises(RuntimeError):
        Whitelist.load(t)


def test_toml_malformed_url():
    with pytest.raises(ValueError):
        Whitelist.load(io.StringIO('["pkg"]\nissue_url = "foobar"'))


def test_section_header_unexpected_space():
    with pytest.raises(RuntimeError):
        Whitelist.load(
            io.StringIO(
                """
["ok-section-1.0"]

[ "broken-section-1.1" ]
comment = "whitespace confuses TOML parser"
"""
            )
        )


def test_section_header_unexpected_space_2():
    with pytest.raises(RuntimeError):
        Whitelist.load(
            io.StringIO(
                """
["broken-section 1.2"]
comment = "incorrect whitespace between package and version"
"""
            )
        )


def test_section_header_alphanumeric():
    Whitelist.load(
        io.StringIO(
            """
[systemd-236]
comment = "section headers consisting only of alphanum chars are ok"
"""
        )
    )


TWO_LIBXSLT_RULES = """\
[["libxslt-2.0"]]
cve = ["CVE-2015-9019"]
comment = "first rule"

[["libxslt-2.0"]]
cve = ["CVE-2017-2477"]
comment = "second rule"
issue_url = "https://github.com/NixOS/nixpkgs/issues/30959"

[[systemd]]
comment = "alphanumeric headers are ok here too"
"""


def check_two_libxslt_rules(wl):
    assert len(wl) == 2
    first, second = wl["libxslt-2.0"]
    assert first.cve == {"CVE-2015-9019"}
    assert first.comment == ["first rule"]
    assert first.issue_url == set()
    assert second.cve == {"CVE-2017-2477"}
    assert second.comment == ["second rule"]
    assert second.issue_url == {"https://github.com/NixOS/nixpkgs/issues/30959"}
    assert only(wl["systemd"]).cve == set()

    d = Derive(name="libxslt-2.0")
    f = wl.find(d, {V("CVE-2015-9019"), V("CVE-2017-2477")})
    assert f.report == set()
    assert f.rules == [first, second]
    # comments and issue URLs stay with the rule that matched
    f = wl.find(d, {V("CVE-2015-9019")})
    assert f.rules == [first]
    f = wl.find(d, {V("CVE-2017-2477"), V("CVE-2019-13118")})
    assert f.rules == [second]
    assert f.report == {V("CVE-2019-13118")}


def test_toml_array_of_tables():
    check_two_libxslt_rules(Whitelist.load(io.StringIO(TWO_LIBXSLT_RULES)))


def test_toml_array_of_tables_through_merge():
    # main.py loads every whitelist with `merge()`, even a single one
    wl = Whitelist()
    wl.merge(Whitelist.load(io.StringIO(TWO_LIBXSLT_RULES)))
    check_two_libxslt_rules(wl)


def test_toml_array_of_tables_merge_with_plain_table():
    wl = Whitelist.load(
        io.StringIO('["libxslt-2.0"]\ncve = ["CVE-2019-13118"]\nuntil = "2018-03-01"\n')
    )
    wl.merge(Whitelist.load(io.StringIO(TWO_LIBXSLT_RULES)))
    wl.merge(Whitelist.load(io.StringIO('["libxslt-2.0"]\ncve = ["CVE-2019-0001"]\n')))
    # the two plain rules merge, the array rules stay separate
    rules = wl["libxslt-2.0"]
    assert [r.cve for r in rules] == [
        {"CVE-2019-13118", "CVE-2019-0001"},
        {"CVE-2015-9019"},
        {"CVE-2017-2477"},
    ]
    assert [r.until for r in rules] == [datetime.date(2018, 3, 1), None, None]


def test_toml_array_of_tables_distinct_until():
    wl = Whitelist.load(
        io.StringIO(
            """\
[["libxslt-2.0"]]
cve = ["CVE-2015-9019"]
until = "2018-03-01"

[["libxslt-2.0"]]
cve = ["CVE-2017-2477"]

[["libxslt-2.0"]]
cve = ["CVE-2019-13118"]
until = "2018-02-01"
"""
        )
    )
    d = Derive(name="libxslt-2.0")
    vulns = {V("CVE-2015-9019"), V("CVE-2017-2477"), V("CVE-2019-13118")}
    with freezegun.freeze_time("2018-02-28"):
        # a later `until` does not keep the expired rule active
        assert wl.find(d, set(vulns)).report == {V("CVE-2019-13118")}
    with freezegun.freeze_time("2018-03-02"):
        # a dated sibling does not make the permanent rule expire
        assert wl.find(d, set(vulns)).report == {
            V("CVE-2015-9019"),
            V("CVE-2019-13118"),
        }


def test_toml_array_of_tables_wildcard():
    wl = Whitelist.load(
        io.StringIO(
            '[["*"]]\ncve = ["CVE-2015-2504"]\n\n[["*"]]\ncve = ["CVE-2015-7696"]\n'
        )
    )
    assert [r.cve for r in wl["*"]] == [{"CVE-2015-2504"}, {"CVE-2015-7696"}]
    f = wl.find(Derive(name="unzip-6.0"), {V("CVE-2015-7696"), V("CVE-2016-2037")})
    assert f.report == {V("CVE-2016-2037")}
    assert f.rules == [wl["*"][1]]
    with pytest.raises(RuntimeError):
        Whitelist.load(io.StringIO('[["*"]]\ncomment = "needs a CVE"\n'))


@freezegun.freeze_time("2018-02-28")
def test_toml_array_of_tables_dump_roundtrip():
    wl = Whitelist.load(
        io.StringIO(
            TWO_LIBXSLT_RULES
            + '\n[["libxslt-2.0"]]\ncve = ["CVE-2019-13118"]\nuntil = "2018-02-01"\n'
        )
    )
    dumped = str(wl)
    assert dumped.count('[["libxslt-2.0"]]') == 2
    assert "CVE-2019-13118" not in dumped  # expired
    check_two_libxslt_rules(Whitelist.load(io.StringIO(dumped)))


@freezegun.freeze_time("2018-02-28")
def test_toml_array_of_tables_add_from():
    wl = Whitelist.load(io.StringIO(TWO_LIBXSLT_RULES))
    d = Derive(name="libxslt-2.0")
    wl.add_from(wl.find(d, {V("CVE-2015-9019")}))  # nothing left to add
    assert len(wl["libxslt-2.0"]) == 2
    wl.add_from(wl.find(d, {V("CVE-2015-9019"), V("CVE-2019-13118")}))
    first, second, new = wl["libxslt-2.0"]
    assert first.cve == {"CVE-2015-9019"}
    assert second.cve == {"CVE-2017-2477"}
    assert new.cve == {"CVE-2019-13118"}
    assert new.comment == []


PLAIN_NO_CVE = '["libxslt-2.0"]\ncomment = "all CVEs?"\n'
PLAIN_CVE_1 = '["libxslt-2.0"]\ncve = ["CVE-2015-9019"]\n'
ARRAY_CVE_2 = '[["libxslt-2.0"]]\ncve = ["CVE-2017-2477"]\n'


@pytest.mark.parametrize(
    "order",
    [
        (PLAIN_NO_CVE, PLAIN_CVE_1, ARRAY_CVE_2),
        (ARRAY_CVE_2, PLAIN_NO_CVE, PLAIN_CVE_1),
        (PLAIN_NO_CVE, ARRAY_CVE_2, PLAIN_CVE_1),
    ],
)
def test_merge_plain_rules_independent_of_array_position(order):
    # like `-w a -w b -w c`: the two plain rules merge in every order
    wl = Whitelist()
    for content in order:
        wl.merge(Whitelist.load(io.StringIO(content)))
    vulns = {V("CVE-2015-9019"), V("CVE-2017-2477"), V("CVE-2019-13118")}
    f = wl.find(Derive(name="libxslt-2.0"), vulns)
    assert f.report == {V("CVE-2019-13118")}
    assert len(wl["libxslt-2.0"]) == 2


@pytest.mark.parametrize("array_first", [False, True])
@freezegun.freeze_time("2018-02-28")
def test_merge_plain_until_independent_of_array_position(array_first):
    expired = '["libxslt-2.0"]\ncve = ["CVE-2015-9019"]\nuntil = "2018-02-01"\n'
    active = '["libxslt-2.0"]\ncve = ["CVE-2019-13118"]\n'
    order = [expired, active]
    order.insert(0 if array_first else 2, ARRAY_CVE_2)
    wl = Whitelist()
    for content in order:
        wl.merge(Whitelist.load(io.StringIO(content)))
    vulns = {V("CVE-2015-9019"), V("CVE-2017-2477"), V("CVE-2019-13118")}
    f = wl.find(Derive(name="libxslt-2.0"), vulns)
    # merged plain rule keeps the expired `until`, as on master
    assert f.report == {V("CVE-2015-9019"), V("CVE-2019-13118")}


def test_add_from_appends_next_to_plain_and_array_rules():
    wl = Whitelist.load(io.StringIO(PLAIN_CVE_1))
    wl.merge(Whitelist.load(io.StringIO(ARRAY_CVE_2)))
    d = Derive(name="libxslt-2.0")
    wl.add_from(Filtered(d, {V("CVE-2019-13118")}))
    plain, array, new = wl["libxslt-2.0"]
    assert plain.cve == {"CVE-2015-9019"}
    assert array.cve == {"CVE-2017-2477"}
    assert new.cve == {"CVE-2019-13118"}


@pytest.mark.parametrize(
    "content",
    [
        '[["foo-1.0.drv"]]\ncomment = "array"\n\n["foo-1.0"]\ncomment = "plain"\n',
        '["foo-1.0.drv"]\ncomment = "plain"\n\n[["foo-1.0"]]\ncomment = "array"\n',
    ],
)
def test_toml_table_and_array_of_tables_mixed_after_drv_strip(content):
    with pytest.raises(RuntimeError, match="table and array of tables"):
        Whitelist.load(io.StringIO(content))


@pytest.mark.parametrize("name", ["7zip", "0ad-0.0.26", "foo_bar", "foo-"])
@pytest.mark.parametrize("array", [False, True])
def test_toml_dump_bare_key_roundtrip(name, array):
    header = f'[["{name}"]]' if array else f'["{name}"]'
    wl = Whitelist.load(io.StringIO(f'{header}\ncve = ["CVE-2015-9019"]\n'))
    dumped = str(wl)  # toml writes such keys unquoted
    reloaded = Whitelist.load(io.StringIO(dumped))
    assert [r.cve for r in reloaded[name]] == [{"CVE-2015-9019"}]
    assert (name in reloaded.arrays) == array


@pytest.mark.parametrize("header", ["[ 7zip]", "[[ 7zip]]", "[7zip ]", "[[7zip ]]"])
def test_toml_bare_header_unexpected_space(header):
    with pytest.raises(RuntimeError, match="section header must"):
        Whitelist.load(io.StringIO(f'{header}\ncomment = "x"\n'))


def test_toml_plain_tables_same_selector_last_wins():
    wl = Whitelist.load(
        io.StringIO(
            '["foo-1.0.drv"]\ncomment = "first"\n\n["foo-1.0"]\ncomment = "last"\n'
        )
    )
    assert only(wl["foo-1.0"]).comment == ["last"]


@pytest.mark.parametrize(
    "content",
    [
        '["pkg"]\ncomment = "a"\n\n[["pkg"]]\ncomment = "b"\n',
        '[["pkg"]]\ncomment = "b"\n\n["pkg"]\ncomment = "a"\n',
    ],
)
def test_toml_table_and_array_of_tables_mixed(content):
    with pytest.raises(RuntimeError):
        Whitelist.load(io.StringIO(content))


@pytest.mark.parametrize(
    "content",
    [
        '[[libxslt-2.0]]\ncve = ["CVE-2015-9019"]\n',
        '[[python3.11]]\ncve = ["CVE-2015-9019"]\n',
        '["libxslt-2"]\ncomment = "ok"\n\n[[libxslt-2.0]]\ncve = ["CVE-2015-9019"]\n',
    ],
)
def test_toml_array_of_tables_missing_quote(content):
    with pytest.raises(RuntimeError, match="forgot quotes"):
        Whitelist.load(io.StringIO(content))


@pytest.mark.parametrize(
    "header", ['[[ "broken-section-1.1" ]]', '[["broken-section-1.1" ]]']
)
def test_toml_array_of_tables_header_unexpected_space(header):
    with pytest.raises(RuntimeError, match="section header must"):
        Whitelist.load(
            io.StringIO(f'{header}\ncomment = "whitespace confuses TOML parser"\n')
        )


def test_yaml_repeated_name_last_wins():
    wl = Whitelist.load(
        io.StringIO(
            """\
- name: libxslt-2.0
  cve: [CVE-2015-9019]
- name: libxslt-2.0
  cve: [CVE-2017-2477]
"""
        )
    )
    assert only(wl["libxslt-2.0"]).cve == {"CVE-2017-2477"}
