import datetime
import json

import pytest
from click import unstyle
from conftest import load

from vulnix.derivation import Derive
from vulnix.kev import FakeKEV
from vulnix.output import Filtered, fmt_vuln, output, output_json, output_text
from vulnix.vulnerability import Vulnerability
from vulnix.whitelist import WhitelistRule

V = Vulnerability


@pytest.fixture(name="deriv")
def fixture_deriv():
    d = Derive(name="test-0.2")
    d.store_path = "/nix/store/zsawgflc1fq77ijjzb1369zi6kxnc36j-test-0.2"
    return (
        d,
        {
            V("CVE-2018-0001"),
            V("CVE-2018-0002"),
            V("CVE-2018-0003", cvssv3=9.8),
        },
    )


@pytest.fixture(name="deriv1")
def fixture_deriv1():
    return (Derive(name="foo-1"), {V("CVE-2018-0004"), V("CVE-2018-0005")})


@pytest.fixture(name="deriv2")
def fixture_deriv2():
    return (Derive(name="bar-2"), {V("CVE-2018-0006", cvssv3=5.0)})


@pytest.fixture(name="filt")
def fixture_filt(deriv):
    return Filtered(*deriv)


@pytest.fixture(name="items")
def fixture_items(deriv, deriv1, deriv2):
    return [Filtered(*deriv), Filtered(*deriv1), Filtered(*deriv2)]


def test_init(deriv):
    f = Filtered(*deriv)
    assert f.report == {V("CVE-2018-0001"), V("CVE-2018-0002"), V("CVE-2018-0003")}
    assert not f.masked


def test_add_unspecific_rule(deriv):
    f = Filtered(*deriv)
    f.add(WhitelistRule(pname="test", version="1.2"))
    assert not f.report


def test_add_rule_with_cves(filt):
    filt.add(WhitelistRule(pname="test", version="1.2", cve={"CVE-2018-0001"}))
    assert filt.report == {V("CVE-2018-0002"), V("CVE-2018-0003")}
    assert filt.masked == {V("CVE-2018-0001")}


def test_add_temporary_whitelist(filt):
    assert not filt.until
    filt.add(WhitelistRule(pname="test", version="1.2", until="2018-03-05"))
    assert filt.until == datetime.date(2018, 3, 5)


@pytest.fixture(name="wl_items")
def fixture_wl_items(items):
    # makes deriv1 list only one CVE
    items[1].add(WhitelistRule(cve={"CVE-2018-0004"}, issue_url="https://tracker/4"))
    # makes deriv2 disappear completely
    items[2].add(WhitelistRule(pname="bar", comment="irrelevant"))
    return items


def test_output_text(wl_items, capsys):
    kev = FakeKEV({})
    output_text(wl_items, kev, show_whitelisted=True)
    assert (
        capsys.readouterr().out
        == """\
2 derivations with active advisories

------------------------------------------------------------------------
foo-1

CVE                                                CVSSv3
https://nvd.nist.gov/vuln/detail/CVE-2018-0005
https://nvd.nist.gov/vuln/detail/CVE-2018-0004  [whitelisted]

Issue(s):
https://tracker/4

------------------------------------------------------------------------
test-0.2

/nix/store/zsawgflc1fq77ijjzb1369zi6kxnc36j-test-0.2
CVE                                                CVSSv3
https://nvd.nist.gov/vuln/detail/CVE-2018-0003     9.8
https://nvd.nist.gov/vuln/detail/CVE-2018-0001
https://nvd.nist.gov/vuln/detail/CVE-2018-0002

------------------------------------------------------------------------
bar-2

CVE                                                CVSSv3
https://nvd.nist.gov/vuln/detail/CVE-2018-0006     5.0  [whitelisted]

Comment:
* irrelevant
"""
    )


def test_output_json(wl_items, capsys):
    kev = FakeKEV({})
    output_json(wl_items, kev)
    assert json.loads(capsys.readouterr().out) == [
        {
            "affected_by": ["CVE-2018-0005"],
            "derivation": None,
            "name": "foo-1",
            "pname": "foo",
            "version": "1",
            "whitelisted": ["CVE-2018-0004"],
            "cvssv3_basescore": {},
            "known_exploited": [],
            "known_exploited_due_date": {},
            "description": {},
        },
        {
            "affected_by": ["CVE-2018-0001", "CVE-2018-0002", "CVE-2018-0003"],
            "derivation": "/nix/store/zsawgflc1fq77ijjzb1369zi6kxnc36j-test-0.2",
            "name": "test-0.2",
            "pname": "test",
            "version": "0.2",
            "whitelisted": [],
            "cvssv3_basescore": {
                "CVE-2018-0003": 9.8,
            },
            "known_exploited": [],
            "known_exploited_due_date": {},
            "description": {},
        },
    ]


def test_exitcode(items, capsys):
    kev = FakeKEV({})
    assert output([], kev, json_output=True) == 0
    # something to report
    assert output(items, kev) == 2
    # everything masked
    for i in items:
        i.add(WhitelistRule(pname=i.derivation.pname))
    assert output(items, kev) == 0
    assert output(items, kev, show_whitelisted=True) == 1
    capsys.readouterr()  # swallow stdout/stderr: it doesn't matter here


def test_description():
    v = Vulnerability.parse(load("CVE-2010-0748"))
    kev = FakeKEV({})
    assert unstyle(fmt_vuln(v, kev, show_description=True)) == (
        "https://nvd.nist.gov/vuln/detail/CVE-2010-0748              "
        "Transmission before 1.92 allows an attacker to cause a denial of "
        "service (crash) or possibly have other unspecified impact via a "
        "large number of tr arguments in a magnet link."
    )


def test_description_json(capsys):
    d = Derive(name="test-0.2")
    v = Vulnerability.parse(load("CVE-2010-0748"))
    kev = FakeKEV({})
    output_json([Filtered(d, {v})], kev)
    assert json.loads(capsys.readouterr().out) == [
        {
            "affected_by": ["CVE-2010-0748"],
            "cvssv3_basescore": {},
            "derivation": None,
            "description": {
                "CVE-2010-0748": "Transmission before 1.92 allows an "
                "attacker to cause a denial of service "
                "(crash) or possibly have other unspecified "
                "impact via a large number of tr arguments "
                "in a magnet link."
            },
            "known_exploited": [],
            "known_exploited_due_date": {},
            "name": "test-0.2",
            "pname": "test",
            "version": "0.2",
            "whitelisted": [],
        }
    ]


def test_output_text_fresh_kev(deriv2, capsys):
    kev = FakeKEV({"CVE-2018-0006": "9998-01-02"})
    output_text([Filtered(*deriv2)], kev)
    assert (
        capsys.readouterr().out
        == """\
1 derivations with active advisories

------------------------------------------------------------------------
bar-2

CVE                                                CVSSv3
https://nvd.nist.gov/vuln/detail/CVE-2018-0006     5.0!
"""
    )


def test_output_text_old_kev(deriv2, capsys):
    kev = FakeKEV({"CVE-2018-0006": "2000-01-02"})
    output_text([Filtered(*deriv2)], kev)
    assert (
        capsys.readouterr().out
        == """\
1 derivations with active advisories

------------------------------------------------------------------------
bar-2

CVE                                                CVSSv3
https://nvd.nist.gov/vuln/detail/CVE-2018-0006     5.0!!
"""
    )


@pytest.fixture(name="scored_items")
def fixture_scored_items():
    return [
        Filtered(Derive(name="low-1"), {V("CVE-2018-0010", cvssv3=6.9)}),
        Filtered(
            Derive(name="mixed-2"),
            {
                V("CVE-2018-0011", cvssv3=4.3),
                V("CVE-2018-0012", cvssv3=7.0),
                V("CVE-2018-0013"),  # no CVSS v3 score
            },
        ),
    ]


def test_min_cvss_text(scored_items, capsys):
    kev = FakeKEV({})
    assert output(scored_items, kev, min_cvss=7.0) == 2
    assert (
        capsys.readouterr().out
        == """\
1 derivations with active advisories
1 derivations left out due to --min-cvss

------------------------------------------------------------------------
mixed-2

CVE                                                CVSSv3
https://nvd.nist.gov/vuln/detail/CVE-2018-0012     7.0
https://nvd.nist.gov/vuln/detail/CVE-2018-0013
"""
    )
    # the passed items are not modified
    assert len(scored_items[1].report) == 3


def test_min_cvss_json(scored_items, capsys):
    kev = FakeKEV({})
    assert output(scored_items, kev, json_output=True, min_cvss=7.0) == 2
    assert json.loads(capsys.readouterr().out) == [
        {
            "affected_by": ["CVE-2018-0012", "CVE-2018-0013"],
            "cvssv3_basescore": {"CVE-2018-0012": 7.0},
            "derivation": None,
            "description": {},
            "known_exploited": [],
            "known_exploited_due_date": {},
            "name": "mixed-2",
            "pname": "mixed",
            "version": "2",
            "whitelisted": [],
        }
    ]


def test_min_cvss_nothing_left(scored_items, capsys):
    kev = FakeKEV({})
    assert output(scored_items, kev, min_cvss=10.0) == 2  # unscored CVE stays
    capsys.readouterr()
    assert output(scored_items[:1], kev, min_cvss=7.0) == 0
    assert capsys.readouterr().out == "1 derivations left out due to --min-cvss\n"
    assert output(scored_items[:1], kev, json_output=True, min_cvss=7.0) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_min_cvss_whitelisted(scored_items, capsys):
    kev = FakeKEV({})
    scored_items[0].add(WhitelistRule(pname="low"))
    scored_items[1].add(WhitelistRule(cve={"CVE-2018-0012", "CVE-2018-0013"}))
    # without threshold: CVE-2018-0011 is still reported
    assert output(scored_items, kev) == 2
    # with threshold: only whitelisted CVEs at or above 7.0 (or unscored) remain
    assert output(scored_items, kev, min_cvss=7.0) == 0
    assert output(scored_items, kev, show_whitelisted=True, min_cvss=7.0) == 1
    capsys.readouterr()
    rc = output(
        scored_items, kev, json_output=True, show_whitelisted=True, min_cvss=7.0
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert [(d["name"], d["affected_by"], d["whitelisted"]) for d in out] == [
        ("mixed-2", [], ["CVE-2018-0012", "CVE-2018-0013"])
    ]
    # whitelisted CVEs below the threshold do not count either
    assert output(scored_items[:1], kev, show_whitelisted=True, min_cvss=7.0) == 0
    capsys.readouterr()


def test_min_cvss_drops_rules_of_dropped_cves(scored_items, capsys):
    kev = FakeKEV({})
    item = scored_items[1]
    item.add(
        WhitelistRule(
            pname="mixed",
            cve={"CVE-2018-0011"},
            issue_url="https://tracker/11",
            comment="low severity",
        )
    )
    # CVE-2018-0011 is whitelisted but below the threshold: its rule must not
    # be shown under the CVEs which are still reported
    assert output([item], kev, show_whitelisted=True, min_cvss=7.0) == 2
    out = capsys.readouterr().out
    assert "CVE-2018-0011" not in out
    assert "https://tracker/11" not in out
    assert "low severity" not in out
    # a rule which still matches a whitelisted CVE is kept
    item.add(
        WhitelistRule(
            pname="mixed",
            cve={"CVE-2018-0012"},
            issue_url="https://tracker/12",
            comment="mitigated",
        )
    )
    assert output([item], kev, show_whitelisted=True, min_cvss=7.0) == 2
    out = capsys.readouterr().out
    assert "https://tracker/12" in out
    assert "mitigated" in out
    assert "https://tracker/11" not in out
    assert "low severity" not in out
    # the passed item keeps all of its rules
    assert len(item.rules) == 2


def test_min_cvss_package_rule_needs_masked_cves(capsys):
    kev = FakeKEV({})
    item = Filtered(Derive(name="low-1"), {V("CVE-2018-0010", cvssv3=6.9)})
    item.add(WhitelistRule(pname="low", comment="whole package"))
    assert output([item], kev, show_whitelisted=True, min_cvss=7.0) == 0
    assert "whole package" not in capsys.readouterr().out
    assert output([item], kev, show_whitelisted=True, min_cvss=6.0) == 1
    assert "whole package" in capsys.readouterr().out


def test_output_json_kev(deriv2, capsys):
    kev = FakeKEV({"CVE-2018-0006": "2020-01-02"})
    output_json([Filtered(*deriv2)], kev)
    assert json.loads(capsys.readouterr().out) == [
        {
            "affected_by": ["CVE-2018-0006"],
            "cvssv3_basescore": {
                "CVE-2018-0006": 5.0,
            },
            "derivation": None,
            "description": {},
            "known_exploited": ["CVE-2018-0006"],
            "known_exploited_due_date": {"CVE-2018-0006": "2020-01-02"},
            "name": "bar-2",
            "pname": "bar",
            "version": "2",
            "whitelisted": [],
        }
    ]
