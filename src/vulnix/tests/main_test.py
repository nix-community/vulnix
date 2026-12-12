import json
from unittest import mock

import pytest
from click.testing import CliRunner

from vulnix.derivation import Derive
from vulnix.main import main
from vulnix.vulnerability import Vulnerability as V


@pytest.fixture(name="fake_scan")
def fixture_fake_scan(monkeypatch):
    """Let `main` find two derivations without touching Nix or the NVD."""
    affected = {
        Derive(name="low-1"): {V("CVE-2018-0010", cvssv3=6.9)},
        Derive(name="high-2"): {V("CVE-2018-0011", cvssv3=9.8), V("CVE-2018-0012")},
    }
    monkeypatch.setattr("vulnix.main.NVD", mock.MagicMock())
    monkeypatch.setattr("vulnix.main.Store", mock.MagicMock())
    monkeypatch.setattr("vulnix.main.run", lambda *_: affected)


@pytest.mark.parametrize(
    ("option", "parameter"),
    [(None, "'[PATH]...'"), ("--profile", "'-p' / '--profile'")],
)
def test_cli_validation_allows_guest_paths(tmp_path, option, parameter):
    missing = str(tmp_path / "missing")
    scan_args = [missing] if option is None else [option, missing]
    runner = CliRunner()

    result = runner.invoke(main, ["--version", *scan_args])

    assert result.exit_code == 2
    assert f"Invalid value for {parameter}" in result.output
    assert f"Path '{missing}' does not exist." in result.output

    result = runner.invoke(main, ["--guest", str(tmp_path), "--version", *scan_args])

    assert result.exit_code == 0
    assert result.output.startswith("vulnix ")


def test_missing_guest_profile_fails_scan(tmp_path, caplog):
    runner = CliRunner()

    result = runner.invoke(main, ["--guest", str(tmp_path), "--profile", "/missing"])

    assert result.exit_code == 2
    assert "profile `/missing` does not exist" in caplog.text


@pytest.mark.usefixtures("fake_scan")
def test_min_cvss(tmp_path):
    runner = CliRunner()

    result = runner.invoke(main, ["--json", "--min-cvss", "7", str(tmp_path)])
    assert result.exit_code == 2
    report = json.loads(result.stdout)
    assert [(d["name"], d["affected_by"]) for d in report] == [
        ("high-2", ["CVE-2018-0011", "CVE-2018-0012"])
    ]

    result = runner.invoke(main, ["--min-cvss", "9.9", str(tmp_path)])
    assert result.exit_code == 2  # CVE-2018-0012 has no CVSS v3 score
    assert "1 derivations with active advisories" in result.stdout
    assert "1 derivations left out due to --min-cvss" in result.stdout
    assert "CVE-2018-0011" not in result.stdout
    assert "CVE-2018-0012" in result.stdout


@pytest.mark.usefixtures("fake_scan")
@pytest.mark.parametrize("score", ["-1", "10.1", "nan", "inf", "-inf"])
def test_min_cvss_range(tmp_path, score):
    result = CliRunner().invoke(main, ["--min-cvss", score, str(tmp_path)])
    assert result.exit_code == 2
    assert "Invalid value for '--min-cvss'" in result.output


@pytest.mark.parametrize("score", ["-1", "nan"])
def test_min_cvss_range_checked_before_version(score):
    result = CliRunner().invoke(main, ["--version", "--min-cvss", score])
    assert result.exit_code == 2
    assert "Invalid value for '--min-cvss'" in result.output


@pytest.mark.parametrize("score", ["0", "10"])
def test_min_cvss_range_bounds(score):
    result = CliRunner().invoke(main, ["--version", "--min-cvss", score])
    assert result.exit_code == 0


@pytest.mark.usefixtures("fake_scan")
def test_min_cvss_conflicts_with_write_whitelist(tmp_path):
    wl = tmp_path / "wl.toml"
    result = CliRunner().invoke(
        main, ["--min-cvss", "7", "--write-whitelist", str(wl), str(tmp_path)]
    )
    assert result.exit_code == 2
    assert "--min-cvss cannot be combined with --write-whitelist" in result.output
    assert not wl.exists()


def test_write_whitelist_unwritable(tmp_path):
    result = CliRunner().invoke(main, ["--write-whitelist", str(tmp_path), "."])
    assert result.exit_code == 2
    assert "Invalid value for '-W' / '--write-whitelist'" in result.output


@pytest.mark.usefixtures("fake_scan")
def test_write_whitelist(tmp_path):
    wl = tmp_path / "wl.toml"
    result = CliRunner().invoke(main, ["--write-whitelist", str(wl), str(tmp_path)])
    assert result.exit_code == 2
    assert "low-1" in wl.read_text()
