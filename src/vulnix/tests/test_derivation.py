import json
import os
import tempfile
from pathlib import Path

import pytest

from vulnix.derivation import Derive, SkipDrv, load, split_name
from vulnix.nvd import NVD
from vulnix.vulnerability import Node, Vulnerability

V = Vulnerability


def drv(fixture):
    fixtures_path = Path(os.path.dirname(os.path.realpath(__file__))) / "fixtures"
    return load((fixtures_path / f"{fixture}.drv").as_posix())


def test_load_drv_explicit_version():
    d = drv("cyrus-sasl-2.5.10")
    assert d.pname == "cyrus-sasl"
    assert d.version == "2.5.10"


def test_should_not_load_arbitrary_code():
    with tempfile.NamedTemporaryFile(prefix="security_breach") as b:
        with tempfile.NamedTemporaryFile(prefix="evil_eval", mode="w") as f:
            print(
                f"""
Derive(envVars={{'name': str((lambda: open('{b.name}', 'w').write('shellcode'))())}})
""",
                file=f,
            )
            f.flush()
            with pytest.raises(NameError):
                load(f.name)
            assert os.path.getsize(b.name) == 0


def test_load_drv_with_non_utf8_bytes():
    # .drv files can legitimately contain non-UTF-8 bytes (e.g. embedded
    # builder script content), and load() must not choke on them.
    d = drv("non-utf8-1")
    assert d.name == "non-utf8-1"


def test_split_name():
    assert split_name("network-2.6.3.2-r1.cabal") == ("network", "2.6.3.2-r1.cabal")
    assert split_name("python2.7-pytest-runner-2.6.2.drv") == (
        "python2.7-pytest-runner",
        "2.6.2",
    )
    assert split_name("hook.drv") == ("hook", None)


def test_split_nameversion():
    d = Derive(envVars={"name": "bundler-1.10.5-0"})
    assert d.pname == "bundler"
    assert d.version == "1.10.5-0"


def test_split_name_noversion():
    with pytest.raises(SkipDrv):
        Derive(envVars={"name": "hook"})


def test_read_version_from_environment_variables():
    d1 = drv("xercesc-3.2.3")
    assert d1.name == "xercesc"
    assert d1.version == "3.2.3"

    d2 = Derive(envVars={"name": "test", "version": "1.2.3"})
    assert d2.version == "1.2.3"


def test_guess_cves_from_direct_patches_bzip2():
    deriv = drv("bzip2-1.0.6.0.1")
    assert {"CVE-2016-3189"} == deriv.applied_patches()


def test_guess_cves_from_fetchpatch():
    deriv = drv("cpio-2.12")
    assert {"CVE-2015-1197", "CVE-2016-2037"} == deriv.applied_patches()


def test_patches_with_multiple_cves():
    deriv = drv("audiofile-0.3.6")
    assert {
        "CVE-2015-7747",
        "CVE-2017-6827",
        "CVE-2017-6828",
        "CVE-2017-6829",
        "CVE-2017-6830",
        "CVE-2017-6831",
        "CVE-2017-6832",
        "CVE-2017-6833",
        "CVE-2017-6834",
        "CVE-2017-6835",
        "CVE-2017-6836",
        "CVE-2017-6837",
        "CVE-2017-6838",
        "CVE-2017-6839",
    } == deriv.applied_patches()


def test_check_returns_cves(nvd):
    """Test for CVE-2016-9844 which is listed but has a patch."""
    nvd.update()
    d = drv("transmission-1.91")
    assert d.check(nvd) == {
        V("CVE-2010-0748", cvssv3=9.8),
    }


def test_ignore_patched_cves_during_check(nvd):
    """Test for CVE-2016-9844 which is listed but has a patch."""
    nvd.update()
    d = drv("unzip-6.0")
    assert set() == d.check(nvd)


def test_ordering():
    assert Derive(name="python-2.7.14") == Derive(name="python-2.7.14")
    assert Derive(name="python-2.7.14") != Derive(name="python-2.7.13")
    assert Derive(name="coreutils-8.29") < Derive(name="patch-2.7.6")
    assert Derive(name="python-2.7.5") >= Derive(name="patch-2.7.6")
    assert Derive(name="python-2.7.6") > Derive(name="patch-2.7.6")
    assert Derive(name="python-2.7.14") > Derive(name="python-2.7.13")
    assert Derive(name="patch-2.7.14") <= Derive(name="python-2.7.13")
    assert Derive(name="python-2.7.13") <= Derive(name="python-2.7.14")
    assert Derive(name="openssl-1.0.1d") < Derive(name="openssl-1.0.1e")


def test_structured_attrs():
    d = drv("structured-attrs-1")
    assert d.name == "structured-attrs-1"


def test_structured_attrs_patches():
    d = Derive(
        envVars={
            "__json": json.dumps(
                {
                    "name": "gzip-1.14",
                    "patches": [
                        "/nix/store/xvb1kzbc6wmjqkhb19ab4fpf9ypfz2v2-CVE-2026-41991.patch",
                        "/nix/store/m6xdsc3l2fzl9y8ijhf4hq2x2yv3fh9a-fix-build.patch",
                    ],
                }
            )
        }
    )
    assert {"CVE-2026-41991"} == d.applied_patches()


@pytest.mark.parametrize(
    "patches, expected",
    [
        (None, set()),
        ([None], set()),
        ([1, True, {}], set()),
        ([["/nix/store/abc-CVE-2026-41991.patch"], None], {"CVE-2026-41991"}),
    ],
)
def test_structured_attrs_patches_not_strings(patches, expected):
    d = Derive(
        envVars={"__json": json.dumps({"name": "gzip-1.14", "patches": patches})}
    )
    assert expected == d.applied_patches()


def test_product_candidates():
    assert ["linux-kernel", "linux_kernel"] == list(
        Derive(name="linux-kernel-4.0").product_candidates()
    )
    assert [
        "Email-Address",
        "Email_Address",
        "email-address",
        "email_address",
    ] == list(Derive(name="Email-Address-1").product_candidates())


class FakeNVD(NVD):
    """NVD with the given vulnerabilities, without a database."""

    def __init__(self, *vulns):
        # pylint: disable=super-init-not-called
        self.vulns = vulns

    def by_product(self, product):
        return [v for v in self.vulns if any(n.product == product for n in v.nodes)]


def test_check_uses_nvd_product_name():
    nvd = FakeNVD(V("CVE-2025-0001", [Node("nodejs", "node.js", ["<24.12.0"])]))
    assert {V("CVE-2025-0001")} == Derive(name="nodejs-slim-24.11.0").check(nvd)
    assert set() == Derive(name="nodejs-slim-24.12.0").check(nvd)


def test_check_nvd_product_name_needs_vendor():
    nvd = FakeNVD(V("CVE-2021-32050", [Node("mongodb", "node.js", ["<5.8.0"])]))
    assert set() == Derive(name="nodejs-slim-5.0.0").check(nvd)


def test_check_nvd_product_name_in_addition_to_package_name():
    nvd = FakeNVD(
        V("CVE-2023-0493", [Node("btcpayserver", "btcpay_server", ["<1.7.5"])]),
        V("CVE-2023-0747", [Node("btcpayserver", "btcpayserver", ["<1.7.6"])]),
    )
    assert {V("CVE-2023-0493"), V("CVE-2023-0747")} == Derive(
        name="btcpayserver-1.7.0"
    ).check(nvd)


def test_check_nvd_product_name_ignores_patched_cves():
    nvd = FakeNVD(V("CVE-2025-0001", [Node("python", "python", ["<3.14.1"])]))
    d = Derive(name="python3-3.14.0", patches="/nix/store/abc-CVE-2025-0001.patch")
    assert set() == d.check(nvd)
