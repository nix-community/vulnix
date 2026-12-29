# pylint: disable=invalid-name, eval-used

import functools
import json
import logging
import re

from .products import NVD_PRODUCTS
from .utils import compare_versions

_log = logging.getLogger(__name__)


class SkipDrv(RuntimeError):
    """This derivation cannot be treated as package."""

    # pylint: disable=unnecessary-pass
    pass


# see parseDrvName built-in Nix function
# https://nixos.org/nix/manual/#ssec-builtins
R_VERSION = re.compile(r"^(\S+?)-([0-9]\S*)$")


def split_name(fullname):
    """Returns the pure package name and version of a derivation."""
    if fullname.endswith(".drv"):
        fullname = fullname[:-4]
    m = R_VERSION.match(fullname)
    if m:
        return m.group(1), m.group(2)
    return fullname, None


def load(path):
    # .drv files can legitimately contain non-UTF-8 bytes (e.g. embedded
    # builder script content, arbitrary env var values). errors="replace"
    # keeps those from aborting the eval below: "surrogateescape" would
    # decode cleanly here, but the resulting lone surrogates can't be
    # re-encoded by eval()'s own UTF-8 pass, which just trades this
    # UnicodeDecodeError for an equally fatal UnicodeEncodeError.
    with open(path, encoding="utf-8", errors="replace") as f:
        d_obj = eval(f.read(), {"__builtins__": {}, "Derive": Derive}, {})
    _log.debug("Loading drv %s", d_obj.name)
    d_obj.store_path = path
    return d_obj


def destructure(env):
    """Decodes Nix 2.0 __structuredAttrs."""
    return json.loads(env["__json"])


def flatten_strings(value):
    """Yields the strings in a value that can be a nested list.

    Without __structuredAttrs, Nix flattens nested lists into the
    environment variable and makes `null` an empty string.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from flatten_strings(v)


IGNORE_EXT = {
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.lz",
    ".tgz",
    ".zip",
    ".gem",
    ".patch",
    ".patch.gz",
    ".patch.xz",
    ".diff",
}


@functools.total_ordering
class Derive:
    """Nix derivation as found as .drv files in the Nix store."""

    store_path = None

    def __init__(
        self,
        _outputs=None,
        _inputDrvs=None,
        _inputSrcs=None,
        _system=None,
        _builder=None,
        _args=None,
        envVars=None,
        _derivations=None,
        name=None,
        patches=None,
    ):
        """Create a derivation from a .drv file.

        The derivation files are just accidentally Python-syntax, but
        hey! :-)
        """
        if envVars is None:
            envVars = {}
        envVars = dict(envVars)
        self.name = name or envVars.get("name")
        if not self.name:
            self.name = destructure(envVars)["name"]
        for e in IGNORE_EXT:
            if self.name.endswith(e):
                raise SkipDrv()

        self.pname, self.version = split_name(self.name)
        if self.version is None and "version" in envVars:
            self.version = envVars["version"]

        if not self.version:
            raise SkipDrv()
        self.patches = patches or envVars.get("patches", "")
        if not self.patches and "__json" in envVars:
            # With __structuredAttrs, `patches` is a list in __json.
            p = destructure(envVars).get("patches")
            self.patches = " ".join(flatten_strings(p))

    def __repr__(self):
        return f"<Derive({repr(self.name)})>"

    def __eq__(self, other):
        if not isinstance(other, self.__class__):
            return NotImplementedError()
        return self.name == other.name and self.patches == other.patches

    def __hash__(self):
        return hash(self.name)

    def __lt__(self, other):
        if self.pname < other.pname:
            return True
        if self.pname > other.pname:
            return False
        return compare_versions(self.version, other.version) == -1

    def __gt__(self, other):
        if self.pname > other.pname:
            return True
        if self.pname < other.pname:
            return False
        return compare_versions(self.version, other.version) == 1

    def product_candidates(self):
        """Return product name variations in order of preference."""
        underscore = self.pname.replace("-", "_")
        c = [self.pname, underscore, self.pname.lower(), underscore.lower()]
        yield c[0]
        for i in range(1, len(c)):
            if c[i] not in c[0:i]:
                yield c[i]

    def check(self, nvd):
        affected_by = set()
        patched_cves = self.applied_patches()
        for pname in self.product_candidates():
            for vuln in nvd.affected(pname, self.version):
                if vuln.cve_id not in patched_cves:
                    affected_by.add(vuln)
            if affected_by:
                # don't try further product candidates
                break
        # NVD can use several names for one product, so these are always checked
        for vendor, product in NVD_PRODUCTS.get(self.pname, []):
            for vuln in nvd.affected(product, self.version, vendor):
                if vuln.cve_id not in patched_cves:
                    affected_by.add(vuln)
        return affected_by

    R_CVE = re.compile(r"CVE-\d{4}-\d+", flags=re.IGNORECASE)

    def applied_patches(self):
        """Guess which CVEs are patched from patch names."""
        return set(m.group(0).upper() for m in self.R_CVE.finditer(self.patches))
