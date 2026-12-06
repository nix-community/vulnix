# vulnix - Nix(OS) vulnerability scanner

## SYNOPSIS

`vulnix` [`OPTIONS`] _--system_

`vulnix` [`OPTIONS`] _PATH_ _..._

## DESCRIPTION

`vulnix` searches Nix derivations together with its transitive closure for
vulnerable software versions as published in the NIST NVD. Affected
derivations are reported together with matching CVE identifiers.

The last argument specifies where to start the search and can be either:

* A derivation (e.g., _/nix/store/0123456789-program-1.0.drv_).
* An output file in the Nix store for which a deriver is known.
* A link into the Nix store (e.g. _result_).

Prior to scanning, parts of the NIST NVD database are fetched and parsed.  This
database copy is cached between `vulnix` invocations and checked in regular
intervals.

`vulnix` uses whitelists to mask certain combinations of packages and CVEs that
should not be reported.

## OPTIONS

* `-g`, `--guest`=<PATH>:
  Scan a foreign Nix installation rooted at <PATH>. Paths passed as positional
  arguments or with `--profile` must be absolute paths as seen inside the guest,
  such as _/nix/store/..._ or _/nix/var/nix/profiles/default_; they are not host
  paths. `--system` and `--gc-roots` likewise inspect the guest installation.

* `-S`, `--system`:
  Scans the current system defined as transitive closure of
  _/run/current-system_.

* `-G`, `--gc-roots`:
  Scans all active garbage collection roots. This option is of limited use since
  the scan will include all old system generations.

* `-p`, `--profile`=<PATH>:
  Scan a nix profile (eg: /nix/var/nix/profiles/per-user/$USER/profile,
  ~/.nix-profile).  These are typically created with `nix-env -i` or
  `nix profile install` (but not `nix build --profile`, which creates normal
  store paths that don't need this special handling).

* `-f`, `--from-file`=<FILE>:
  Scans derivations read from a file. Expects one derivation path
  like _/nix/store/*.drv_ per line.  Useful together with `-R`/`--no-requisites`,
  which means that exactly the specified derivations will be scanned.

* `-w`, `--whitelist`=<FILE> | <URL>:
  Loads a whitelist from the specified local path or URL. See
  vulnix-whitelist(5) for an explanation of the whitelist syntax. It is not an
  error if the path/URL does not exist. This option can be given multiple times.

* `-W`, `--write-whitelist`=<FILE>:
  Writes a new copy of the whitelist which contains all reported vulnerable
  package versions in addition to existing whitelist entries (those loaded
  with `-w`). This option can be used to evolve whitelists so that every
  vulnerable version gets reported only once. Note that expired whitelist
  entries (e.g., those where the date set with the `until` option has passed)
  will not be written into the new whitelist.

* `-r`, `--requisites` / `-R`, `--no-requisites`:
  Determines if the transitive closure of the specified paths should be
  computed and scanned or only the given pathnames. Defaults to `--requisites`.

* `-c`, `--cache-dir`=<DIRECTORY>:
  Puts cached NVD entries into <DIRECTORY>. The directory will be created if it
  does not exist. Defaults to _$XDG_CACHE_HOME/vulnix_ if `XDG_CACHE_HOME` is set
  to an absolute path, else _~/.cache/vulnix_.

* `-m`, `--mirror`=<URL>:
  Fetches NIST NVD updates from <URL>. Defaults to
  _https://nvd.nist.gov/feeds/json/cve/1.1/_.

* `--kev`, `--no-kev`:
  Enable support for the CISA Known Exploited Vulnerabilities catalog.
  Vulnerabilities known to be exploited in the wild are indicated with an
  exclamation mark (!).  A second exclamation mark (!!) indicates a
  known-exploited vulnerability past CISA's prescribed remediation date.
  Defaults to `--no-kev`.

* `-k`, `--kev-mirror`=<URL>:
  Fetches CISA KEV updates from <URL>. Defaults to
  _https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv_.

* `-j`, `--json`:
  Outputs affected package versions as JSON document. See [JSON output] below.

* `-s`, `--show-whitelisted`:
  Shows whitelisted results in addition to regular (non-whitelisted)
  results.

* `--min-cvss`=<SCORE>:
  Only reports CVEs with a CVSS v3 base score of at least <SCORE> (0 to 10),
  e.g. `--min-cvss 7` for HIGH and CRITICAL findings. CVEs without a CVSS v3
  score are always reported since their severity is unknown. Whitelists are
  applied first; the threshold then applies to reported and whitelisted CVEs
  alike, in the text output, the JSON output and the exit status. Derivations
  without any remaining CVE are left out. Cannot be combined with
  `--write-whitelist`.

* `-v`, `--verbose`:
  Prints additional pieces of information on _stderr_. This includes NVD
  updates, derivation paths and clickable links to CVE advisories. May be given
  twice for an extra level of debugging information.

* `-V`, `--version`:
  Prints program version and exits.

* `--help`:
  Prints options summary and exits.


## EXIT STATUS

Exit status are compatible with the [Nagios plugin development
guidelines](https://nagios-plugins.org/doc/guidelines.html) which means that it
can be directly used in the majority of monitoring systems.

`vulnix` exits 0 if no vulnerabilities are found. If all of the
shown vulnerabilities are whitelisted, it exits 1. Otherwise, found
vulnerabilities lead to exit status 2. Exit status 3 indicates an error
condition.

Note that exit status 1 may never occur if the `--show-whitelisted` option is
not given.

With `--min-cvss`, only CVEs that pass the threshold are taken into account.


## ENVIRONMENT

The following environment variables affect `vulnix`:

* XDG_CACHE_HOME:
  Determines the default cache directory as _$XDG_CACHE_HOME/vulnix_,
  per the XDG Base Directory Specification. Unset, empty or relative
  values are ignored and _~/.cache/vulnix_ is used instead.

* HOME:
  Determines the default cache directory when `XDG_CACHE_HOME` is unset,
  empty, or relative.

* PATH:
  Used to invoke up low-level Nix utilities like `nix-store`.


## FILES ##

`vulnix` maintains a cache dir located at _$XDG_CACHE_HOME/vulnix_ (or _~/.cache/vulnix_
if `XDG_CACHE_HOME` is not valid) by default.

The Nix store is assumed to be under _/nix/store_. This pathname is hardcoded.


## NOTES

### Patch detection

`vulnix` tries to detect patches for specific CVEs. These are automatically
excluded from reports.

The `patches` field of each derivation is scanned for names containing CVE
identifiers. If a single patch fixes multiple vulnerabilities, all relevant CVE
identifiers should be given in the patch name, separated by arbitrary
non-numerical characters. See [EXAMPLES] below.

### JSON output

When invoked with `--json`, a JSON document consisting of a list of dicts is
written to stdout. Each list item is an affected derivation and contains the
following keys:

- _name_ - package name and version
- _pname_ - package name without version
- _version_ - version only
- _affected_by_ - list of applicable CVE identifiers
- _whitelisted_ - list of CVE identifiers which are masked by whitelist entries
- _derivation_ - pathname of the scanned derivation file
- _cvssv3_basescore_ - dict of CVSS v3 impact base scores for each CVE found

## BUGS

Invoking `vulnix` with an empty cache directory can take quite a while since it
needs to download and process NIST NVD archives of the last 5 years. Once
initialized, only changed entries are fetched.

The cache directory grows slowly but steadily as there new CVE advisories added
on an ongoing basis.

## COMPATIBILITY

`vulnix` is known to parse derivation files created by `Nix` versions up
to 2.3.


## EXAMPLES

Is my NixOS system vulnerable?

```
vulnix --system
```

Scan the output of nix-build(1) for dependencies with security advisories:

```
nix-build ... -o result
vulnix result
```

Report advisories for a derivation and its transitive closure as structured
JSON document:

```
vulnix -j /nix/store/cm0lrdrf6crb5v38iyygfsbzvivpmh6w-python3-3.6.4.drv
```

Report all advisories affecting the NixOS base install with whitelisting of
formerly known vulnerabilities and creation of an updated whitelist (a.k.a.
vulnerability roundup):

```
nix-build -I nixpkgs=. nixos/release-combined.nix
vulnix -j \
  -w https://raw.githubusercontent.com/ckauhaus/nixos-vulnerability-roundup/master/whitelists/master.toml \
  -W whitelist-master-new.toml \
  result
```

An excerpt from a derivation source which applies a patch against CVE-2018-9055.
Note the **name** attribute which contains an CVE identifier:

```
patches = [
  (fetchpatch {
    name = "CVE-2018-9055.patch";
    url = http://paste.opensuse.org/view/raw/330751ce;
    sha256 = "0m798m6c4v9yyhql7x684j5kppcm6884n1rrb9ljz8p9aqq2jqnm";
  })
];
```

If the patch fixes two vulnerabilities, it could be named
_CVE-2018-9055+CVE-2018-9600.patch_, for example.


## SEE ALSO

vulnix-whitelist(5), nix-store(1), nix-build(1),
[NIST NVD](https://nvd.nist.gov),
[Nix](https://nixos.org/nix/)
