import copy
import functools
import json
from operator import attrgetter

import click


def fmt_vuln(v, kev, show_description=False):
    cvssv3 = str(v.cvssv3 or "")
    cvssv3 += "!" if kev.is_known_exploited(v.cve_id) else ""
    cvssv3 += "!" if kev.is_past_due(v.cve_id) else ""

    out = f"https://nvd.nist.gov/vuln/detail/{v.cve_id:17} {cvssv3:<8} "
    if show_description:
        # Show the description in a different color as they can run over the
        # line length, and this makes distinguishing them from the next entry
        # easy.
        out += click.style(v.description or "", fg="cyan")
    return out.rstrip()


def vuln_sort_key(v):
    """Sort by CVSSv3 descending and CVE_ID ascending."""
    return (-v.cvssv3, v)


class Filtered:
    """Derivation with whitelist filtering applied.

    Initially, all CVEs are in the `report` set. When whitelist rules
    are added via `add()`, matching CVEs are moved into the `masked`
    set. Output formatting depends on which of these sets have any
    members.
    """

    until = None

    def __init__(self, derivation, vulnerabilities):
        self.derivation = derivation
        self.rules = []
        self.report = vulnerabilities
        self.masked = set()

    def __repr__(self):
        return (
            f"<Filtered({self.derivation.pname}, {self.rules}, "
            f"{len(self.report)}, {len(self.masked)})>"
        )

    def add(self, wl_rule):
        self.rules.append(wl_rule)
        if wl_rule.until:
            if not self.until or self.until > wl_rule.until:
                self.until = wl_rule.until
        if wl_rule.cve:
            for _r in wl_rule.cve:
                mask = set(vuln for vuln in self.report if vuln.cve_id in wl_rule.cve)
                self.report -= mask
                self.masked |= mask
        else:
            self.masked |= self.report
            self.report = set()

    def print(self, kev, show_masked=False, show_description=False):
        if not self.report and not show_masked:
            return
        d = self.derivation
        wl = not self.report

        click.secho(f"\n{'-' * 72}", dim=wl)
        click.secho(f"{d.name}\n", fg="yellow", bold=True, dim=wl)
        if d.store_path:
            click.secho(d.store_path, fg="magenta", dim=wl)

        click.secho(
            f"{'CVE':50} {'CVSSv3':<8} {'Description' if show_description else ''}".rstrip(),
            dim=wl,
        )
        for v in sorted(self.report, key=vuln_sort_key):
            click.echo(fmt_vuln(v, kev, show_description))
        if show_masked:
            for v in sorted(self.masked, key=vuln_sort_key):
                click.secho(
                    f"{fmt_vuln(v, kev, show_description)}  [whitelisted]", dim=True
                )

        issues = functools.reduce(set.union, (r.issue_url for r in self.rules), set())
        if issues:
            click.secho("\nIssue(s):", fg="cyan", dim=wl)
            for url in issues:
                click.secho(url, fg="cyan", dim=wl)
        for rule in self.rules:
            if rule.comment:
                click.secho("\nComment:", fg="blue", dim=wl)
                for comment in rule.comment:
                    click.secho("* " + comment, fg="blue", dim=wl)


def passes_min_cvss(v, min_cvss):
    """Does `v` pass the `--min-cvss` threshold?

    CVEs without a CVSS v3 base score (stored as 0.0) always pass: their
    severity is unknown, so the threshold must not hide them.
    """
    return not v.cvssv3 or v.cvssv3 >= min_cvss


def filter_min_cvss(items, min_cvss):
    """Drops CVEs scoring below `min_cvss` from reported and whitelisted CVEs.

    Whitelist rules are kept only if they still match a remaining masked
    CVE, so that their issue URLs and comments do not show up for CVEs they
    do not cover.

    Returns new `Filtered` items (the passed ones are left untouched) and
    the number of derivations which have been left out because none of
    their CVEs passes the threshold.
    """
    res = []
    for i in items:
        f = copy.copy(i)
        f.report = {v for v in i.report if passes_min_cvss(v, min_cvss)}
        f.masked = {v for v in i.masked if passes_min_cvss(v, min_cvss)}
        masked_ids = {v.cve_id for v in f.masked}
        f.rules = [r for r in i.rules if (r.cve & masked_ids if r.cve else f.masked)]
        f.until = min((r.until for r in f.rules if r.until), default=None)
        if f.report or f.masked:
            res.append(f)
    return res, len(items) - len(res)


def echo_below_min_cvss(count):
    if count:
        click.secho(f"{count} derivations left out due to --min-cvss", fg="blue")


def output_text(
    vulns, kev, show_whitelisted=False, show_description=False, below_min_cvss=0
):
    report = [v for v in vulns if v.report]
    wl = [v for v in vulns if not v.report]

    if not report and not show_whitelisted:
        if wl:
            click.secho(
                f"Nothing to show, but {len(wl)} left out due to whitelisting",
                fg="blue",
            )
        elif not below_min_cvss:
            click.secho("Found no advisories. Excellent!", fg="green")
        echo_below_min_cvss(below_min_cvss)
        return

    click.secho(f"{len(report)} derivations with active advisories", fg="red")
    if wl and not show_whitelisted:
        click.secho(f"{len(wl)} derivations left out due to whitelisting", fg="blue")
    echo_below_min_cvss(below_min_cvss)

    for i in sorted(report, key=attrgetter("derivation")):
        i.print(kev, show_whitelisted, show_description)
    if show_whitelisted:
        for i in sorted(wl, key=attrgetter("derivation")):
            i.print(kev, show_whitelisted, show_description)
    if wl and not show_whitelisted:
        click.secho(
            "\nuse --show-whitelisted to see derivations with only whitelisted CVEs",
            fg="blue",
        )


def output_json(items, kev, show_whitelisted=False):
    out = []
    for i in sorted(items, key=attrgetter("derivation")):
        if not i.report and not show_whitelisted:
            continue
        d = i.derivation
        out.append(
            {
                "name": d.name,
                "pname": d.pname,
                "version": d.version,
                "derivation": d.store_path,
                "affected_by": sorted(v.cve_id for v in i.report),
                "whitelisted": sorted(v.cve_id for v in i.masked),
                "known_exploited": sorted(
                    v.cve_id for v in i.report if kev.is_known_exploited(v.cve_id)
                ),
                "known_exploited_due_date": {
                    v.cve_id: kev.due_date(v.cve_id)
                    for v in i.report
                    if kev.is_known_exploited(v.cve_id)
                },
                "cvssv3_basescore": {
                    v.cve_id: v.cvssv3 for v in (i.report | i.masked) if v.cvssv3
                },
                "description": {
                    v.cve_id: v.description
                    for v in (i.report | i.masked)
                    if v.description
                },
            }
        )
    print(json.dumps(out, indent=1))


def output(
    items,
    kev,
    json_output=False,
    show_whitelisted=False,
    show_description=False,
    min_cvss=None,
):
    """Prints `items` and returns the exit status.

    If `min_cvss` is given, CVEs with a lower CVSS v3 base score are
    dropped first, so that the text output, the JSON output and the exit
    status all reflect the same CVEs.
    """
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    below_min_cvss = 0
    if min_cvss is not None:
        items, below_min_cvss = filter_min_cvss(items, min_cvss)
    if json_output:
        output_json(items, kev, show_whitelisted)
    else:
        output_text(items, kev, show_whitelisted, show_description, below_min_cvss)
    if any(i.report for i in items):
        return 2
    if show_whitelisted and any(i.masked for i in items):
        return 1
    return 0
