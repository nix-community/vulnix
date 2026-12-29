import fcntl
import glob
import gzip
import io
import json
import logging
import os
import os.path as p
import time
import zipfile
from datetime import date, datetime, timedelta

import requests
import transaction
import ZODB
import ZODB.FileStorage

# pylint: disable=no-name-in-module
from BTrees import OOBTree
from persistent import Persistent

from .utils import default_cache_dir
from .vulnerability import Vulnerability

DEFAULT_MIRROR = "https://nvd.nist.gov/feeds/json/cve/2.0/"

_log = logging.getLogger(__name__)

# NVD sometimes stops sending in the middle of a feed. `requests` reads the body
# after urllib3 returns, so urllib3's own retries do not cover a read timeout or
# a broken chunked transfer there. Retry the whole download instead.
DOWNLOAD_ATTEMPTS = 5
DOWNLOAD_BACKOFF = 10


def _get(url, headers):
    """Gets `url`. Retries a connection error, a broken chunked transfer, a
    timeout, a 429 and a 5xx, with a delay that doubles after each failure.
    Returns any other response."""
    delay = DOWNLOAD_BACKOFF
    for _ in range(DOWNLOAD_ATTEMPTS - 1):
        try:
            return _get_once(url, headers)
        except (
            requests.ConnectionError,
            requests.exceptions.ChunkedEncodingError,
            requests.Timeout,
            requests.HTTPError,
        ) as e:
            _log.warning("Loading %s failed (%s), retrying in %ss", url, e, delay)
            time.sleep(delay)
            delay *= 2
    return _get_once(url, headers)


def _get_once(url, headers):
    r = requests.get(url, headers=headers, timeout=(10, 60))
    if r.status_code == 429 or r.status_code >= 500:
        r.raise_for_status()
    return r


class NVD:
    """Access to the National Vulnerability Database.

    https://nvd.nist.gov/
    """

    def __init__(self, mirror=DEFAULT_MIRROR, cache_dir=None):
        self._lock = None
        self._db = None
        self._connection = None
        self._root = None
        self.mirror = mirror.rstrip("/") + "/"
        if cache_dir is None:
            cache_dir = default_cache_dir()
        self.cache_dir = p.expanduser(cache_dir)
        current = date.today().year
        self.available_archives = list(range(current - 5, current + 1))

    def lock(self):
        # pylint: disable=consider-using-with
        self._lock = open(p.join(self.cache_dir, "lock"), "a", encoding="utf-8")
        try:
            fcntl.lockf(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            _log.info("Waiting for NVD lock...")
        fcntl.lockf(self._lock, fcntl.LOCK_EX)

    def __enter__(self):
        """Keeps database connection open while in this context."""
        _log.debug("Opening database in %s", self.cache_dir)
        os.makedirs(self.cache_dir, exist_ok=True)
        self.lock()
        self._db = ZODB.DB(
            ZODB.FileStorage.FileStorage(p.join(self.cache_dir, "Data.fs"))
        )
        self._connection = self._db.open()
        self._root = self._connection.root()
        try:
            self._root.setdefault("advisory", OOBTree.OOBTree())
            self._root.setdefault("by_product", OOBTree.OOBTree())
            self._root.setdefault("meta", Meta())
            # may trigger exceptions if the database is inconsistent
            list(self._root["by_product"].keys())
            if "archives" in self._root:
                _log.warning("Pre-1.9.0 database found - rebuilding")
                self.reinit()
        except (TypeError, EOFError):
            _log.warning("Incompatible objects found in database - rebuilding DB")
            self.reinit()
        return self

    def __exit__(self, exc_type=None, exc_value=None, exc_tb=None):
        if exc_type is None:
            if self.meta.should_pack():
                _log.debug("Packing database")
                self._db.pack()
            transaction.commit()
        else:
            transaction.abort()
        self._connection.close()
        self._db.close()
        self._lock = None

    def reinit(self):
        """Remove old DB and rebuild it from scratch."""
        self._root = None
        transaction.abort()
        self._connection.close()
        self._db = None
        for f in glob.glob(p.join(self.cache_dir, "Data.fs*")):
            os.unlink(f)
        self._db = ZODB.DB(
            ZODB.FileStorage.FileStorage(p.join(self.cache_dir, "Data.fs"))
        )
        self._connection = self._db.open()
        self._root = self._connection.root()
        self._root["advisory"] = OOBTree.OOBTree()
        self._root["by_product"] = OOBTree.OOBTree()
        self._root["meta"] = Meta()

    @property
    def meta(self):
        return self._root["meta"]

    def relevant_archives(self):
        """Returns list of NVD archives to check.

        If there was an update within the last two hours, nothing is
        done. If the last update was recent enough to be covered by
        the 'modified' feed, only that is checked. Else, all feeds
        are checked.
        """
        last_update = self.meta.last_update
        if last_update > datetime.now() - timedelta(hours=2):
            return []
        # the "modified" feed is sufficient if used frequently enough
        if last_update > datetime.now() - timedelta(days=7):
            return ["modified"]
        return self.available_archives

    def update(self):
        """Download archives (if changed) and add CVEs to database."""
        changed = []
        for a in self.relevant_archives():
            arch = Archive(a)
            changed.append(arch.download(self.mirror, self.meta))
            self.add(arch)
        if any(changed):
            self.meta.last_update = datetime.now()
            self.reindex()

    def add(self, archive):
        advisories = self._root["advisory"]
        for cve_id, adv in archive.items():
            advisories[cve_id] = adv

    def reindex(self):
        """Regenerate product index."""
        _log.info("Reindexing database")
        del self._root["by_product"]
        bp = OOBTree.OOBTree()
        for vuln in self._root["advisory"].values():
            if vuln.nodes:
                for prod in (n.product for n in vuln.nodes):
                    bp.setdefault(prod, [])
                    bp[prod].append(vuln)
        self._root["by_product"] = bp
        transaction.commit()

    def by_id(self, cve_id):
        """Returns vuln or raises KeyError."""
        return self._root["advisory"][cve_id]

    def by_product(self, product):
        """Returns list of matching vulns or empty list."""
        try:
            return self._root["by_product"][product]
        except KeyError:
            return []

    def affected(self, pname, version, vendor=None):
        """Returns list of matching vulnerabilities.

        CPEs of all vendors match unless `vendor` is given.
        """
        res = set()
        for vuln in self.by_product(pname):
            if vuln.match(pname, version, vendor):
                res.add(vuln)
        return res


class Archive:
    """Single JSON data structure from NIST NVD."""

    def __init__(self, name):
        """Creates JSON feed object.

        `name` consists of a year or "modified".
        """
        self.name = name
        self.download_uri = f"nvdcve-2.0-{name}.json.gz"
        self.zip_uri = f"nvdcve-2.0-{name}.json.zip"
        self.advisories = {}
        self.timestamp = None

    def download(self, mirror, meta):
        """Fetches compressed JSON data from NIST.

        Nothing is done if we have already seen the same version of
        the feed before.

        Returns True if anything has been loaded successfully.
        """
        url = mirror + self.download_uri
        other_url = mirror + self.zip_uri
        _log.info("Loading %s", url)
        r = _get(url, meta.headers_for(url))
        decompress = gzip.decompress
        if r.status_code == 404:
            # For some minutes after NVD rewrites a feed, the .json.gz file
            # can give 404 while the .json.zip copy of the same feed is
            # already there.
            _log.warning("%s: 404, trying %s", url, self.zip_uri)
            url, other_url = other_url, url
            r = _get(url, meta.headers_for(url))
            decompress = _unzip
        r.raise_for_status()
        if r.status_code == 200:
            _log.debug('Loading JSON feed "%s"', self.name)
            self.parse(decompress(r.content).decode("utf-8"))
            # A feed from one URL can be older than the feed that was loaded
            # before from the other URL. Loading it would put back older
            # advisory records, and a 304 for the newer URL would keep them.
            if meta.is_older(self.name, self.timestamp):
                _log.warning(
                    'Skipping JSON feed "%s" from %s: timestamp %s is older '
                    "than the loaded feed",
                    self.name,
                    url,
                    self.timestamp,
                )
                self.advisories = {}
                return False
            meta.update_headers_for(url, r.headers)
            # The saved ETag of the other URL can belong to a feed that is
            # newer than this one. A 304 for it would keep this feed, so the
            # other URL must give a full response for the age check.
            meta.forget_headers_for(other_url)
            meta.update_timestamp_for(self.name, self.timestamp)
            return True
        _log.debug('Skipping JSON feed "%s" (%s)', self.name, r.reason)
        return False

    def parse(self, nvd_json):
        added = 0
        raw = json.loads(nvd_json)
        self.timestamp = raw.get("timestamp")
        for item in raw["vulnerabilities"]:
            try:
                vuln = Vulnerability.parse(item["cve"])
                self.advisories[vuln.cve_id] = vuln
                added += 1
            except ValueError:
                _log.debug("Failed to parse NVD item: %s", item)
        _log.debug("Added %s vulnerabilities", added)

    def items(self):
        return self.advisories.items()


def _unzip(content):
    """Returns the one file in a zip archive."""
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        names = z.namelist()
        if len(names) != 1:
            raise ValueError(f"expected one file in the NVD zip feed, got {names}")
        return z.read(names[0])


class Meta(Persistent):
    """Metadate for database maintenance control"""

    pack_counter = 0
    last_update = datetime(1970, 1, 1)
    etag = None
    feed_timestamp = None

    def should_pack(self):
        self.pack_counter += 1
        if self.pack_counter > 25:
            self.pack_counter = 0
            return True
        return False

    def headers_for(self, url):
        """Returns dict of additional request headers."""
        if self.etag and url in self.etag:
            return {"If-None-Match": self.etag[url]}
        return {}

    def update_headers_for(self, url, resp_headers):
        """Updates self from HTTP response headers."""
        if "ETag" in resp_headers:
            if self.etag is None:
                self.etag = OOBTree.OOBTree()
            self.etag[url] = resp_headers["ETag"]

    def forget_headers_for(self, url):
        """Removes the saved ETag of `url`."""
        if self.etag and url in self.etag:
            del self.etag[url]

    def is_older(self, name, timestamp):
        """True if a newer version of feed `name` was loaded before."""
        if timestamp is None or self.feed_timestamp is None:
            return False
        loaded = self.feed_timestamp.get(str(name))
        if loaded is None:
            return False
        try:
            return datetime.fromisoformat(timestamp) < datetime.fromisoformat(loaded)
        except (TypeError, ValueError) as e:
            _log.warning(
                'Cannot compare timestamps %r and %r of feed "%s", loading it '
                "without the age check: %s",
                timestamp,
                loaded,
                name,
                e,
            )
            return False

    def update_timestamp_for(self, name, timestamp):
        """Saves the timestamp of the loaded feed `name`."""
        if timestamp is None:
            return
        if self.feed_timestamp is None:
            self.feed_timestamp = OOBTree.OOBTree()
        self.feed_timestamp[str(name)] = timestamp
