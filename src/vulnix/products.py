"""NVD product names that cannot be derived from the Nix package name."""

# Maps a package name to the (vendor, product) pairs under which NVD files its
# CVEs. They are checked in addition to `Derive.product_candidates()`. The vendor
# must match, too, since names like `tar` are shared by unrelated products.
#
# Only add pairs that occur in the CPE match criteria of the NVD feeds.
NVD_PRODUCTS = {
    "bitcoin": [("bitcoin", "bitcoin_core")],
    "bitcoind": [("bitcoin", "bitcoin"), ("bitcoin", "bitcoin_core")],
    "btcpayserver": [("btcpayserver", "btcpay_server")],
    "clightning": [("elementsproject", "c-lightning")],
    "doas": [("opendoas_project", "opendoas")],
    "dotnet-aspnetcore-runtime": [("microsoft", ".net"), ("microsoft", "asp.net_core")],
    "dotnet-runtime": [("microsoft", ".net")],
    "expat": [("libexpat_project", "libexpat")],
    "fuse": [("libfuse_project", "libfuse")],
    "gnutar": [("gnu", "tar")],
    "icu4c": [("unicode", "international_components_for_unicode")],
    "krb5": [("mit", "kerberos_5")],
    "lnd": [("lightning_network_daemon_project", "lightning_network_daemon")],
    "mariadb-client": [("mariadb", "mariadb")],
    "mariadb-server": [("mariadb", "mariadb")],
    "nginx": [("f5", "nginx_open_source")],
    "nodejs": [("nodejs", "node.js")],
    "nodejs-slim": [("nodejs", "node.js")],
    "python3": [("python", "python")],
    "python3-minimal": [("python", "python")],
    "zeromq": [("zeromq", "libzmq")],
    "zstd": [("facebook", "zstandard")],
}
