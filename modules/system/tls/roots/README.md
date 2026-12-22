# Bundled TLS trust stores

The `mozilla` and `chrome` TLS certificate stores are built from the PEM bundles in this directory:
`build.rs` embeds every root once, as DER, with the stores that hold it. Each file holds only the
PEM blocks of its source, in the source's order.

| File | Source | Revision | Certificates | SHA-256 |
| --- | --- | --- | ---: | --- |
| `mozilla.pem` | Roots trusted for server authentication in Mozilla's `certdata.txt`, as curl's `mk-ca-bundle.pl` 1.35 extracts them (<https://curl.se/ca/cacert.pem>, "Certificate data from Mozilla as of: Thu Dec 3 04:12:02 2026 GMT") | `security/nss/lib/ckfw/builtins/certdata.txt` of `mozilla-firefox/firefox` branch `release` at `6fa1b15d2bfca8e1bef7516890dec7ae48f4c756` (2026-11-16), which has the same 113 | 113 | `49869e8742d24b9a3f7d3d09619e7ad48cff8dfb75ee4a6f520f382993418301` |
| `chrome.pem` | The Chrome Root Store, `net/data/ssl/chrome_root_store/root_store.certs` of Chromium (`version_major: 46` in `root_store.textproto`) | `chromium/chromium` at `4bd212c03e6f0b28c553927575bbbe4a58fa2e8a` (2026-10-31) | 95 | `fe7ca7c1590f5d83637c3817768e2e4a39c40e6aa4b361ff8e5da36b720580c4` |

Taken on 2026-12-22 with

```sh
curl -fsS https://curl.se/ca/cacert.pem |
  awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' > mozilla.pem
curl -fsS https://raw.githubusercontent.com/chromium/chromium/<revision>/net/data/ssl/chrome_root_store/root_store.certs |
  awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' > chrome.pem
```

`certdata.txt` is under the Mozilla Public License 2.0 (<https://mozilla.org/MPL/2.0/>); the
Chrome Root Store files under Chromium's BSD-style license
(<https://chromium.googlesource.com/chromium/src/+/main/LICENSE>).

The stores trust every root they hold for any server, as the files list them. The browsers add
constraints that are not carried over: Chrome's `root_store.textproto` limits some roots (for
example by the date a certificate was issued), and Mozilla stops trusting some roots for
certificates issued after a date (`CKA_NSS_SERVER_DISTRUST_AFTER`).

To refresh, run the commands above with the current revisions, and update this table.
