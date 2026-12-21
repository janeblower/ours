# Bundled TLS trust stores

The `mozilla` and `chrome` TLS certificate stores are built from the PEM bundles in this directory:
`build.rs` embeds every root once, as DER, with the stores that hold it.

Both files were first added under `crates/tls/roots/`, since moved here. The source revision, snapshot date,
and extraction procedure are unknown. The configured store names refer to Mozilla's CA
Certificate Program and the Chromium project's Chrome Root Store. The names alone do not
establish the source of either checked-in file.

When refreshing a bundle, record the upstream file and revision, snapshot date, license notice
from that revision, and the command used to select and export the trusted roots. Update the
certificate count and SHA-256 below.

| File | Certificates | SHA-256 |
| --- | ---: | --- |
| `mozilla.pem` | 173 | `02ee41105cec9e140ee1f112d065b16614196a19c1dd4c73cca5744f2f24fbf3` |
| `chrome.pem` | 107 | `ffefff78076fa3d06e79947f3dc7861d54702396645ff1e60fbbba77994ad609` |
