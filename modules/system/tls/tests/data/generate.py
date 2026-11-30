#!/usr/bin/env python3
"""Reissue the test certificates: this directory (CA, server for example.com and 127.0.0.1,
client) and crates/http/tests/data (CA, server for localhost and 127.0.0.1).

Existing leaf keys are kept, so public-key pins in the tests stay valid; the CA keys are thrown
away. Every tracked file that carries an old certificate, as a copy, inside a chain or inline in
a config (raw or with escaped newlines), gets the new one in its place.

Run from anywhere: python3 modules/system/tls/tests/data/generate.py
"""
from pathlib import Path
import secrets
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[5]
DAYS = 36500
CA_NAME = "ours test CA"

FAMILIES = [
    {
        "dir": "modules/system/tls/tests/data",
        "ca": "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        "leaves": [
            ("server", "server", "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                                 "subjectAltName=DNS:example.com,IP:127.0.0.1\n"),
            ("client", "client", "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n"),
        ],
    },
    {
        "dir": "crates/http/tests/data",
        "ca": "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        "leaves": [
            ("server", "localhost", "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
                                    "subjectAltName=DNS:localhost,IP:127.0.0.1\n"),
        ],
    },
]

KEY_IDS = "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)


def serial():
    return hex(secrets.randbits(159) | 1 << 152)


def sign(work, name, subject, key, extensions, ca=None):
    csr, ext, cert = work / f"{name}.csr", work / f"{name}.ext", work / f"{name}.pem"
    ext.write_text(extensions + KEY_IDS)
    openssl("req", "-new", "-key", key, "-subj", f"/CN={subject}", "-out", csr)
    issuer = ["-CA", ca[0], "-CAkey", ca[1]] if ca else ["-signkey", key]
    openssl("x509", "-req", "-in", csr, *issuer, "-set_serial", serial(), "-days", DAYS,
            "-sha256", "-extfile", ext, "-out", cert)
    return cert.read_text()


def reissue(work, family):
    data = ROOT / family["dir"]
    ca_key = work / "ca.key"
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", ca_key)
    issued = {"ca": sign(work, "ca", CA_NAME, ca_key, family["ca"])}
    for name, subject, extensions in family["leaves"]:
        key = data / f"{name}.key"
        if not key.exists():
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
        issued[name] = sign(work, name, subject, key, extensions, (work / "ca.pem", ca_key))
    replaced = {}
    for name, pem in issued.items():
        path = data / f"{name}.pem"
        if path.exists():
            replaced[path.read_text()] = pem
        path.write_text(pem)
    return replaced


def propagate(replaced):
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout.split("\0")
    pairs = []
    for old, new in replaced.items():
        pairs += [(old, new), (old.replace("\n", "\\n"), new.replace("\n", "\\n"))]
    for name in filter(None, tracked):
        path = ROOT / name
        try:
            text = path.read_text()
        except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
            continue
        updated = text
        for old, new in pairs:
            updated = updated.replace(old, new)
        if updated != text:
            path.write_text(updated)
            print(name)


def main():
    replaced = {}
    for family in FAMILIES:
        with tempfile.TemporaryDirectory() as work:
            replaced.update(reissue(Path(work), family))
    propagate(replaced)


if __name__ == "__main__":
    main()
