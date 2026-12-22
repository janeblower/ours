"""Each rule of tests/layers.py fires on a crafted violation and stays quiet without one."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path("/w")
sys.path.insert(0, str(Path(__file__).resolve().parent))

import layers  # noqa: E402


def package(name, *dependencies, features=None):
    return {
        "name": name,
        "dependencies": [
            {"name": target, "kind": kind, "optional": optional}
            for target, kind, optional in dependencies
        ],
        "features": features or {},
    }


def crate(name, *dependencies, **kwargs):
    return package(name, *[(target, None, False) for target in dependencies], **kwargs)


MEMBERS = {
    "ours-api": ROOT / "crates/api",
    "ours-proto": ROOT / "crates/proto",
    "ours-config": ROOT / "crates/config",
    "ours-wire": ROOT / "libs/wire",
    "ours-mod-a": ROOT / "modules/a",
    "ours-mod-b": ROOT / "modules/b",
    "ours-mod-clients": ROOT / "modules/config/clients",
    "ours-mod-wireguard": ROOT / "modules/protocols/wireguard",
}


def metadata(*packages):
    return {"packages": list(packages)}


class Layers(unittest.TestCase):
    def test_module_edges(self):
        allowed = crate("ours-mod-clients", "ours-mod-wireguard")
        self.assertEqual(layers.check_module_edges(metadata(allowed), MEMBERS, ROOT), [])
        self.assertTrue(layers.check_module_edges(
            metadata(allowed, crate("ours-mod-a", "ours-mod-b")), MEMBERS, ROOT))
        self.assertTrue(layers.check_module_edges(metadata(), MEMBERS, ROOT),
                        "a listed edge that is gone")

    def test_outside_modules(self):
        self.assertEqual(layers.check_outside_modules(
            metadata(crate("ours-proto", "ours-api")), MEMBERS, ROOT), [])
        self.assertTrue(layers.check_outside_modules(
            metadata(crate("ours-proto", "ours-mod-a")), MEMBERS, ROOT))
        dev = package("ours-proto", ("ours-mod-a", "dev", False))
        self.assertEqual(layers.check_outside_modules(metadata(dev), MEMBERS, ROOT), [])

    def test_config_readers(self):
        readers = [crate(name, "ours-config") for name in sorted(layers.CONFIG_READERS)]
        members = dict(MEMBERS, **{name: ROOT / "crates" / name for name in layers.CONFIG_READERS})
        self.assertEqual(layers.check_config_readers(metadata(*readers), members, ROOT), [])
        members["ours-new"] = ROOT / "crates/new"
        self.assertTrue(layers.check_config_readers(
            metadata(*readers, crate("ours-new", "ours-config")), members, ROOT))

    def test_quinn_behind_quic(self):
        self.assertEqual(layers.check_quinn_behind_quic(metadata(crate("ours-quic", "quinn"))), [])
        self.assertTrue(layers.check_quinn_behind_quic(metadata(crate("ours-mod-a", "quinn"))))
        self.assertTrue(layers.check_quinn_behind_quic(metadata(crate("ours-mod-a", "rustls"))))

    def test_api_externals(self):
        members = dict(MEMBERS, **{"ours-net-sys": ROOT / "libs/net-sys",
                                   "ours-derive": ROOT / "libs/derive"})
        derive = dict(crate("ours-derive", "syn"), targets=[{"kind": ["proc-macro"]}])
        allowed = metadata(crate("ours-api", "tokio", "ours-net-sys", "ours-derive"),
                           crate("ours-net-sys", "libc"), derive)
        self.assertEqual(layers.check_api_externals(allowed, members), [])
        self.assertTrue(layers.check_api_externals(
            metadata(crate("ours-api", "ours-net-sys"), crate("ours-net-sys", "serde")), members),
            "an external crate through a library")
        build = package("ours-api", ("serde", "build", False))
        self.assertTrue(layers.check_api_externals(metadata(build), members), "a build dependency")

    def test_wire_without_tokio(self):
        self.assertEqual(layers.check_wire_without_tokio(metadata(crate("ours-wire"))), [])
        self.assertTrue(layers.check_wire_without_tokio(metadata(crate("ours-wire", "tokio"))))

    def test_test_files(self):
        with tempfile.TemporaryDirectory() as directory:
            tests = Path(directory) / "tests"
            tests.mkdir()
            (tests / "main.rs").write_text("mod a;\n")
            (tests / "a.rs").write_text("")
            (tests / "alone.rs").write_text("")
            targets = [{"kind": ["test"], "src_path": str(tests / name)} for name in ("main.rs", "alone.rs")]
            one = dict(crate("ours-a"), manifest_path=f"{directory}/Cargo.toml", targets=targets)
            self.assertEqual(layers.check_test_files(metadata(one)), [])
            (tests / "forgotten.rs").write_text("")
            self.assertTrue(layers.check_test_files(metadata(one)))


if __name__ == "__main__":
    unittest.main()
