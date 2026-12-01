"""The features dist/build.py takes from a build profile."""
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "dist"))

from build import resolve  # noqa: E402

FEATURES = tomllib.loads((ROOT / "app/ours/Cargo.toml").read_text())["features"]


def leaves(names):
    """What features turn on in the end: dependencies and features of other crates."""
    seen, out, stack = set(), set(), list(names)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if name in FEATURES:
            stack.extend(FEATURES[name])
        else:
            out.add(name)
    return out


def profile():
    return tomllib.loads((ROOT / "build.toml").read_text())


class BuildProfile(unittest.TestCase):
    def test_the_shipped_profile_builds_what_default_does(self):
        self.assertEqual(leaves(resolve(profile(), set(FEATURES))), leaves(FEATURES["default"]))

    def test_a_side_of_a_protocol_is_left_out_alone(self):
        config = profile()
        config["protocols"]["trojan"]["inbound"] = False
        features = resolve(config, set(FEATURES))
        self.assertIn("trojan-outbound", features)
        self.assertNotIn("trojan-inbound", features)

    def test_a_key_that_names_no_feature_is_refused(self):
        config = profile()
        config["dns"]["typo"] = True
        with self.assertRaisesRegex(ValueError, "dns.typo"):
            resolve(config, set(FEATURES))


if __name__ == "__main__":
    unittest.main()
