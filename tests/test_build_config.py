"""The features dist/build.py takes from a build profile."""
import re
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "dist"))

from build import resolve  # noqa: E402

FEATURES = tomllib.loads((ROOT / "app/ours/Cargo.toml").read_text())["features"]


def closure(names, edges):
    seen, stack = set(), list(names)
    while stack:
        name = stack.pop()
        if name not in seen:
            seen.add(name)
            stack.extend(edges.get(name, []))
    return seen


def leaves(names):
    """What features turn on in the end: dependencies and features of other crates."""
    return closure(names, FEATURES) - set(FEATURES)


def profile():
    return tomllib.loads((ROOT / "build.toml").read_text())


def keys(table, path=()):
    for key, value in table.items():
        if isinstance(value, dict):
            yield from keys(value, path + (key,))
        elif isinstance(value, bool):
            yield ".".join(path + (key,))


def alone(key):
    """A profile with only this key on."""
    *path, last = key.split(".")
    config = table = {}
    for name in path:
        table = table.setdefault(name, {})
    table[last] = True
    return config


# A row of the table of what needs what: both cells are lists of build.toml keys. The site's
# picker reads the same table (docs/.vitepress/config.mts).
NEEDS_ROW = re.compile(r"^\|((?: *`[\w.-]+`,?)+) *\|((?: *`[\w.-]+`,?)+) *\|$", re.M)
KEY = re.compile(r"`([\w.-]+)`")


def needs(markdown):
    """The build.toml keys each key needs, from the table of what needs what."""
    out = {}
    for row in NEEDS_ROW.finditer(markdown):
        for key in KEY.findall(row.group(1)):
            out.setdefault(key, []).extend(KEY.findall(row.group(2)))
    return out


def needs_of(page):
    return needs((ROOT / "docs" / page).read_text())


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


class WhatNeedsWhat(unittest.TestCase):
    """The table in docs/usage/build.md, which the picker of the site follows, is what Cargo does."""

    def test_the_table_is_what_the_features_pull_in(self):
        table = needs_of("usage/build.md")
        feature = {key: resolve(alone(key), set(FEATURES)) for key in keys(profile())}
        self.assertTrue(all(len(names) == 1 for names in feature.values()))
        key_of = {names[0]: key for key, names in feature.items()}
        self.assertEqual(len(key_of), len(feature), "two keys name one feature")
        named = set(table) | {key for row in table.values() for key in row}
        self.assertLessEqual(named, set(feature), "the table names keys build.toml has not")
        for key, names in feature.items():
            with self.subTest(key):
                pulled = {key_of[name] for name in closure(names, FEATURES) if name in key_of}
                self.assertEqual(closure([key], table), pulled)

    def test_both_languages_have_the_same_table(self):
        self.assertEqual(needs_of("ru/usage/build.md"), needs_of("usage/build.md"))


if __name__ == "__main__":
    unittest.main()
