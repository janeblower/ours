"""Every option of the configuration schema is described in the user docs, in both languages.

An option counts as documented when its name is inside backticks on the page that describes its
section, so a new one cannot be added to the schema without a line in the docs.
"""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "app/ours/tests/schema.json"
LANGS = {"en": ROOT / "docs/usage", "ru": ROOT / "docs/ru/usage"}

# Schema definitions whose page is not config/<name with dashes>.
PAGES = {
    "dial": ["blocks/dial.md"],
    "listener": ["blocks/listen.md"],
    "tls": ["blocks/tls.md", "blocks/reality.md", "blocks/quic.md"],
    "mux.inbound": ["blocks/mux.md"],
    "mux.outbound": ["blocks/mux.md"],
    "reload": ["config/reload.md", "blocks/reload.md"],
    "route": ["config/route"],
    "dns": ["config/dns", "config/route/conditions.md", "blocks/dial.md"],
    "subscriptions": ["config/subscriptions", "blocks/dial.md"],
}
# Blocks a protocol page links to instead of repeating their fields.
SHARED = {
    "inbounds": ["config/inbounds.md", "blocks/listen.md", "blocks/quic.md"],
    "outbounds": ["config/outbounds.md", "blocks/dial.md", "blocks/quic.md", "blocks/udp_over_tcp.md"],
    "endpoints": ["config/outbounds.md", "blocks/dial.md"],
}
# Containers and unions with no options of their own.
SKIP = {"inbounds", "outbounds", "endpoints", "transport"}


def pages(name):
    if name in PAGES:
        return PAGES[name]
    kind, _, rest = name.partition(".")
    if rest and kind in ("inbounds", "outbounds", "endpoints"):
        return [f"protocols/{rest}.md"] + SHARED[kind]
    if kind == "transport":
        return [f"transports/{rest}.md"]
    return [f"config/{name.replace('_', '-')}.md"]


def keys(node, path=()):
    """Option paths below a schema node; a `$ref` is another definition's business."""
    if not isinstance(node, dict):
        return
    for sub in node.get("anyOf", []):
        yield from keys(sub, path)
    for key, sub in node.get("properties", {}).items():
        yield path + (key,)
        yield from keys(sub, path + (key,))
    for sub in (node.get("items"), node.get("additionalProperties")):
        yield from keys(sub, path)


def code_words(directory, rels):
    words = set()
    for rel in rels:
        target = directory / rel
        files = sorted(target.rglob("*.md")) if target.is_dir() else [target]
        for f in files:
            for span in re.findall(r"`([^`\n]+)`", f.read_text()):
                words.update(re.findall(r"\w+", span))
                words.update(re.findall(r"\w[\w-]*", span))
    return words


def missing():
    defs = json.loads(SCHEMA.read_text())["$defs"]
    out = set()
    for name, node in defs.items():
        if name in SKIP:
            continue
        for lang, directory in LANGS.items():
            try:
                words = code_words(directory, pages(name))
            except FileNotFoundError:
                words = set()
            for path in keys(node):
                if path[-1] not in words:
                    out.add(f"{lang} {name} {'.'.join(path)}")
    return out


class DocsOptions(unittest.TestCase):
    def test_every_option_is_documented(self):
        gap = sorted(missing())
        self.assertFalse(
            gap, "options absent from the docs (`lang definition path`):\n" + "\n".join(gap)
        )


if __name__ == "__main__":
    unittest.main()
