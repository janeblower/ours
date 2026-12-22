#!/usr/bin/env python3
"""Check the relative links of the repository's top-level Markdown files: the site build checks
the pages under docs/, nothing else reads these. A link must name a file that exists and, with
`#anchor`, a heading of that Markdown file as GitHub derives its anchor."""
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"^(```|~~~)")


def outside_fences(path):
    lines, fenced = [], False
    for line in path.read_text().splitlines():
        if FENCE.match(line.lstrip()):
            fenced = not fenced
        elif not fenced:
            lines.append(line)
    return lines


def anchors(path):
    """GitHub's heading anchors: lowercase, punctuation dropped, spaces to dashes, repeats
    numbered; and explicit `{#id}` and `<a id>` anchors."""
    found, seen = set(), {}
    for line in outside_fences(path):
        found.update(re.findall(r"\{#([\w-]+)\}", line))
        found.update(re.findall(r"<a\s+(?:id|name)=\"([^\"]+)\"", line))
        heading = re.match(r"#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not heading:
            continue
        title = re.sub(r"\{#[\w-]+\}", "", heading.group(1))
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
        slug = re.sub(r"[^\w\- ]", "", title.strip().lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(slug if count == 0 else f"{slug}-{count}")
    return found


def broken(path):
    name = os.path.relpath(path, ROOT)
    for line in outside_fences(path):
        for target in LINK.findall(re.sub(r"`[^`]*`", "", line)):
            if re.match(r"[a-z][a-z0-9+.-]*:", target):
                continue
            file, _, anchor = target.partition("#")
            linked = (path.parent / file).resolve() if file else path
            if not linked.exists():
                yield f"{name}: {target}: no such file"
            elif anchor and linked.suffix == ".md" and anchor not in anchors(linked):
                yield f"{name}: {target}: no such anchor"


def main(paths=None):
    paths = paths or sorted(ROOT.glob("*.md"))
    problems = [problem for path in paths for problem in broken(Path(path).resolve())]
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
