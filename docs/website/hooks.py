"""MkDocs hooks: the pages are written to be read on GitHub, the site adapts them."""
import html
import json
import os
import re

REPO = "https://github.com/janeblower/ours"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The site has its own language switch.
LANGUAGE_LINE = re.compile(r"\A(English \| \[Русский\]\([^)]*\)|\[English\]\([^)]*\) \| Русский)[ \t]*\n")
# tests/docs.rs skips blocks marked ```yaml fragment; the fence parser takes no such word.
FRAGMENT = re.compile(r"^(\s*```\w+) fragment[ \t]*$", re.M)
LINK = re.compile(r"\]\(([^)\s#]+)(#[^)\s]*)?\)")
# A row of the table of what needs what: both cells are lists of build.toml keys.
NEEDS_ROW = re.compile(r"^\|((?: *`[\w.-]+`,?)+) *\|((?: *`[\w.-]+`,?)+) *\|$", re.M)
KEY = re.compile(r"`([\w.-]+)`")
PICKER = '<div class="ours-picker" markdown>'
# In the sidebar, under "Transports" or "Shared blocks", the word is noise: "The `ws` transport" is `ws`.
SECTION_WORD = re.compile(r"^(?:The |Транспорт |Блок )?(`[^`]+`)(?: transport| block)?(.*)$")


def needs(markdown):
    """The build.toml keys each key needs, from the table of what needs what."""
    out = {}
    for row in NEEDS_ROW.finditer(markdown):
        for key in KEY.findall(row.group(1)):
            out.setdefault(key, []).extend(KEY.findall(row.group(2)))
    return out


def on_config(config):
    config.nav = expand(config.nav, config.docs_dir)


def expand(items, docs):
    """A nav entry "dir/" stands for the pages of that directory, its README first."""
    if isinstance(items, str):
        return listing(docs, items) if items.endswith("/") else items
    if isinstance(items, dict):
        return {title: expand(value, docs) for title, value in items.items()}
    out = []
    for item in items:
        if isinstance(item, str) and item.endswith("/"):
            out += listing(docs, item)
        else:
            out.append(expand(item, docs))
    return out


def listing(docs, directory):
    names = sorted(name for name in os.listdir(os.path.join(docs, directory)) if name.endswith(".md"))
    names.sort(key=lambda name: name != "README.md")
    return [directory + name for name in names]


def on_page_markdown(markdown, page, config, files):
    markdown = LANGUAGE_LINE.sub("", markdown, count=1)
    markdown = FRAGMENT.sub(r"\1", markdown)
    if re.search(r"usage/(transports|blocks)/(?!README)", page.file.src_uri):
        h1 = re.search(r"^# (.+)$", markdown, re.M)
        word = SECTION_WORD.match(h1.group(1)) if h1 else None
        if word:
            page.meta["title"] = (word.group(1) + word.group(2)).replace("`", "")
    if PICKER in markdown:
        data = html.escape(json.dumps(needs(markdown)))
        markdown = markdown.replace(PICKER, f'<div class="ours-picker" markdown data-needs="{data}">')
    here = os.path.dirname(page.file.abs_src_path)

    def link(match):
        target, anchor = match.group(1), match.group(2) or ""
        if "://" in target or target.startswith(("/", "mailto:")):
            return match.group(0)
        path = os.path.normpath(os.path.join(here, target))
        inside = os.path.relpath(path, config.docs_dir).replace(os.sep, "/")
        file = files.get_file_from_path(inside)
        if file is not None and not file.inclusion.is_excluded():
            return match.group(0)
        if not path.startswith(ROOT + os.sep) or not os.path.exists(path):
            return match.group(0)
        # Sources, other files of the repository and pages kept off the site stay on GitHub.
        kind = "tree" if os.path.isdir(path) else "blob"
        return f"]({REPO}/{kind}/master/{os.path.relpath(path, ROOT)}{anchor})"

    return LINK.sub(link, markdown)
