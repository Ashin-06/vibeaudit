"""mkdocs hook: a link from docs/ to a file outside it (../STABILITY.md, ../benchmark/corpus.json) points at the file
on GitHub in the built site, so the Markdown stays readable on GitHub and `mkdocs build --strict` still fails on a
broken link between doc pages."""
import re

BLOB = "https://github.com/Ashin-06/vibeaudit/blob/main/"


def on_page_markdown(markdown: str, **_: object) -> str:
    return re.sub(r"\]\(\.\./([^)\s]+)\)", lambda m: f"]({BLOB}{m.group(1)})", markdown)
