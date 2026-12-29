"""Reject links in published Markdown that need a repository as their base URL."""

from __future__ import annotations

import argparse
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from markdown_it import MarkdownIt
from twine.package import PackageFile


class DescriptionLinks(HTMLParser):
    """Collect destinations after Markdown has resolved references and escaped code."""

    def __init__(self) -> None:
        super().__init__()
        self.relative: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        key = {"a": "href", "img": "src"}.get(tag)
        values = dict(attrs)
        if key is None or key not in values:
            return
        target = (values[key] or "").strip()
        if tag == "a" and target.startswith("#"):
            return
        if not urlsplit(target).scheme:
            self.relative.append(target)


def relative_links(description: str) -> list[str]:
    """Return each base-dependent link or image, including repeated uses."""
    parser = DescriptionLinks()
    parser.feed(MarkdownIt("commonmark").enable("table").render(description))
    parser.close()
    return parser.relative


def description(path: Path) -> str:
    """Read an optional Markdown body from the metadata Twine will upload."""
    metadata = PackageFile.from_filename(str(path), comment=None).metadata
    content_type = metadata.get("description_content_type", "").partition(";")[0]
    if content_type.strip().lower() != "text/markdown":
        return ""
    return metadata.get("description", "")


def check(paths: list[Path]) -> int:
    """Inspect each built description without contacting any remote host.

    Parameters
    ----------
    paths : list of pathlib.Path
        Built wheels and source archives that passed Twine's strict checks.

    Returns
    -------
    int
        One if any Markdown destination needs a base URL, otherwise zero.
        Write each affected filename and target to standard error.
    """
    failed = False
    for path in paths:
        for target in relative_links(description(path)):
            print(
                f"{path.name}: use an absolute URL in the PyPI description for {target!r}",
                file=sys.stderr,
            )
            failed = True
    return int(failed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", type=Path, nargs="+")
    sys.exit(check(parser.parse_args().files))
