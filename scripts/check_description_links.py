"""Reject links in published Markdown that need a repository as their base URL."""

from __future__ import annotations

import argparse
import sys
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from readme_renderer import markdown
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
        url = urlsplit(target)
        if not url.scheme or (url.scheme in {"http", "https"} and not url.netloc):
            self.relative.append(target)


def relative_links(description: str) -> list[str]:
    """Collect visible destinations using the PyPI Markdown renderer.

    Parameters
    ----------
    description : str
        Body of the package description. An empty body has no links.

    Returns
    -------
    list of str
        Destinations requiring a base URL, in presentation order. Repeated
        uses remain distinct. Same-page anchors are allowed.

    Raises
    ------
    ValueError
        If the default renderer is unavailable. An absent Markdown extra
        would otherwise look like a clean description.
    """
    if "GFM" not in markdown.variants:
        raise ValueError("Markdown renderer unavailable for 'GFM'")
    parser = DescriptionLinks()
    parser.feed(markdown.render(description) or "")
    parser.close()
    return parser.relative


def description(path: Path) -> str:
    """Return the Markdown body of a wheel or source archive.

    Warehouse dispatches on the media type alone and calls the renderer
    with its defaults. Forwarding a variant parameter can turn visible
    footnote text into a link that never appears on the project page.
    """
    metadata = PackageFile.from_filename(str(path), comment=None).metadata
    header = EmailMessage()
    header["Content-Type"] = metadata.get("description_content_type", "")
    if header.get_content_type() != "text/markdown":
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
        try:
            targets = relative_links(description(path))
        except ValueError as error:
            print(f"{path.name}: {error}", file=sys.stderr)
            failed = True
            continue
        for target in targets:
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
