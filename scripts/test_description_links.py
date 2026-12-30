"""Local controls for the link check in the pinned Python build environment."""

import io
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr
from itertools import product
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from check_description_links import check, relative_links
from readme_renderer import markdown


def example_archives(directory: Path, declaration: str, body: str) -> tuple[Path, Path]:
    """Write equivalent metadata to a tiny wheel and source distribution."""
    metadata = (
        "Metadata-Version: 2.3\nName: example\nVersion: 1\n"
        f"Description-Content-Type: {declaration}\n\n{body}"
    ).encode("utf-8")
    wheel = directory / "example-1-py3-none-any.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr("example-1.dist-info/METADATA", metadata)
    source = directory / "example-1.tar.gz"
    with tarfile.open(source, "w:gz") as archive:
        for name, content in (("PKG-INFO", metadata), ("README.md", body.encode())):
            member = tarfile.TarInfo(f"example-1/{name}")
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
    return wheel, source


class TestDescriptionLinks(unittest.TestCase):
    def test_web_link_with_a_scheme_but_no_host(self) -> None:
        """A browser resolves https:docs/a on the package page against that page."""
        self.assertEqual(relative_links("[Guide](https:docs/a)"), ["https:docs/a"])

    def test_published_footnotes(self) -> None:
        """A note can be prose or contain a link, and unused notes are invisible."""
        for note in ("Note", "[Guide](https://example.org/guide)"):
            with self.subTest(note=note):
                self.assertEqual(relative_links(f"See[^a]\n\n[^a]: {note}"), [])
        self.assertEqual(relative_links("See[^a]\n\n[^a]: [Guide](docs/guide)"), ["docs/guide"])
        self.assertEqual(relative_links("Hello\n\n[^a]: Read [Guide](docs/guide)"), [])

    def test_rendered_html_uses_first_destination(self) -> None:
        """Duplicate attributes must resolve the same way as in the rendered page."""
        for tag, key in (("a", "href"), ("img", "src")):
            with self.subTest(tag=tag):
                url = "https://example.org/docs"
                first_local = f'<{tag} {key}="docs/a" {key}="{url}">'
                first_remote = f'<{tag} {key}="{url}" {key}="docs/a">'
                self.assertEqual(relative_links(first_local), ["docs/a"])
                self.assertEqual(relative_links(first_remote), [])

    def test_markdown_uses_the_package_page_defaults(self) -> None:
        """Both archive formats follow Warehouse's media-type dispatch."""
        declarations = (
            "text/markdown",
            'text/markdown; variant="GFM"',
            'text/markdown; variant="CommonMark"',
        )
        bodies = (
            ("See[^help]\n\n[^help]: README.md", None),
            ("See[^help]\n\n[^help]: [Guide](docs/a.md)", "docs/a.md"),
            ("[Guide](docs/b.md)", "docs/b.md"),
            ("[Guide](https://example.org/docs)", None),
        )
        with tempfile.TemporaryDirectory() as directory:
            for declaration, (body, target) in product(declarations, bodies):
                for path in example_archives(Path(directory), declaration, body):
                    with self.subTest(archive=path.name, header=declaration, body=body):
                        self.assert_archive_result(path, target)

    def assert_archive_result(self, path: Path, target: str | None) -> None:
        """Check the exit status, archive name and full diagnostic."""
        messages = io.StringIO()
        with redirect_stderr(messages):
            self.assertEqual(check([path]), int(target is not None))
        expected = ""
        if target is not None:
            expected = (
                f"{path.name}: use an absolute URL in the PyPI description "
                f"for {target!r}\n"
            )
        self.assertEqual(messages.getvalue(), expected)

    def test_missing_markdown_renderer(self) -> None:
        """A missing Markdown extra must fail the build even on harmless input."""
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            markdown.variants, clear=True
        ):
            paths = example_archives(Path(directory), "text/markdown", "Hello")
            messages = io.StringIO()
            with redirect_stderr(messages):
                self.assertEqual(check(list(paths)), 1)
            expected = "".join(
                f"{path.name}: Markdown renderer unavailable for 'GFM'\n"
                for path in paths
            )
            self.assertEqual(messages.getvalue(), expected)

    def test_missing_and_non_markdown_descriptions(self) -> None:
        header = "Metadata-Version: 2.3\nName: example\nVersion: 1\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example-1-py3-none-any.whl"
            for content in (
                "Description-Content-Type: text/markdown\n\n",
                "Description-Content-Type: text/plain\n\n[Example](docs/example)",
                "\n[Example](docs/example)",
            ):
                with self.subTest(content=content):
                    with ZipFile(path, "w") as fixture:
                        fixture.writestr(
                            "example-1.dist-info/METADATA", header + content
                        )
                    self.assertEqual(check([path]), 0)

    def test_reads_the_wheel_description(self) -> None:
        metadata = (
            "Metadata-Version: 2.3\nName: example\nVersion: 1\n"
            "Description-Content-Type: text/markdown; charset=UTF-8\n\n"
        )
        messages = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, redirect_stderr(messages):
            path = Path(directory) / "example-1-py3-none-any.whl"
            for target, status in [
                ("https://example.org/docs", 0),
                ("docs/guide.md", 1),
            ]:
                with ZipFile(path, "w") as fixture:
                    fixture.writestr(
                        "example-1.dist-info/METADATA", metadata + f"[Guide]({target})"
                    )
                self.assertEqual(check([path]), status)
        self.assertEqual(
            messages.getvalue(),
            f"{path.name}: use an absolute URL in the PyPI description for 'docs/guide.md'\n",
        )

    def test_repository_paths_and_used_references(self) -> None:
        description = """[Scan](docs/key-free.md) and [guide][docs].

[docs]: ../USAGE.md#install
[unused]: examples/unused.md

[![Badge](assets/status.svg)](./results)
<a href="/overview">Overview</a> <img src='chart.png'>
"""
        self.assertEqual(
            relative_links(description),
            [
                "docs/key-free.md",
                "../USAGE.md#install",
                "./results",
                "assets/status.svg",
                "/overview",
                "chart.png",
            ],
        )

    def test_table_links_preserve_each_occurrence(self) -> None:
        description = "| Guide |\n| --- |\n| [A](docs/a) |\n| [B](docs/a) |"
        self.assertEqual(relative_links(description), ["docs/a", "docs/a"])

    def test_absolute_urls_fragments_and_examples(self) -> None:
        description = """[Web](https://example.org/docs) [Mail](mailto:support@example.org)
[Local](#install) ![Status](https://example.org/status.svg)
`[Example](docs/example.md)`

~~~md
<img src="sample.png">
~~~
"""
        self.assertEqual(relative_links(description), [])


if __name__ == "__main__":
    unittest.main()
