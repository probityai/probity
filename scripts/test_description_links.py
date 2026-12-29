"""Local controls for the link check in the pinned Python build environment."""

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from zipfile import ZipFile

from check_description_links import check, relative_links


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

    def test_wheel_respects_the_declared_markdown_variant(self) -> None:
        """A caret reference is a footnote in GFM and a normal link in CommonMark."""
        metadata = (
            "Metadata-Version: 2.3\nName: example\nVersion: 1\n"
            'Description-Content-Type: text/markdown; variant="{variant}"\n\n'
            "See[^help]\n\n[^help]: README.md"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example-1-py3-none-any.whl"
            for variant, status in (("GFM", 0), ("CommonMark", 1)):
                with self.subTest(variant=variant):
                    with ZipFile(path, "w") as fixture:
                        header = metadata.format(variant=variant)
                        fixture.writestr("example-1.dist-info/METADATA", header)
                    messages = io.StringIO()
                    with redirect_stderr(messages):
                        self.assertEqual(check([path]), status)
                    refusal = f"{path.name}: use an absolute URL in the PyPI description for 'README.md'\n"
                    self.assertEqual(messages.getvalue(), refusal if status else "")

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
