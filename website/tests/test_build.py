"""Tests for the parts of build.py that work without Hugo."""

import dataclasses
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import build  # noqa: E402


def repository(root: Path, key: str = "client") -> build.Repository:
    return build.Repository(
        key=key, root=root, github=f"example/{key}", branch="main", version="1.2.3", commit="", released=True
    )


class MarkdownTests(unittest.TestCase):
    def test_fenced_code_is_kept_apart(self):
        text = "before\n\n```sh\n[a](b.md)\n```\n\nafter\n"
        parts = build.split_fences(text)
        self.assertEqual([is_code for is_code, _ in parts], [False, True, False])
        self.assertEqual("".join(chunk for _, chunk in parts), text)

    def test_an_open_fence_is_an_error(self):
        with self.assertRaises(build.BuildError):
            build.split_fences("text\n\n```sh\nnever closed\n")

    def test_code_is_left_as_it_is(self):
        text = "Use `[a](b)` here.\n\n```\n[c](d)\n```\n\nSee [e](f).\n"
        changed = build.outside_code(text, lambda chunk: chunk.replace("](", "]<"))
        self.assertIn("`[a](b)`", changed)
        self.assertIn("[c](d)", changed)
        self.assertIn("[e]<f)", changed)

    def test_a_link_with_code_in_its_text_is_one_link(self):
        seen = []

        def change(chunk: str) -> str:
            seen.extend(match.group("dest") for match in build.INLINE_LINK.finditer(chunk))
            return chunk

        text = "See [`vectors.json`](docs/vectors.json) and [plain](other.md).\n"
        self.assertEqual(build.outside_code(text, change), text)
        self.assertEqual(seen, ["docs/vectors.json", "other.md"])

    def test_code_in_running_text_can_be_replaced(self):
        text = (
            "# About `--renew`\n\n"
            "Run `--renew` and `--renew` again, or [`--renew`](x.md).\n\n"
            '<img src="a.png" alt="the `--renew` option">\n\n'
            "```\n`--renew`\n```\n\n"
            "## Next\n\nHere `--renew` is new, `--other` is not known.\n"
        )
        changed = build.outside_code(
            text, lambda chunk: chunk, lambda code: f"<{code}>" if code == "`--renew`" else code
        )
        self.assertEqual(
            changed,
            "# About `--renew`\n\n"
            "Run <`--renew`> and `--renew` again, or [`--renew`](x.md).\n\n"
            '<img src="a.png" alt="the `--renew` option">\n\n'
            "```\n`--renew`\n```\n\n"
            "## Next\n\nHere <`--renew`> is new, `--other` is not known.\n",
        )

    def test_descriptions(self):
        markdown = "# Title\n\n| a | b |\n\n- item\n\nThe first real paragraph with a [link](x.md) and `code` in it.\n"
        self.assertEqual(build.first_paragraph(markdown), "The first real paragraph with a link and code in it.")
        long = "One sentence that is long enough to count. " * 8
        short = build.shorten(long, 100)
        self.assertLessEqual(len(short), 100)
        self.assertTrue(short.endswith("."))

    def test_versions_sort_by_number(self):
        versions = ["2.9.1", "2.10.0", "2.5.0", "10.0.0"]
        self.assertEqual(sorted(versions, key=build.version_key), ["2.5.0", "2.9.1", "2.10.0", "10.0.0"])

    def test_a_prerelease_sorts_before_its_release(self):
        versions = ["2.10.0", "2.10.0-rc.10", "2.9.1", "2.10.0-rc.2", "2.10.1"]
        self.assertEqual(
            sorted(versions, key=build.version_key), ["2.9.1", "2.10.0-rc.2", "2.10.0-rc.10", "2.10.0", "2.10.1"]
        )

    def test_page_header_lines_are_removed(self):
        text = "\n[FastACME](../README.md) / Renewals\n\nText with [FastACME](../README.md) / later.\n"
        self.assertEqual(build.Site._strip_breadcrumb(text), "\n\nText with [FastACME](../README.md) / later.\n")
        readme = '<div align="center">\n\n# Name\n\n**The tagline.**\n\n[Link](a.md)\n\n</div>\n\nBody.\n'
        rest, lead = build.Site._strip_readme_header(readme)
        self.assertEqual(rest, "# Name\n\nBody.\n")
        self.assertEqual(lead, "The tagline.")
        with self.assertRaises(build.BuildError):
            build.Site._strip_readme_header("# Name\n\nBody.\n")


class LinkTests(unittest.TestCase):
    """Links of a source document, with a site that has two pages."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "docs").mkdir()
        for name in ("README.md", "docs/guide.md", "docs/data.json", "docs/picture.png", "docs/picture-dark.png"):
            (root / name).write_text("x", encoding="utf-8")
        self.site = build.Site.__new__(build.Site)
        self.repository = repository(root)
        self.site.repositories = {"client": self.repository}
        self.landing = build.Page(path="client", nav_title="Overview", product="client", repository=self.repository, source="README.md")
        self.guide = build.Page(path="client/guide", nav_title="Guide", product="client", repository=self.repository, source="docs/guide.md")
        self.site.by_source = {("client", "README.md"): self.landing, ("client", "docs/guide.md"): self.guide}
        self.site.landings = {"client": self.landing}
        self.site.assets = {}

    def test_links_between_pages_use_site_addresses(self):
        self.assertEqual(self.site._link(self.landing, "docs/guide.md#part"), "/client/guide/#part")
        self.assertEqual(self.site._link(self.guide, "../README.md"), "/client/")
        self.assertEqual(self.site._link(self.guide, "#part"), "#part")

    def test_other_files_link_to_the_repository(self):
        self.assertEqual(
            self.site._link(self.guide, "data.json"), "https://github.com/example/client/blob/main/docs/data.json"
        )
        self.assertEqual(self.site._link(self.landing, "docs"), "https://github.com/example/client/tree/main/docs")

    def test_links_to_own_pages_on_github_stay_on_the_site(self):
        base = "https://github.com/example/client"
        self.assertEqual(self.site._link(self.guide, base), "/client/")
        self.assertEqual(self.site._link(self.guide, f"{base}/blob/main/docs/guide.md#part"), "/client/guide/#part")
        self.assertEqual(self.site._link(self.guide, f"{base}/issues"), f"{base}/issues")
        self.assertEqual(self.site._link(self.guide, "https://example.org/"), "https://example.org/")

    def test_broken_links_stop_the_build(self):
        with self.assertRaises(build.BuildError):
            self.site._link(self.guide, "missing.md")
        with self.assertRaises(build.BuildError):
            self.site._link(self.landing, "../outside.md")

    def test_markdown_links_are_rewritten(self):
        text = "See the [guide](docs/guide.md), the [`data`](docs/data.json) and `[code](docs/guide.md)`.\n"
        self.assertEqual(
            self.site._markdown(self.landing, text),
            "See the [guide](/client/guide/), the [`data`](https://github.com/example/client/blob/main/docs/data.json) "
            "and `[code](docs/guide.md)`.\n",
        )
        html = '<a href="docs/guide.md#part">guide</a>\n'
        self.assertEqual(self.site._markdown(self.landing, html), '<a href="/client/guide/#part">guide</a>\n')

    def test_documents_without_a_page_are_found(self):
        root = self.repository.root
        (root / "docs" / "notes").mkdir()
        for name in ("EXTRA.md", "TEMPLATE.md", "docs/notes/deep.md"):
            (root / name).write_text("x", encoding="utf-8")
        self.site.manifest = {"repositories": {"client": {"skip": ["TEMPLATE.md"]}}}
        self.assertEqual(
            self.site.unlisted_documents(), ["example/client EXTRA.md", "example/client docs/notes/deep.md"]
        )

    def test_images_become_assets_with_their_dark_version(self):
        name = self.site._asset(self.guide, "picture.png")
        self.assertEqual(name, "src/client/docs/picture.png")
        self.assertEqual(sorted(self.site.assets), ["src/client/docs/picture-dark.png", "src/client/docs/picture.png"])
        with self.assertRaises(build.BuildError):
            self.site._asset(self.guide, "missing.png")
        with self.assertRaises(build.BuildError):
            self.site._asset(self.guide, "https://example.org/picture.png")


class BuiltSiteTests(unittest.TestCase):
    def setUp(self):
        self.output = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, path: str, body: str) -> None:
        target = self.output / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"<!doctype html><html><body>{body}</body></html>", encoding="utf-8")

    def test_good_links_are_counted(self):
        self.write("index.html", '<a href="guide/#part">Guide</a> <a href="https://example.org/">Out</a>')
        self.write("guide/index.html", '<h2 id="part">Part</h2> <a href="../">Home</a> <a href="#part">Part</a>')
        self.assertEqual(build.check_links(self.output), 4)

    def test_problems_are_reported_together(self):
        self.write(
            "index.html",
            '<a href="missing/">a</a> <a href="guide/#nothing">b</a> <a href="/guide/">c</a>'
            '<p id="twice"></p><p id="twice"></p><img src="guide/" data-full="/picture.webp">',
        )
        self.write("guide/index.html", "<p>Guide</p>")
        with self.assertRaises(build.BuildError) as raised:
            build.check_links(self.output)
        message = str(raised.exception)
        for expected in (
            "missing/ leads to a page that does not exist",
            "guide/#nothing names an anchor that does not exist",
            "/guide/ is not relative",
            "/picture.webp is not relative",
            "the id twice is used more than once",
        ):
            self.assertIn(expected, message)

    def test_offline_links_name_the_file(self):
        self.write("guide/index.html", '<a href="../">a</a> <a href="../other/#x">b</a> <a href="#x">c</a> <a href="https://example.org/">d</a> <a href="..">e</a>')
        build.make_offline(self.output)
        text = (self.output / "guide/index.html").read_text(encoding="utf-8")
        self.assertIn('href="../index.html"', text)
        self.assertIn('href="../other/index.html#x"', text)
        self.assertIn('href="#x"', text)
        self.assertIn('href="https://example.org/"', text)
        self.assertIn('href="../index.html">e', text)

    def test_the_error_page_starts_at_the_root_of_the_host(self):
        self.write("404.html", '<base href="./"><a href="./">Home</a>')
        build.fix_error_page(self.output)
        self.assertIn('<base href="/"><a href="./">Home</a>', (self.output / "404.html").read_text(encoding="utf-8"))
        self.write("404.html", '<base href="https://docs.example.org/site/"><a href="./">Home</a>')
        build.fix_error_page(self.output)
        self.assertIn('<base href="https://docs.example.org/site/">', (self.output / "404.html").read_text(encoding="utf-8"))
        self.write("404.html", "<p>No base</p>")
        with self.assertRaises(build.BuildError):
            build.fix_error_page(self.output)

    def test_search_text_is_split_into_sections(self):
        parser = build._SearchText()
        parser.feed(
            "<nav>Menu</nav>"
            '<article class="prose"><h1>Title</h1><p>Intro text.</p>'
            '<h2 id="first">First <a class="anchor" href="#first">#</a></h2><p>Body of first.</p>'
            '<dl><dt id="opt"><code>--opt</code><span class="tag">secret</span></dt><dd><p>About opt.</p></dd></dl>'
            "<p>After the list.</p>"
            '<pre><code>command</code><button class="copy">Copy</button></pre>'
            '<img alt="A picture" src="a.png"><img class="if-dark" alt="Dark picture" src="b.png">'
            "</article><footer>Footer</footer>"
        )
        sections = []
        for section in parser.sections:
            if not any(section is other for other in sections):
                sections.append(section)
        found = {s["anchor"]: (" ".join(s["heading"].split()), " ".join("".join(s["text"]).split())) for s in sections}
        self.assertEqual(found[""], ("", "Intro text."))
        self.assertEqual(found["first"], ("First", "Body of first. After the list. command A picture"))
        self.assertEqual(found["opt"], ("--opt", "About opt."))

    def test_sitemap_lists_every_page(self):
        site = build.Site.__new__(build.Site)
        site.pages = [build.Page(path="client", nav_title="Overview", product="client")]
        build.write_sitemap(self.output, site, "https://docs.example.org")
        text = (self.output / "sitemap.xml").read_text(encoding="utf-8")
        self.assertIn("<loc>https://docs.example.org/</loc>", text)
        self.assertIn("<loc>https://docs.example.org/client/</loc>", text)


class VersionTests(unittest.TestCase):
    def test_version_is_read_from_the_project_file(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "app.csproj").write_text("<Project><PropertyGroup><Version>3.4.5</Version></PropertyGroup></Project>", encoding="utf-8")
        self.assertEqual(build.read_version(root, "app.csproj"), "3.4.5")
        (root / "empty.csproj").write_text("<Project />", encoding="utf-8")
        with self.assertRaises(build.BuildError):
            build.read_version(root, "empty.csproj")

    def test_a_folder_without_git_counts_as_the_release(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.assertEqual(build.read_release(root, "1.0.0"), ("1.0.0", True))

    def test_tags_tell_a_release_from_a_branch(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))

        def git(*arguments: str) -> None:
            identity = ["-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false"]
            subprocess.run(["git", "-C", str(root), *identity, *arguments], check=True, capture_output=True)

        git("init", "--quiet")
        git("commit", "--quiet", "--allow-empty", "--message", "First")
        # A clone without tags cannot know the last release.
        self.assertEqual(build.read_release(root, "1.0.0"), ("1.0.0", False))
        git("tag", "v1.0.0")
        self.assertEqual(build.read_release(root, "1.0.0"), ("1.0.0", True))
        git("commit", "--quiet", "--allow-empty", "--message", "Second")
        self.assertEqual(build.read_release(root, "1.0.0"), ("1.0.0", False))
        # The next release is prepared: its version has no tag yet, and a
        # prerelease does not count as the last release.
        git("tag", "v1.1.0-rc.1")
        self.assertEqual(build.read_release(root, "1.1.0"), ("1.0.0", False))
        git("tag", "v1.1.0")
        self.assertEqual(build.read_release(root, "1.1.0"), ("1.1.0", True))
        self.assertEqual(build.read_tags(root), {"v1.0.0", "v1.1.0-rc.1", "v1.1.0"})

    def test_notes_after_the_last_release_are_marked(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        folder = root / "docs" / "release-notes"
        folder.mkdir(parents=True)
        for version in ("1.2.3", "1.3.0-rc.1", "1.3.0"):
            (folder / f"{version}.md").write_text("x", encoding="utf-8")
        product = {"id": "client", "name": "Client"}
        entry = {"slug": "release-notes", "source": "docs/release-notes", "title": "Release notes"}

        def marked(released: bool, *tags: str) -> list[str]:
            site = build.Site.__new__(build.Site)
            site.pages, site.by_source = [], {}
            checkout = dataclasses.replace(repository(root), released=released, tags=frozenset(tags))
            index = site._release_notes(product, checkout, entry)
            return [page.nav_title for page in index.children if page.unreleased]

        # The helper names 1.2.3 as the version of the repository.
        self.assertEqual(marked(False, "v1.2.3"), ["1.3.0", "1.3.0-rc.1"])
        # A prerelease that has its tag is out, although it is not the last release.
        self.assertEqual(marked(False, "v1.2.3", "v1.3.0-rc.1"), ["1.3.0"])
        self.assertEqual(marked(True, "v1.2.3"), [])


class ManifestTests(unittest.TestCase):
    """pages.toml and the files of this repository that it names."""

    def test_every_page_of_this_repository_exists(self):
        import tomllib

        with open(build.SITE / "pages.toml", "rb") as handle:
            manifest = tomllib.load(handle)
        missing = []
        for product in manifest["product"]:
            if product["repository"] != "fastacme":
                continue
            entries = [product["landing"]] + [entry for group in product["group"] for entry in group["pages"]]
            for entry in entries:
                source = entry.get("source")
                if source and not (build.ROOT / source).exists():
                    missing.append(source)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
