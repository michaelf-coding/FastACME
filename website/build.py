#!/usr/bin/env python3
"""Builds the FastACME documentation site.

The site has one page for each Markdown document of FastACME and of
FastACME Collector, and reference pages written from the data that the
client produces with `wacs --docs`. `pages.toml` lists the pages.

    python3 website/build.py --collector ../FastACME-Collector

The script uses the Python standard library and Hugo. It writes the
finished site to `website/public`, which any static web server can
host. See `website/README.md`.
"""

from __future__ import annotations

import argparse
import functools
import html
import http.server
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference  # noqa: E402

SITE = Path(__file__).resolve().parent
ROOT = SITE.parent
BUILD = SITE / ".build"
HUGO_MINIMUM = (0, 170, 0)


class BuildError(Exception):
    """The sources cannot be turned into a site. The message says what to fix."""


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


@dataclass
class Repository:
    key: str
    root: Path
    github: str
    branch: str
    version: str  # the release that the checkout is, or the last one before it
    commit: str
    released: bool  # the checkout is the release that `version` names
    tags: frozenset[str] = frozenset()  # tags of the checkout, which name its releases and prereleases

    def blob_url(self, path: str) -> str:
        kind = "tree" if (self.root / path).is_dir() else "blob"
        return f"https://github.com/{self.github}/{kind}/{self.branch}/{path}"

    def read(self, path: str) -> str:
        return (self.root / path).read_text(encoding="utf-8-sig").replace("\r\n", "\n")


@dataclass
class Page:
    """A page of the site and where its text comes from."""

    path: str  # address without slashes at the ends, for example fastacme/renewals
    nav_title: str
    product: str
    title: str = ""
    repository: Repository | None = None
    source: str | None = None
    body: str = ""
    description: str = ""
    section: bool = False
    children: list["Page"] = field(default_factory=list)
    layout: str | None = None
    unreleased: bool = False  # release notes of a version that has no release yet

    @property
    def url(self) -> str:
        return f"/{self.path}/"


def read_version(root: Path, version_file: str) -> str:
    text = (root / version_file).read_text(encoding="utf-8-sig")
    match = re.search(r"<Version>\s*([^<\s]+)\s*</Version>", text)
    if not match:
        raise BuildError(f"{root / version_file} has no <Version> element")
    return match.group(1)


def read_commit(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short=10", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def git_output(root: Path, *arguments: str) -> str | None:
    """Output of a Git command in a checkout, or None when the command fails."""
    try:
        result = subprocess.run(["git", "-C", str(root), *arguments], capture_output=True, text=True, check=False)
    except OSError:
        return None
    return result.stdout if result.returncode == 0 else None


def read_release(root: Path, version: str) -> tuple[str, bool]:
    """The release that a checkout describes, and whether the checkout is that release.

    `version` is the version in the project file. A branch keeps it until
    the next release is prepared, and from then on it names a release that
    does not exist yet. So the version alone does not tell, and the tags of
    the releases do. A checkout with the tag of its version is that
    release. Any other checkout is ahead of the last release in its
    history. Without tags, as in a shallow clone, that is taken to be the
    version in the project file. A copy without Git, such as the source
    archive of a release, counts as the release.
    """
    tags = git_output(root, "tag", "--points-at", "HEAD")
    if tags is None or f"v{version}" in tags.split():
        return version, True
    # The last release is the nearest tag of a version. Tags of
    # prereleases, which have a hyphen, are passed over.
    last = git_output(root, "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "--exclude", "*-*", "HEAD")
    return (last.strip().removeprefix("v") if last else version), False


def read_tags(root: Path) -> frozenset[str]:
    """The tags of a checkout. A copy without Git and a clone without tags have none."""
    return frozenset((git_output(root, "tag", "--list") or "").split())


def version_key(version: str) -> tuple:
    """Sorts versions, with a prerelease such as 2.10.0-rc.1 before its release."""
    release, _, prerelease = version.partition("-")
    # A number and a word in the same place cannot be compared directly.
    suffix = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in prerelease.split("."))
    return tuple(int(part) for part in release.split(".")), not prerelease, suffix


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
INLINE_CODE = re.compile(r"(?<!`)(`+)(?!`)((?:(?!\n\n).)+?)(?<!`)\1(?!`)", re.S)
INLINE_LINK = re.compile(
    r"(?P<bang>!?)\[(?P<text>(?:\\.|[^\[\]\\]|\[(?:\\.|[^\[\]\\])*\])*)\]"
    r"\(\s*(?P<dest><[^<>\n]*>|(?:\\.|[^\s()\\]|\((?:[^\s()\\])*\))*)"
    r"(?P<title>\s+(?:\"[^\"\n]*\"|'[^'\n]*'))?\s*\)"
)
LINK_DEFINITION = re.compile(r"(?m)^( {0,3}\[[^\]\n]+\]:\s+)(\S+)")
HTML_COMMENT = re.compile(r"<!--.*?-->\n?", re.S)
PICTURE = re.compile(r"<picture>(.*?)</picture>", re.S | re.I)
IMG = re.compile(r"<img\b([^>]*?)/?>", re.I)
SOURCE = re.compile(r"<source\b([^>]*?)/?>", re.I)
ATTRIBUTE = re.compile(r"([a-zA-Z-]+)\s*=\s*\"([^\"]*)\"")
HTML_HREF = re.compile(r"(<a\b[^>]*?\bhref=\")([^\"]*)(\")", re.I)
HEADING_1 = re.compile(r"(?m)^# +(.+?)\s*#*\s*$")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
SET_ASIDE = re.compile(r"\x00(\d+)\x00")
# Places where a code span cannot become a link of its own.
NOT_RUNNING_TEXT = (
    re.compile(r"!?\[[^\[\]\n]*\](?:\([^)\n]*\)|\[[^\]\n]*\])"),  # links and images
    re.compile(r"(?m)^ {0,3}#{1,6} [^\n]*$"),  # headings
    re.compile(r"<a\b[^>]*>.*?</a>", re.S | re.I),
    re.compile(r"<[a-zA-Z][^<>]*>"),  # attributes of HTML tags
    re.compile(r"\{\{<.*?>\}\}", re.S),  # shortcodes
)


def split_fences(text: str) -> list[tuple[bool, str]]:
    """Split Markdown into fenced code blocks and everything else."""
    parts: list[tuple[bool, str]] = []
    buffer: list[str] = []
    fence = None
    for line in text.split("\n"):
        match = FENCE.match(line)
        if fence is None and match:
            if buffer:
                parts.append((False, "\n".join(buffer) + "\n"))
            buffer, fence = [line], match.group(1)
        elif fence is not None:
            buffer.append(line)
            closing = line.strip()
            if closing.startswith(fence[0] * len(fence)) and set(closing) == {fence[0]}:
                parts.append((True, "\n".join(buffer) + "\n"))
                buffer, fence = [], None
        else:
            buffer.append(line)
    if fence is not None:
        raise BuildError("a fenced code block is not closed")
    if buffer:
        parts.append((False, "\n".join(buffer)))
    return parts


def outside_code(text: str, change, span=None) -> str:
    """Apply `change` to Markdown with its code left as it is.

    Code spans are set aside while `change` runs, so that it sees a link
    whose text contains code as one link. `span` may give other text for a
    code span that stands in running text: not in a link, a heading, an
    image or an HTML tag. It is asked once for each code span of a section.
    """
    out = []
    for is_code, chunk in split_fences(text):
        if is_code:
            out.append(chunk)
            continue
        spans: list[str] = []

        def aside(match: re.Match) -> str:
            spans.append(match.group(0))
            return f"\x00{len(spans) - 1}\x00"

        changed = change(INLINE_CODE.sub(aside, chunk))
        fixed: set[str] = set()
        if span:
            for pattern in NOT_RUNNING_TEXT:
                for match in pattern.finditer(changed):
                    fixed.update(SET_ASIDE.findall(match.group(0)))

        seen: set[str] = set()

        def back(match: re.Match) -> str:
            code = spans[int(match.group(1))]
            if span and match.group(1) not in fixed and code not in seen:
                seen.add(code)
                return span(code)
            return code

        # Below each heading, the first mention of a name is enough.
        for section in re.split(r"(?m)^(?= {0,3}#{1,6} )", changed):
            seen.clear()
            out.append(SET_ASIDE.sub(back, section))
    return "".join(out)


def outside_fences(text: str, change) -> str:
    return "".join(chunk if is_code else change(chunk) for is_code, chunk in split_fences(text))


def plain_text(markdown: str) -> str:
    """Readable text of a short piece of Markdown, for descriptions."""
    text = HTML_COMMENT.sub("", markdown)
    text = re.sub(r"\{\{<.*?>\}\}", "", text, flags=re.S)
    text = re.sub(r"<[^>]+>", "", text)
    text = INLINE_LINK.sub(lambda m: "" if m.group("bang") else m.group("text"), text)
    text = re.sub(r"[*_`]+", "", text)
    return html.unescape(re.sub(r"\s+", " ", text)).strip()


def first_paragraph(markdown: str) -> str:
    for is_code, chunk in split_fences(markdown):
        if is_code:
            continue
        for block in re.split(r"\n\s*\n", chunk):
            block = block.strip()
            if not block or block[0] in "#|>-<{" or re.match(r"\d+\. ", block):
                continue
            text = plain_text(block)
            if len(text) > 30:
                return text
    return ""


def shorten(text: str, limit: int = 180) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit]
    stop = max(cut.rfind(". "), cut.rfind("? "))
    if stop > limit // 2:
        return cut[: stop + 1]
    return cut[: cut.rfind(" ")].rstrip(",;:") + "…"


def shortcode_string(value: str) -> str:
    return '"' + html.unescape(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


# ---------------------------------------------------------------------------
# The site
# ---------------------------------------------------------------------------


class Site:
    def __init__(self, collector: Path):
        with open(SITE / "pages.toml", "rb") as handle:
            self.manifest = tomllib.load(handle)
        roots = {"fastacme": ROOT, "collector": collector}
        self.repositories: dict[str, Repository] = {}
        for key, entry in self.manifest["repositories"].items():
            root = roots[key]
            if not (root / entry["version_file"]).is_file():
                raise BuildError(
                    f"{root} is not a checkout of {entry['github']}. "
                    "Pass its location with --collector or FASTACME_COLLECTOR_REPO."
                )
            version, released = read_release(root, read_version(root, entry["version_file"]))
            self.repositories[key] = Repository(
                key=key,
                root=root,
                github=entry["github"],
                branch=entry["branch"],
                version=version,
                commit=read_commit(root),
                released=released,
                tags=read_tags(root),
            )
        self.pages: list[Page] = []
        self.by_source: dict[tuple[str, str], Page] = {}
        self.landings: dict[str, Page] = {}
        self.navigation: list[dict] = []
        self.assets: dict[str, Path] = {}
        self.reference = reference.load()
        self.notes = self._load_notes()
        self._targets: dict[str, dict[str, str]] | None = None

    # -- collecting --------------------------------------------------------

    def collect(self) -> None:
        """Create every page, so that links between them can be resolved."""
        for product in self.manifest["product"]:
            repository = self.repositories[product["repository"]]
            landing = self._source_page(product, repository, "", product["landing"], section=True)
            self.landings[repository.key] = landing
            groups = [{"title": "", "items": [self._nav_item(landing)]}]
            for group in product["group"]:
                items = []
                for entry in group["pages"]:
                    kind = entry.get("generate")
                    if kind is None:
                        page = self._source_page(product, repository, entry["slug"], entry)
                    elif kind == "release-notes":
                        page = self._release_notes(product, repository, entry)
                    else:
                        page = self._generated(product, entry)
                    items.append(self._nav_item(page))
                groups.append({"title": group["title"], "items": items})
            self.navigation.append(
                {
                    "id": product["id"],
                    "name": product["name"],
                    "short_name": product.get("short_name", product["name"]),
                    "repository": repository.key,
                    "summary": product["summary"],
                    "path": f"/{product['id']}",
                    "version": repository.version,
                    "released": repository.released,
                    "branch": repository.branch,
                    "release_notes": self._release_notes_url(product, repository),
                    "github": f"https://github.com/{repository.github}",
                    "groups": groups,
                }
            )
        unlisted = self.unlisted_documents()
        if unlisted:
            raise BuildError(
                "documents without a page:\n  " + "\n  ".join(unlisted) + "\nAdd them to pages.toml, "
                "or to `skip` of their repository when they are not documentation."
            )

    def unlisted_documents(self) -> list[str]:
        """Markdown documents of the repositories that pages.toml does not name.

        The documents are the Markdown files in the root of a repository
        and below its `docs` folder.
        """
        unlisted = []
        for key, repository in self.repositories.items():
            skip = set(self.manifest["repositories"][key].get("skip", []))
            files = sorted(repository.root.glob("*.md")) + sorted((repository.root / "docs").rglob("*.md"))
            for file in files:
                path = file.relative_to(repository.root).as_posix()
                if (key, path) not in self.by_source and path not in skip:
                    unlisted.append(f"{repository.github} {path}")
        return unlisted

    def _release_notes_url(self, product: dict, repository: Repository) -> str:
        """Address of the notes of the release that the version names, if the site has them."""
        path = f"{product['id']}/release-notes/{repository.version}"
        return f"/{path}/" if any(page.path == path for page in self.pages) else ""

    def _add(self, page: Page) -> Page:
        if any(other.path == page.path for other in self.pages):
            raise BuildError(f"two pages share the address /{page.path}/")
        self.pages.append(page)
        if page.repository and page.source:
            self.by_source[(page.repository.key, page.source)] = page
        return page

    def _source_page(self, product: dict, repository: Repository, slug: str, entry: dict, section=False) -> Page:
        source = entry["source"]
        if not (repository.root / source).is_file():
            raise BuildError(f"pages.toml names {source}, which is not in {repository.root}")
        path = f"{product['id']}/{slug}".rstrip("/")
        page = Page(
            path=path,
            nav_title=entry["title"],
            product=product["id"],
            repository=repository,
            source=source,
            section=section,
        )
        page.readme = entry.get("readme", False)  # type: ignore[attr-defined]
        return self._add(page)

    def _release_notes(self, product: dict, repository: Repository, entry: dict) -> Page:
        folder = repository.root / entry["source"]
        index = self._add(
            Page(
                path=f"{product['id']}/{entry['slug']}",
                nav_title=entry["title"],
                title=f"{product['name']} release notes",
                product=product["id"],
                section=True,
            )
        )
        index.generate = "release-notes"  # type: ignore[attr-defined]
        versions = sorted((p.stem for p in folder.glob("*.md")), key=version_key, reverse=True)
        if not versions:
            raise BuildError(f"{folder} has no release notes")
        for version in versions:
            page = Page(
                path=f"{index.path}/{version}",
                nav_title=version,
                title=f"{product['name']} {version}",
                product=product["id"],
                repository=repository,
                source=f"{entry['source']}/{version}.md",
                # A branch can hold the notes of the release that is being
                # prepared. A prerelease after the last release has its tag.
                unreleased=not repository.released
                and version_key(version) > version_key(repository.version)
                and f"v{version}" not in repository.tags,
            )
            index.children.append(self._add(page))
        return index

    def _generated(self, product: dict, entry: dict) -> Page:
        page = self._add(
            Page(
                path=f"{product['id']}/{entry['slug']}",
                nav_title=entry["title"],
                title=entry["title"],
                product=product["id"],
                section=entry["generate"] in ("reference", "plugins"),
            )
        )
        page.generate = entry["generate"]  # type: ignore[attr-defined]
        if entry["generate"] == "plugins":
            self._plugin_pages(page)
        return page

    def _nav_item(self, page: Page) -> dict:
        item = {"title": page.nav_title, "path": f"/{page.path}"}
        if page.children:
            item["children"] = [self._nav_item(child) for child in page.children]
        return item

    # -- writing -----------------------------------------------------------

    def write(self) -> None:
        if BUILD.exists():
            shutil.rmtree(BUILD)
        (BUILD / "content").mkdir(parents=True)
        (BUILD / "data").mkdir()
        (BUILD / "assets").mkdir()
        for page in self.pages:
            if page.source:
                self._render_source(page)
        for page in self.pages:
            if not page.source and getattr(page, "generate", None) and not page.body:
                self._render_generated(page)
        for page in self.pages:
            self._write_page(page)
        for entry in self.manifest["site"].get("images", []):
            repository = self.repositories[entry["repository"]]
            for path in entry["paths"]:
                if not (repository.root / path).is_file():
                    raise BuildError(f"pages.toml names the image {path}, which is not in {repository.root}")
                self.assets[f"src/{repository.key}/{path}"] = repository.root / path
        for key, source in sorted(self.assets.items()):
            target = BUILD / "assets" / key
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        site_data = {
            "title": self.manifest["site"]["title"],
            "description": self.manifest["site"]["description"],
            "repositories": {
                key: {
                    "github": f"https://github.com/{repo.github}",
                    "version": repo.version,
                    "commit": repo.commit,
                    "released": repo.released,
                    "branch": repo.branch,
                    "image_style": self.manifest["repositories"][key].get("image_style", "page"),
                }
                for key, repo in self.repositories.items()
            },
        }
        self._write_json(BUILD / "data" / "site.json", site_data)
        self._write_json(BUILD / "data" / "navigation.json", {"products": self.navigation})

    @staticmethod
    def _write_json(path: Path, data) -> None:
        path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    def _write_page(self, page: Page) -> None:
        front = {
            "title": page.title or page.nav_title,
            "linkTitle": page.nav_title,
            "description": page.description,
            "url": page.url,
            "params": {"product": page.product, "path": f"/{page.path}"},
        }
        if page.layout:
            front["layout"] = page.layout
        if page.unreleased:
            front["params"]["unreleased"] = True
        if self.landings.get(page.repository.key if page.repository else "") is page:
            # The breadcrumbs name the landing page of a product after the product.
            front["params"]["crumb"] = next(p["name"] for p in self.manifest["product"] if p["id"] == page.product)
        if page.repository and page.source:
            github = f"https://github.com/{page.repository.github}"
            front["params"]["source"] = f"{github}/blob/{page.repository.branch}/{page.source}"
            front["params"]["edit"] = f"{github}/edit/{page.repository.branch}/{page.source}"
        if page.section:
            target = BUILD / "content" / page.path / "_index.md"
        else:
            target = BUILD / "content" / f"{page.path}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(front, indent=1, ensure_ascii=False) + "\n\n" + page.body.strip() + "\n"
        target.write_text(text, encoding="utf-8")

    # -- pages from Markdown -------------------------------------------------

    def _render_source(self, page: Page) -> None:
        repository = page.repository
        assert repository is not None and page.source is not None
        where = f"{repository.github} {page.source}"
        try:
            text = repository.read(page.source)
            text = outside_fences(text, lambda chunk: HTML_COMMENT.sub("", chunk))
            lead = ""
            if getattr(page, "readme", False):
                text, lead = self._strip_readme_header(text)
            heading = None
            for is_code, chunk in split_fences(text):
                if not is_code:
                    heading = HEADING_1.search(chunk)
                    if heading:
                        break
            if heading:
                page.title = page.title or plain_text(heading.group(1))
                text = text.replace(heading.group(0), "", 1)
            text = self._strip_breadcrumb(text)
            text = outside_fences(text, functools.partial(self._convert_html_images, page))
            text = outside_code(text, functools.partial(self._rewrite_links, page), self._reference_link(page))
            if "{{<" in re.sub(r"\{\{< shot [^\n]*? >\}\}", "", text) or "{{%" in text:
                raise BuildError("text that Hugo would read as a shortcode")
        except BuildError as error:
            raise BuildError(f"{where}: {error}") from None
        page.title = page.title or page.nav_title
        page.description = shorten(lead or first_paragraph(text))
        if lead:
            text = f'<p class="lead">{html.escape(lead)}</p>\n\n{text.lstrip()}'
        page.body = text

    @staticmethod
    def _strip_readme_header(text: str) -> tuple[str, str]:
        """Remove the centered title block of a README. Returns the rest and its tagline."""
        match = re.match(r"\s*<div align=\"center\">\s*\n(.*?)\n</div>\s*\n", text, re.S)
        if not match:
            raise BuildError("the README does not start with a centered title block")
        block = match.group(1)
        heading = HEADING_1.search(block)
        tagline = re.search(r"(?m)^\*\*(.+?)\*\*\s*$", block)
        if not heading:
            raise BuildError("the title block of the README has no heading")
        rest = f"# {heading.group(1)}\n\n" + text[match.end():]
        return rest, plain_text(tagline.group(1)) if tagline else ""

    @staticmethod
    def _strip_breadcrumb(text: str) -> str:
        """Remove the `[FastACME](../README.md) / Page` line that GitHub readers use."""
        return re.sub(r"\A\s*\[[^\]]+\]\((?:\.\./)*README\.md\) / [^\n]+\n", "\n", text)

    def _convert_html_images(self, page: Page, chunk: str) -> str:
        def attributes(raw: str) -> dict[str, str]:
            return {name.lower(): value for name, value in ATTRIBUTE.findall(raw)}

        def shot(image: dict[str, str], dark: str | None = None) -> str:
            if "src" not in image:
                raise BuildError("an <img> has no src")
            parts = [f"src={shortcode_string(self._asset(page, image['src']))}"]
            if dark:
                parts.append(f"dark={shortcode_string(self._asset(page, dark))}")
            parts.append(f"alt={shortcode_string(image.get('alt', ''))}")
            if image.get("width", "").isdigit():
                parts.append(f"width={shortcode_string(image['width'])}")
            return "{{< shot " + " ".join(parts) + " >}}"

        def picture(match: re.Match) -> str:
            inner = match.group(1)
            image = IMG.search(inner)
            if not image:
                raise BuildError("a <picture> has no <img>")
            dark = None
            for source in SOURCE.finditer(inner):
                values = attributes(source.group(1))
                if "dark" in values.get("media", "") and "srcset" in values:
                    dark = values["srcset"].split()[0]
            return shot(attributes(image.group(1)), dark)

        chunk = PICTURE.sub(picture, chunk)
        return IMG.sub(lambda match: shot(attributes(match.group(1))), chunk)

    def _rewrite_links(self, page: Page, chunk: str) -> str:
        if "[![" in chunk:
            raise BuildError("an image inside a link is not supported")

        def inline(match: re.Match) -> str:
            destination = match.group("dest")
            angle = destination.startswith("<")
            if angle:
                destination = destination[1:-1]
            if match.group("bang"):
                new = self._asset(page, destination)
            else:
                new = self._link(page, destination)
            if angle or " " in new:
                new = f"<{new}>"
            return f"{match.group('bang')}[{match.group('text')}]({new}{match.group('title') or ''})"

        chunk = INLINE_LINK.sub(inline, chunk)
        chunk = LINK_DEFINITION.sub(lambda m: m.group(1) + self._link(page, m.group(2)), chunk)
        return HTML_HREF.sub(lambda m: m.group(1) + html.escape(self._link(page, html.unescape(m.group(2)))) + m.group(3), chunk)

    def _markdown(self, page: Page, text: str) -> str:
        """Markdown from a source document, with its links pointing into the site."""
        return outside_code(text, functools.partial(self._rewrite_links, page))

    def _repo_path(self, page: Page, destination: str) -> str:
        """Path in the repository that a relative link of a page points to."""
        assert page.source is not None
        path = urllib.parse.unquote(destination)
        if path.startswith("/"):
            resolved = posixpath.normpath(path.lstrip("/"))
        else:
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(page.source), path))
        if resolved.startswith(".."):
            raise BuildError(f"the link {destination} leaves the repository")
        return "" if resolved == "." else resolved

    def _link(self, page: Page, destination: str) -> str:
        """Address to use on the site for a link written in a source document."""
        if not destination or destination.startswith("#"):
            return destination
        target, _, fragment = destination.partition("#")
        suffix = f"#{fragment}" if fragment else ""
        if SCHEME.match(destination):
            return self._own_github_link(target, suffix) or destination
        repository = page.repository
        assert repository is not None
        path = self._repo_path(page, target)
        found = self.by_source.get((repository.key, path))
        if found:
            return found.url + suffix
        if not (repository.root / path).exists():
            raise BuildError(f"the link {destination} points to nothing in the repository")
        return repository.blob_url(path) + suffix

    def _reference_link(self, page: Page):
        """Function that links a code span to the reference when it names an option or a setting."""
        targets = self._reference_targets().get(page.product)
        if not targets:
            return None

        def link(code: str) -> str:
            address = targets.get(code.strip("`").strip())
            return f"[{code}]({address})" if address else code

        return link

    def _reference_targets(self) -> dict[str, dict[str, str]]:
        """Address of every option and setting of a product that one reference page describes.

        A name that several pages describe is left out, because the text
        around it decides which one is meant.
        """
        if self._targets is None:
            found: dict[str, dict[str, set[str]]] = {}

            def add(page: Page, name: str, anchor: str) -> None:
                found.setdefault(page.product, {}).setdefault(name, set()).add(f"{page.url}#{anchor}")

            for page in self.pages:
                kind = getattr(page, "generate", None)
                plugin = getattr(page, "plugin", None)
                if kind == "command-line":
                    for group in self.reference.main:
                        for argument in group.arguments:
                            add(page, f"--{argument.name}", argument.name)
                elif kind == "settings":
                    for setting in self._leaves(self.reference.settings):
                        add(page, setting.path, setting.path.lower())
                elif plugin is not None:
                    for argument in plugin.arguments:
                        add(page, f"--{argument.name}", argument.name)
            self._targets = {
                product: {name: next(iter(addresses)) for name, addresses in names.items() if len(addresses) == 1}
                for product, names in found.items()
            }
        return self._targets

    def _own_github_link(self, target: str, suffix: str) -> str | None:
        """Site address for a GitHub link to a page that the site has."""
        for repository in self.repositories.values():
            base = f"https://github.com/{repository.github}".lower()
            lowered = target.lower().rstrip("/")
            if lowered == base and suffix in ("", "#readme"):
                return self.landings[repository.key].url
            for kind in ("blob", "tree"):
                prefix = f"{base}/{kind}/{repository.branch}/"
                if lowered.startswith(prefix):
                    found = self.by_source.get((repository.key, target.rstrip("/")[len(prefix):]))
                    if found:
                        return found.url + suffix
        return None

    def _asset(self, page: Page, destination: str) -> str:
        """Copy an image of a source document into the site. Returns its asset name."""
        if SCHEME.match(destination):
            raise BuildError(f"the image {destination} is not part of the repository")
        repository = page.repository
        assert repository is not None
        path = self._repo_path(page, destination.partition("#")[0])
        source = repository.root / path
        if not source.is_file():
            raise BuildError(f"the image {destination} is missing")
        key = f"src/{repository.key}/{path}"
        self.assets[key] = source
        dark = source.with_name(f"{source.stem}-dark{source.suffix}")
        if dark.is_file():
            self.assets[f"src/{repository.key}/{posixpath.dirname(path)}/{dark.name}"] = dark
        return key

    # -- generated pages ---------------------------------------------------

    def _render_generated(self, page: Page) -> None:
        kind = page.generate  # type: ignore[attr-defined]
        writer = {
            "release-notes": self._release_index,
            "reference": self._reference_index,
            "command-line": self._command_line,
            "settings": self._settings,
            "plugins": self._plugin_index,
        }[kind]
        writer(page)

    def _release_index(self, page: Page) -> None:
        repository = page.children[0].repository
        assert repository is not None
        name = next(p["name"] for p in self.manifest["product"] if p["id"] == page.product)
        releases = f"https://github.com/{repository.github}/releases"
        if repository.released:
            describes = f"describes version {repository.version}"
        else:
            describes = f"follows the `{repository.branch}` branch, which is ahead of version {repository.version}"
        parts = [
            f"The notes of every release of {name}, newest first. This documentation {describes}. "
            f"Downloads are on the [releases page]({releases}).",
            "",
            '<ul class="page-list">',
        ]
        for child in page.children:
            description = f"Not released yet. {child.description}" if child.unreleased else child.description
            parts.append(
                f'<li><a href="{child.url}">{html.escape(child.title)}</a>'
                f"<span>{html.escape(description)}</span></li>"
            )
        parts.append("</ul>")
        page.description = f"What changed in each release of {name}."
        page.body = "\n".join(parts)

    def _load_notes(self) -> dict:
        with open(SITE / "reference" / "notes.toml", "rb") as handle:
            notes = tomllib.load(handle)
        known = {plugin.path for plugin in self.reference.plugins}
        unknown = set(notes.get("plugin", {})) - known
        if unknown:
            raise BuildError(
                f"website/reference/notes.toml describes plugins that the client does not have: {sorted(unknown)}"
            )
        return notes

    def _page_url(self, product: str, slug: str) -> str:
        path = f"{product}/{slug}"
        if not any(page.path == path for page in self.pages):
            raise BuildError(f"the reference pages link to /{path}/, which pages.toml does not list")
        return f"/{path}/"

    def _reference_text(self, text: str, base: str) -> str:
        """HTML for a description from the reference data."""

        def link(match: re.Match) -> str:
            href = html.unescape(match.group(2))
            if href.startswith("/reference/"):
                target = f"{base}/{href[len('/reference/'):]}".rstrip("/")
                page, _, fragment = target.partition("#")
                if not any(p.path == page.strip("/") for p in self.pages):
                    raise BuildError(f"the reference data links to {href}, which has no page")
                href = f"/{page.strip('/')}/" + (f"#{fragment}" if fragment else "")
            elif href.startswith("/"):
                raise BuildError(f"the reference data links to {href}, which this site does not have")
            return f'{match.group(1)}"{html.escape(href)}"'

        text = re.sub(r"(<a\s+href=)[\"']([^\"']*)[\"']", link, text)
        paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
        return "".join(f"<p>{p}</p>" for p in paragraphs)

    def _options(self, arguments: list[reference.Argument], base: str, prefix: str = "") -> str:
        rows = ['<dl class="options">']
        for argument in arguments:
            name = html.escape(argument.name)
            tags = '<span class="tag">secret</span>' if argument.secret else ""
            rows.append(
                f'<dt id="{prefix}{name}"><code>--{name}</code>{tags} '
                f'<a class="anchor" href="#{prefix}{name}" aria-label="Link to the option --{name}">#</a></dt>'
            )
            body = self._reference_text(argument.description, base) or "<p>No description.</p>"
            if argument.default is not None:
                body += f'<p class="default">Default: <code>{html.escape(argument.default)}</code></p>'
            rows.append(f"<dd>{body}</dd>")
        rows.append("</dl>")
        return "\n".join(rows)

    def _reference_index(self, page: Page) -> None:
        base = f"/{page.path}"
        product = page.product
        count = len(self.reference.plugins)
        settings = sum(1 for _ in self._leaves(self.reference.settings))
        repository = self.repositories["fastacme"]
        if repository.released:
            describes = f"FastACME {repository.version}"
        else:
            describes = f"the {repository.branch} branch of FastACME, which is ahead of release {repository.version}"
        page.description = "Command line options, plugins and settings of the FastACME client."
        page.body = f"""
The reference describes {describes}. It is written from the descriptions that are part of the client, so it lists exactly the options that this version accepts.

<div class="cards">
<a class="card" href="{base}/command-line/"><strong>Command line</strong><span>Options of <code>wacs</code> for creating, renewing and managing certificates without the menu.</span></a>
<a class="card" href="{base}/plugins/"><strong>Plugins</strong><span>The {count} plugins that find names, validate them and store and install certificates, each with its options.</span></a>
<a class="card" href="{base}/settings/"><strong>settings.json</strong><span>The {settings} settings that change the defaults of the client.</span></a>
</div>

To see the same descriptions in the terminal, run `wacs --help`. The [guide to unattended use]({self._page_url(product, 'unattended')}) shows how the options fit together.
"""

    def _command_line(self, page: Page) -> None:
        base = f"/{page.product}/reference"
        parts = [
            "Every question of the interactive menu has a command line option, so that a certificate can be "
            "created from a script. The options on this page belong to the client itself. Each "
            f"[plugin]({base}/plugins/) adds its own options, which are listed [below](#plugin-options) "
            "and described on the page of the plugin.",
            "",
            f"The [guide to unattended use]({self._page_url(page.product, 'unattended')}) explains how the "
            "options work together. An option marked <span class=\"tag\">secret</span> accepts a reference to the "
            "secret vault in place of the value itself.",
            "",
        ]
        for group in self.reference.main:
            title = {"Main": "Main options", "Account": "ACME account options"}.get(group.name, group.name)
            parts += [f"## {title}", "", self._options(group.arguments, base), ""]
        parts += ["## Plugin options", ""]
        for key, label in reference.PLUGIN_TYPES:
            plugins = [p for p in self.reference.plugins if p.type == key and p.arguments]
            if not plugins:
                continue
            parts += [
                f"### {self.notes['type'][key]['title']}",
                "",
                '<div class="table-wrap"><table class="data compact"><thead><tr><th>Plugin</th><th>Selected with</th><th>Options</th></tr></thead><tbody>',
            ]
            for plugin in plugins:
                url = f"{base}/plugins/{plugin.path}/"
                options = " ".join(
                    f'<a href="{url}#{html.escape(a.name)}"><code>--{html.escape(a.name)}</code></a>' for a in plugin.arguments
                )
                parts.append(
                    f'<tr><td><a href="{url}">{html.escape(self._plugin_title(plugin))}</a></td>'
                    f"<td><code>{html.escape(plugin.condition or '')}</code></td><td>{options}</td></tr>"
                )
            parts += ["</tbody></table></div>", ""]
        page.description = "Every command line option of the FastACME client, with the options that each plugin adds."
        page.body = "\n".join(parts)

    @staticmethod
    def _leaves(settings: list[reference.Setting]):
        for setting in settings:
            if setting.is_group:
                yield from Site._leaves(setting.children)
            else:
                yield setting

    def _settings(self, page: Page) -> None:
        base = f"/{page.product}/reference"
        troubleshooting = self._page_url(page.product, "troubleshooting")
        parts = [
            "`settings.json` holds the defaults of the client. The release archive contains the template "
            "`settings_default.json`. On the first run the client copies it to `settings.json` in its configuration "
            f"folder, and from then on it reads that copy. See [startup and permissions]({troubleshooting}#startup-and-permissions) "
            "when a change seems to have no effect.",
            "",
            "The file is JSON. A setting such as `Validation.Dns.PropagationDelay` is the value `PropagationDelay` "
            "in the object `Dns` in the object `Validation`. To see the values that a client uses, run `wacs --config`. "
            "Keep its output private.",
            "",
        ]

        def describe(setting: reference.Setting) -> str:
            a = setting.attributes
            kind = a.get("type", "")
            if a.get("subtype"):
                kind += f", {a['subtype']}"
            anchor = html.escape(setting.path.lower())
            head = (
                f'<dt id="{anchor}"><code>{html.escape(setting.path)}</code><span class="tag plain">{html.escape(kind)}</span> '
                f'<a class="anchor" href="#{anchor}" aria-label="Link to the setting {html.escape(setting.path)}">#</a></dt>'
            )
            body = self._reference_text(a.get("description", ""), base)
            default = a.get("default")
            if default is not None and default != "null":
                extra = f" ({html.escape(a['defaultExtra'])})" if a.get("defaultExtra") else ""
                body += f'<p class="default">Default: <code>{html.escape(default.strip(chr(39)))}</code>{extra}</p>'
            if a.get("nullBehaviour"):
                body += f'<p class="default">When not set: {self._inline(a["nullBehaviour"], base)}</p>'
            for label, css in (("tip", "tip"), ("warning", "warning")):
                if a.get(label):
                    body += f'<div class="alert alert-{css}"><p class="alert-title">{label.capitalize()}</p>{self._reference_text(a[label], base)}</div>'
            return f"{head}\n<dd>{body or '<p>No description.</p>'}</dd>"

        def group(setting: reference.Setting, level: int) -> None:
            leaves = [child for child in setting.children if not child.is_group]
            groups = [child for child in setting.children if child.is_group]
            if not leaves and not groups:
                return
            parts.extend([f"{'#' * level} {setting.path}", ""])
            if leaves:
                parts.extend(['<dl class="options settings">', *[describe(leaf) for leaf in leaves], "</dl>", ""])
            for child in groups:
                group(child, min(level + 1, 4))

        for top in self.reference.settings:
            group(top, 2)
        page.description = "Every value of settings.json, the file with the defaults of the FastACME client."
        page.body = "\n".join(parts)

    def _inline(self, text: str, base: str) -> str:
        rendered = self._reference_text(text, base)
        return rendered[3:-4] if rendered.count("<p>") == 1 else rendered

    # -- plugins -------------------------------------------------------------

    def _plugin_title(self, plugin: reference.Plugin) -> str:
        return self.notes.get("plugin", {}).get(plugin.path, {}).get("title", plugin.name)

    def _plugin_pages(self, index: Page) -> None:
        """Create the pages below the plugin index: one for each type and each plugin."""
        type_pages: dict[str, Page] = {}
        for key, label in reference.PLUGIN_TYPES:
            if key == "validation":
                continue
            path = f"{index.path}/{key.replace('.', '/')}"
            parent = index
            if key.startswith("validation."):
                if "validation" not in type_pages:
                    validation = self._add(
                        Page(path=f"{index.path}/validation", nav_title="Validation", title="Validation plugins", product=index.product, section=True)
                    )
                    validation.plugin_type = "validation"  # type: ignore[attr-defined]
                    index.children.append(validation)
                    type_pages["validation"] = validation
                parent = type_pages["validation"]
            titles = self.notes["type"][key]
            page = self._add(
                Page(path=path, nav_title=titles["nav"], title=titles["title"], product=index.product, section=True)
            )
            page.plugin_type = key  # type: ignore[attr-defined]
            parent.children.append(page)
            type_pages[key] = page
        for plugin in self.reference.plugins:
            parent = type_pages[plugin.type]
            page = self._add(
                Page(
                    path=f"{index.path}/{plugin.path}",
                    nav_title=self._plugin_title(plugin),
                    title=self._plugin_title(plugin),
                    product=index.product,
                )
            )
            page.plugin = plugin  # type: ignore[attr-defined]
            parent.children.append(page)
        # A page of a type lists its plugins before any narrower types.
        for page in type_pages.values():
            page.children.sort(key=lambda child: (child.section, 0))
        self._type_pages = type_pages

    def _plugin_archives(self) -> dict[str, str]:
        """Name of the release archive of each plugin that is a separate download."""
        archives: dict[str, str] = {}
        wanted = {plugin.id.lower(): plugin for plugin in self.reference.plugins if plugin.external}
        for folder in sorted((ROOT / "src").glob("plugin.*")):
            for source in folder.rglob("*.cs"):
                text = source.read_text(encoding="utf-8-sig", errors="replace").lower()
                for ident in wanted:
                    if ident in text:
                        archives[ident] = folder.name
        missing = [plugin.name for ident, plugin in wanted.items() if ident not in archives]
        if missing:
            raise BuildError(f"no src/plugin.* project declares these plugins: {missing}")
        return archives

    def _requirements(self) -> dict[str, tuple[str, str]]:
        """Rows of the provider table of the DNS-01 guide, by provider name."""
        repository = self.repositories["fastacme"]
        text = repository.read("DNS-01.md")
        section = re.search(r"(?ms)^## Provider requirements\n(.*?)(?=^## )", text)
        if not section:
            raise BuildError("DNS-01.md has no section named Provider requirements")
        rows = {}
        for line in section.group(1).splitlines():
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) == 3 and not set(cells[0]) <= set("-: ") and cells[0] != "Provider":
                rows[cells[0]] = (cells[1], cells[2])
        return rows

    def _plugin_index(self, index: Page) -> None:
        base = f"/{index.product}/reference"
        product = index.product
        archives = self._plugin_archives()
        requirements = self._requirements()
        version = self.repositories["fastacme"].version
        guide = self.by_source[("fastacme", "DNS-01.md")]
        guide_page = Page(path=guide.path, nav_title="", product=product, repository=guide.repository, source=guide.source)
        used_rows: set[str] = set()
        install = self._page_url(product, "getting-started") + "#add-a-dns-provider-plugin"

        def availability(plugin: reference.Plugin) -> str:
            note = self.notes.get("plugin", {}).get(plugin.path, {})
            where = "Windows only. " if note.get("windows") else ""
            if plugin.external:
                archive = f"{archives[plugin.id.lower()]}.v{version}.zip"
                return (
                    f"{where}Separate download. Extract <code>{html.escape(archive)}</code> from the same release next to "
                    f'the pluggable client. See <a href="{install}">add a plugin</a>.'
                )
            return f"{where}Part of the client."

        def table(plugins: list[reference.Plugin]) -> str:
            rows = ['<div class="table-wrap"><table class="data"><thead><tr><th>Plugin</th><th>Selected with</th><th>What it does</th></tr></thead><tbody>']
            for plugin in plugins:
                selected = plugin.condition or self._condition(plugin)
                packaging = "" if not plugin.external else ' <span class="tag plain">separate download</span>'
                rows.append(
                    f'<tr><td><a href="{base}/plugins/{plugin.path}/">{html.escape(self._plugin_title(plugin))}</a>{packaging}</td>'
                    f"<td><code>{html.escape(selected)}</code></td><td>{html.escape(plugin.description)}</td></tr>"
                )
            rows.append("</tbody></table></div>")
            return "\n".join(rows)

        # The plugin index.
        steps = self.notes["type"]
        parts = [self.notes["index"]["intro"].strip(), ""]
        for key, label in reference.PLUGIN_TYPES:
            if key == "validation":
                parts += ["## Validation for any challenge", "", steps[key]["summary"].strip(), ""]
            else:
                parts += [f"## [{steps[key]['title']}]({self._type_pages[key].url})", "", steps[key]["summary"].strip(), ""]
            parts += [table([p for p in self.reference.plugins if p.type == key]), ""]
        index.description = "The plugins of the FastACME client, by the step of a renewal that they handle."
        index.body = "\n".join(parts)

        # A page for each type.
        for key, page in self._type_pages.items():
            parts = [steps[key]["summary"].strip(), ""]
            if key == "validation":
                for sub in (name for name, _ in reference.PLUGIN_TYPES if name.startswith("validation.")):
                    parts += [f"## [{steps[sub]['title']}]({self._type_pages[sub].url})", "", steps[sub]["summary"].strip(), ""]
                    parts += [table([p for p in self.reference.plugins if p.type == sub]), ""]
                parts += ["## Any challenge", ""]
            parts += [table([p for p in self.reference.plugins if p.type == key]), ""]
            if steps[key].get("more"):
                parts += [self._markdown(guide_page, steps[key]["more"].strip()), ""]
            page.description = shorten(plain_text(steps[key]["summary"]))
            page.body = "\n".join(parts)

        # A page for each plugin.
        for plugin in self.reference.plugins:
            page = next(p for p in self.pages if getattr(p, "plugin", None) is plugin)
            note = self.notes.get("plugin", {}).get(plugin.path, {})
            type_page = self._type_pages[plugin.type]
            selected = plugin.condition or self._condition(plugin)
            facts = [
                ("Step", f'<a href="/{type_page.path}/">{html.escape(steps[plugin.type]["title"])}</a>'),
                ("Selected with", f"<code>{html.escape(selected)}</code>"),
                ("Availability", availability(plugin)),
            ]
            if plugin.provider:
                facts.append(("Provider", html.escape(plugin.provider)))
            parts = [
                f'<p class="lead">{html.escape(plugin.description)}</p>',
                "",
                '<table class="data facts"><tbody>',
                *[f"<tr><th>{name}</th><td>{value}</td></tr>" for name, value in facts],
                "</tbody></table>",
                "",
            ]
            if note.get("text"):
                parts += [self._markdown(guide_page, note["text"].strip()), ""]
            parts += ["## Options", ""]
            if plugin.arguments:
                parts += [self._options(plugin.arguments, base), ""]
            else:
                parts += ["This plugin has no options of its own.", ""]
            for label in note.get("requirements", []):
                if label not in requirements:
                    raise BuildError(
                        f"website/reference/notes.toml names the provider row '{label}' for {plugin.path}, "
                        "which the table in DNS-01.md does not have"
                    )
                used_rows.add(label)
                before, cleanup = requirements[label]
                suffix = f" ({label})" if len(note["requirements"]) > 1 else ""
                parts += [
                    f"## Before the first run{suffix}",
                    "",
                    self._markdown(guide_page, before),
                    "",
                    f"## Cleanup{suffix}",
                    "",
                    self._markdown(guide_page, cleanup),
                    "",
                ]
            if note.get("requirements"):
                parts += [
                    f"These notes come from the [provider requirements]({guide.url}#provider-requirements) of the DNS-01 guide, "
                    "which also covers resolver settings and stored credentials.",
                    "",
                ]
            page.description = shorten(f"{plugin.description}. Options of the {self._plugin_title(plugin)} plugin of FastACME.")
            page.body = "\n".join(parts)
        unused = set(requirements) - used_rows
        if unused:
            raise BuildError(
                f"DNS-01.md has provider rows that no plugin page shows: {sorted(unused)}. "
                "Name them under the plugin in website/reference/notes.toml."
            )

    @staticmethod
    def _condition(plugin: reference.Plugin) -> str:
        step = plugin.type.split(".")[0]
        return f"--{step} {plugin.trigger.lower()}"


# ---------------------------------------------------------------------------
# Hugo and checks
# ---------------------------------------------------------------------------


def find_hugo(explicit: str | None) -> str:
    command = explicit or os.environ.get("HUGO") or "hugo"
    try:
        result = subprocess.run([command, "version"], capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        raise BuildError(
            f"Hugo was not found as '{command}'. Install Hugo {'.'.join(map(str, HUGO_MINIMUM))} or later, "
            "or pass its location with --hugo. See website/README.md."
        ) from None
    match = re.search(r"v(\d+)\.(\d+)\.(\d+)", result.stdout)
    if not match or tuple(map(int, match.groups())) < HUGO_MINIMUM:
        raise BuildError(f"Hugo {'.'.join(map(str, HUGO_MINIMUM))} or later is needed. Found: {result.stdout.strip()[:80]}")
    return command


def run_hugo(hugo: str, output: Path, address: str, offline: bool) -> None:
    # Hugo writes every link relative to the page that holds it, so the
    # address of the site is only needed for the canonical links.
    environment = dict(
        os.environ,
        HUGO_PARAMS_OFFLINE="true" if offline else "false",
        HUGO_PARAMS_CANONICAL=address,
    )
    command = [
        hugo,
        "--source", str(SITE),
        "--destination", str(output),
        "--baseURL", "/",
        "--cleanDestinationDir",
        "--minify",
        "--logLevel", "warn",
    ]
    result = subprocess.run(command, env=environment, capture_output=True, text=True, check=False)
    log = "\n".join(
        line for line in (result.stdout + result.stderr).splitlines()
        if line.strip() and "hugo-python-distributions" not in line
    )
    if result.returncode != 0 or re.search(r"(?m)^(WARN|ERROR)", log):
        raise BuildError(f"Hugo reported problems:\n{log}")


def fix_error_page(output: Path) -> None:
    """Let 404.html find the site from an address of any depth.

    A web server shows the page for addresses in any folder, so its links
    cannot be relative to the page as the links of the other pages are.
    They start at the address of the site, or at the root of the host when
    the address is not known. Hugo writes that root as a relative address,
    which is corrected here.
    """
    page = output / "404.html"
    text = page.read_text(encoding="utf-8")
    if "<base href=" not in text:
        raise BuildError("404.html has no base address")
    page.write_text(re.sub(r'<base href="?\./"?>', '<base href="/">', text), encoding="utf-8")


class _Document(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.repeated: set[str] = set()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if values.get("id"):
            if values["id"] in self.ids:
                self.repeated.add(values["id"])
            self.ids.add(values["id"])
        if tag == "a" and values.get("name"):
            self.ids.add(values["name"])
        for name in ("href", "src"):
            if values.get(name) is not None and not (tag == "link" and values.get("rel") == "canonical"):
                self.links.append(values[name])
        if values.get("srcset"):
            self.links.extend(part.split()[0] for part in values["srcset"].split(",") if part.strip())
        # Hugo only makes the addresses in these attributes relative. An
        # address in any other attribute would break below a subfolder.
        for name, value in attrs:
            if name not in ("href", "src", "srcset") and value and value.startswith("/") and not value.startswith("//"):
                self.links.append(value)


def check_links(output: Path) -> int:
    """Check that every link inside the built site leads to a page and an anchor that exist.

    Returns the number of links.
    """
    documents: dict[Path, _Document] = {}
    for path in output.rglob("*.html"):
        document = _Document()
        document.feed(path.read_text(encoding="utf-8"))
        documents[path.resolve()] = document
    problems = []
    for path, document in sorted(documents.items()):
        for name in sorted(document.repeated):
            problems.append(f"{path.relative_to(output)}: the id {name} is used more than once")
        for link in document.links:
            if SCHEME.match(link) or link.startswith("//"):
                continue
            target, _, fragment = link.partition("#")
            target = urllib.parse.unquote(target.partition("?")[0])
            if target.startswith("/"):
                problems.append(f"{path.relative_to(output)}: {link} is not relative")
                continue
            resolved = (path.parent / target).resolve() if target else path
            if resolved.is_dir():
                resolved = resolved / "index.html"
            if not resolved.is_file():
                problems.append(f"{path.relative_to(output)}: {link} leads to a page that does not exist")
            elif fragment and resolved in documents:
                if urllib.parse.unquote(fragment) not in documents[resolved].ids:
                    problems.append(f"{path.relative_to(output)}: {link} names an anchor that does not exist")
    if problems:
        raise BuildError("problems in the built site:\n  " + "\n  ".join(problems))
    return sum(len(document.links) for document in documents.values())


VOID_ELEMENTS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
BLOCK_ELEMENTS = {"p", "li", "dt", "dd", "td", "th", "tr", "div", "pre", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "br"}


class _SearchText(HTMLParser):
    """Collects the text of a built page for the search, one entry for each section.

    A section starts at a heading of level 2 or 3, and at an option or
    setting of the reference.
    """

    SKIPPED_TAGS = {"script", "style", "button", "svg", "details", "h1"}
    SKIPPED_CLASSES = {"anchor", "copy", "tag", "breadcrumbs"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.sections: list[dict] = [{"anchor": "", "heading": "", "text": []}]
        self.open: list[tuple[str, bool, bool]] = []  # tag, skipped, names a section
        self.inside = False
        self.heading_section = self.sections[0]

    def _skipping(self) -> bool:
        return any(skipped for _, skipped, _ in self.open)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        classes = set((values.get("class") or "").split())
        if tag == "article" and "prose" in classes:
            self.inside = True
            return
        if not self.inside:
            return
        if tag == "img" and "if-dark" not in classes and values.get("alt") and not self._skipping():
            self.sections[-1]["text"].append(f" {values['alt']} ")
        if tag in VOID_ELEMENTS:
            if tag == "br":
                self.handle_data(" ")
            return
        skipped = tag in self.SKIPPED_TAGS or bool(classes & self.SKIPPED_CLASSES)
        names = False
        if not self._skipping() and not skipped and values.get("id") and tag in ("h2", "h3", "dt"):
            self.sections.append({"anchor": values["id"], "heading": "", "text": []})
            if tag != "dt":
                self.heading_section = self.sections[-1]
            names = True
        elif tag in BLOCK_ELEMENTS:
            self.handle_data(" ")
        self.open.append((tag, skipped, names))

    def handle_endtag(self, tag):
        if tag == "article":
            self.inside = False
            return
        if not self.inside or tag in VOID_ELEMENTS:
            return
        while self.open:
            name, _, _ = self.open.pop()
            if name == tag:
                break
        if tag == "dl" and self.sections[-1] is not self.heading_section:
            # Text after a list of options belongs to the section of the list.
            self.sections.append(self.heading_section)
        if tag in BLOCK_ELEMENTS:
            self.handle_data(" ")

    def handle_data(self, data):
        if not self.inside or self._skipping():
            return
        naming = next((True for _, _, names in reversed(self.open) if names), False)
        if naming:
            self.sections[-1]["heading"] += data
        else:
            self.sections[-1]["text"].append(data)


def write_search_index(output: Path, site: "Site") -> int:
    """Write search-index.js, which the search of the site loads. Returns the number of entries."""
    products = [product["name"] for product in site.manifest["product"]]
    ids = [product["id"] for product in site.manifest["product"]]
    # Release notes repeat what the guides say, so the search ranks them lower.
    listed = [("", site.manifest["site"]["title"], -1, 1)]
    listed += [
        (page.path, page.title or page.nav_title, ids.index(page.product), 0.5 if "/release-notes/" in page.path else 1)
        for page in site.pages
    ]
    pages, sections = [], []
    for path, title, product, weight in listed:
        document = output / path / "index.html"
        if not document.is_file():
            raise BuildError(f"Hugo did not write {document}")
        parser = _SearchText()
        parser.feed(document.read_text(encoding="utf-8"))
        seen: list[dict] = []
        for section in parser.sections:
            if not any(section is other for other in seen):
                seen.append(section)
        for section in seen:
            text = " ".join("".join(section["text"]).split())
            heading = " ".join(section["heading"].split())
            if not text and not heading:
                continue
            sections.append([len(pages), section["anchor"], heading, text])
        pages.append([f"/{path}/" if path else "/", title, product, weight])
    data = {"products": products, "pages": pages, "sections": sections}
    text = "window.fastacmeSearchIndex = " + json.dumps(data, ensure_ascii=False, separators=(",", ":")) + ";\n"
    (output / "search-index.js").write_text(text, encoding="utf-8")
    return len(sections)


def write_sitemap(output: Path, site: "Site", address: str) -> None:
    """Write sitemap.xml with the public address of every page."""
    base = address.rstrip("/")
    lines = ['<?xml version="1.0" encoding="utf-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for path in [""] + [page.path for page in site.pages]:
        location = f"{base}/{path}/" if path else f"{base}/"
        lines.append(f"  <url><loc>{html.escape(location)}</loc></url>")
    lines.append("</urlset>")
    (output / "sitemap.xml").write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_offline(output: Path) -> None:
    """Point links at index.html files, so that the site opens from a folder without a web server."""

    def fix(match: re.Match) -> str:
        link = match.group(2)
        if SCHEME.match(link) or link.startswith(("#", "//")):
            return match.group(0)
        target, mark, fragment = link.partition("#")
        if target in (".", "..") or target.endswith("/"):
            target = target.rstrip("/") + "/index.html"
        return f"{match.group(1)}{target}{mark}{fragment}{match.group(3)}"

    for path in output.rglob("*.html"):
        text = path.read_text(encoding="utf-8")
        path.write_text(re.sub(r"(<a\b[^>]*?\bhref=\")([^\"]*)(\")", fix, text), encoding="utf-8")


def build(arguments: argparse.Namespace) -> Path:
    collector = Path(
        arguments.collector or os.environ.get("FASTACME_COLLECTOR_REPO") or ROOT.parent / "FastACME-Collector"
    ).resolve()
    output = Path(arguments.output).resolve()
    hugo = find_hugo(arguments.hugo)
    site = Site(collector)
    site.collect()
    site.write()
    address = arguments.address.strip()
    if address and not re.match(r"https?://[^/]+", address):
        raise BuildError("--address takes the full public address of the site, such as https://docs.example.org/")
    run_hugo(hugo, output, address, arguments.offline)
    links = check_links(output)
    fix_error_page(output)
    entries = write_search_index(output, site)
    if address:
        write_sitemap(output, site, address)
    if arguments.offline:
        make_offline(output)
    pages = sum(1 for _ in output.rglob("*.html"))
    versions = " and ".join(f"{repo.github.split('/')[1]} {repo.version}" for repo in site.repositories.values())
    print(f"Built {pages} pages for {versions} in {output}.")
    print(f"Checked {links} links. The search covers {entries} sections.")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the FastACME documentation site.")
    parser.add_argument("--collector", help="checkout of FastACME-Collector (default: next to this repository)")
    parser.add_argument("--output", default=str(SITE / "public"), help="folder for the finished site")
    parser.add_argument(
        "--address",
        default=os.environ.get("FASTACME_DOCS_ADDRESS", ""),
        help="public address of the site, such as https://docs.example.org/. Adds canonical links and a sitemap. "
        "The site works at any address without it.",
    )
    parser.add_argument("--offline", action="store_true", help="make a copy that opens from a folder without a web server")
    parser.add_argument("--hugo", help="location of the Hugo executable")
    parser.add_argument("--serve", type=int, nargs="?", const=8080, metavar="PORT", help="serve the finished site on this computer")
    arguments = parser.parse_args()
    try:
        output = build(arguments)
    except (BuildError, reference.ReferenceError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if arguments.serve:
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(output))
        with http.server.ThreadingHTTPServer(("127.0.0.1", arguments.serve), handler) as server:
            print(f"Serving http://127.0.0.1:{arguments.serve}/ until Ctrl+C.")
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
