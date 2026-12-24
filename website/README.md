# Documentation site

This folder builds one website from the documentation of FastACME and [FastACME Collector](https://github.com/michaelf-coding/FastACME-Collector). The pages are not written here. Each page is built from the Markdown file that lives next to the code it describes, so the site and the repositories cannot drift apart. The reference pages are written from the descriptions that are part of the client.

The result is a folder of static files. It needs no server-side code, no database and no JavaScript packages, and it works at any address and in any subfolder.

## Build the site

You need:

- Python 3.11 or later. The build uses only the standard library.
- [Hugo](https://gohugo.io/installation/) 0.170 or later. Hugo is a single executable. The site is tested with Hugo 0.172.1.
- A checkout of FastACME-Collector. By default the build looks for it next to this repository.

```sh
git clone https://github.com/michaelf-coding/FastACME-Collector.git ../FastACME-Collector
python3 website/build.py
```

The finished site is in `website/public`. The build stops with a message when a page links to a file, a page or a heading that does not exist, so a build that finishes has no broken links inside the site.

| Option | Purpose |
| --- | --- |
| `--collector <folder>` | Checkout of FastACME-Collector, if it is not next to this repository. The environment variable `FASTACME_COLLECTOR_REPO` does the same. |
| `--output <folder>` | Folder for the finished site. The default is `website/public`. |
| `--address <address>` | Public address of the site, such as `https://docs.example.org/`. Adds canonical links and `sitemap.xml`. The environment variable `FASTACME_DOCS_ADDRESS` does the same. |
| `--offline` | Makes a copy that opens from a folder without a web server. |
| `--hugo <file>` | Location of the Hugo executable, if it is not on the path. The environment variable `HUGO` does the same. |
| `--serve [port]` | Serves the finished site on this computer after the build, on port 8080 by default. |

To preview the site while you edit a document, run the build again and reload the page:

```sh
python3 website/build.py --serve
```

## Host the site

Copy the contents of `website/public` to any static web host. Every link inside the site is relative to the page that holds it, so the same files work at `https://docs.example.org/` and at `https://example.org/fastacme/docs/`.

Pass `--address` when you know the public address. Search engines then get a canonical address for every page and a sitemap. The error page `404.html` also needs the address when the site is in a subfolder, because a web server shows it for addresses of any depth.

Configure the web server to send `404.html` for addresses that do not exist. GitHub Pages, GitLab Pages, Cloudflare Pages and Netlify do this without configuration.

The workflow [`docs.yml`](../.github/workflows/docs.yml) runs the tests and builds the site for every pull request and for every push to `main`. It keeps the result for 14 days as an artifact named `documentation-site`, which can be downloaded from the run and uploaded to a host as it is.

### GitHub Pages

The same workflow publishes the site to GitHub Pages when Pages is turned on for the repository. In the settings of the repository, open **Pages** and choose **GitHub Actions** as the source. The address of the site is then `https://<owner>.github.io/<repository>/`, or the custom domain that is set on the same page. The workflow asks GitHub for the address and passes it to the build, so a new domain needs no other change.

The site is published by a run for `main`:

- after every push to `main`,
- after a release is published, so that the site names the new release,
- once a day, which picks up changes to the documents of FastACME-Collector,
- when the workflow is started by hand for `main`, on the **Actions** page of the repository.

A run for a pull request builds the site and does not publish it. While Pages is turned off, as in a fork, a run for `main` builds the site and says in a notice that it was not published.

A run that publishes the site builds it with `--address`, so the `documentation-site` artifact of that run names the published address in its canonical links.

To take the site offline, unpublish it on the **Pages** settings page.

### Which version the site describes

The site describes the checkouts that it is built from. When a checkout is the tagged release of its version, the pages show that version. Otherwise they show the name of the branch and a note that the branch is ahead of the last release, because `main` can describe changes that are not released yet. The last release is the nearest release tag in the history of the checkout. Release notes of a later version that has no tag, which a branch holds while that release is prepared, are marked as not released yet.

To publish documentation that matches the releases, build from the release tags of both repositories. Fetch the tags first. A shallow clone without tags counts as a branch.

## What goes where

| Path | Content |
| --- | --- |
| `pages.toml` | The pages of the site, their order in the navigation and the Markdown file of each page. |
| `build.py` | Collects the pages, rewrites their links, runs Hugo and checks the result. |
| `reference.py` | Reads the reference data, generates it from the client and checks that it is current. |
| `reference/*.yml` | Options, plugins and settings as the client describes them. Written by `wacs --docs`. |
| `reference/notes.toml` | Text for the plugin pages that the client does not provide. |
| `content/_index.md` | The home page, the only page that is written here. |
| `layouts`, `assets`, `static` | Templates, styles and scripts of the site. |
| `tests` | Tests of the build scripts. |

The build writes its working files to `website/.build` and `website/resources`. Both are ignored by Git, like `website/public`.

## Add or move a page

1. Write the Markdown file where it belongs in its repository. Start it with a level 1 heading. Link to other documents with relative links, as GitHub expects them.
2. Add the page to `pages.toml`.
3. Build the site.

The build stops when a Markdown file in the root of a repository or below its `docs` folder has no page. A file that is not documentation, such as a template, goes in the `skip` list of its repository in `pages.toml`.

Links between documents keep working on GitHub and on the site. The build turns a link to a document that has a page into a link to that page. A link to any other file of the repository, such as a source file, becomes a link to that file on GitHub.

In the documents of FastACME, a code span that names an option or a setting, such as `--renew` or `Csr.DefaultCsr`, links to its entry in the reference. The build adds the link to the first mention below each heading. A name that more than one plugin uses gets no link.

Screenshots also stay next to the documents. For a screenshot with a dark version, name the dark file with the suffix `-dark`, such as `hosts.png` and `hosts-dark.png`. The site then shows the version that matches the color scheme of the reader.

## Update the reference

The reference pages come from three files that the client writes itself: `arguments.yml`, `plugins.yml` and `settings.yml`. Update them when an option, a plugin or a setting changes.

```powershell
python website/reference.py generate C:\temp\reference
python website/reference.py update C:\temp\reference
```

`generate` builds the client and every plugin with the .NET SDK that [`global.json`](../global.json) names, puts the plugin libraries next to the client and runs it with the hidden option `--docs` in the given folder, which has to be empty. `update` copies the three files into `website/reference`. Commit the result.

Run `generate` on Windows. The plugins for IIS and the Windows certificate stores are only part of a client that runs on Windows, and the reference would lose their pages otherwise. On other systems `generate --partial` tries the build, and `update` refuses its result.

`python website/reference.py check <folder>` compares a folder with the files in `website/reference` without changing anything. Its exit code is 0 when they match.

The workflow [`docs-reference.yml`](../.github/workflows/docs-reference.yml) runs `generate` and `check` on Windows for every pull request that changes the source code or the reference. When the reference is out of date, the run fails and keeps the generated files as an artifact named `reference`. Download it, pass the folder to `update` and commit the result. This also works without a Windows computer.

A new DNS plugin with requirements in the provider table of [`DNS-01.md`](../DNS-01.md) also needs an entry in `reference/notes.toml`. The build names the missing entry.

A plugin for a new kind of validation gets its own group of pages. `update` stops with the name of the unknown type. Add the type to `PLUGIN_TYPES` in `reference.py`, and its heading and introduction to `reference/notes.toml`.

## Run the tests

```sh
python3 -m unittest discover -s website/tests
```
