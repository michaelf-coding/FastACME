"""Reads the reference data that `wacs --docs` writes.

The client describes its own command line options, plugins and settings.
Running `wacs --docs` in an empty folder writes `arguments.yml`,
`plugins.yml` and `settings.yml`. Copies of those files are kept in
`website/reference/` and turned into the reference pages of the site.

The files use a small, fixed subset of YAML. This module parses exactly
that subset with the standard library and stops on anything else, so a
change in the output format is noticed instead of being misread.

Usage:
    python website/reference.py generate <folder>   build the client and let it write the files
    python website/reference.py check <folder>      compare the files with website/reference
    python website/reference.py update <folder>     copy the files to website/reference

`generate` needs the .NET SDK that global.json names. Run it on Windows:
the client only describes its Windows plugins there.
"""

from __future__ import annotations

import argparse
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

REFERENCE_DIR = Path(__file__).resolve().parent / "reference"
ROOT = REFERENCE_DIR.parent.parent
FILES = ("arguments.yml", "plugins.yml", "settings.yml")
# Marks a folder whose files do not describe every plugin.
PARTIAL = "partial.txt"

# The generator replaces "--" with two non-breaking hyphens so that a
# browser does not wrap an option name. They are turned back so that
# options can be copied and searched.
NON_BREAKING_HYPHEN = "\u2011"

SETTING_ATTRIBUTES = {
    "type",
    "subtype",
    "default",
    "defaultExtra",
    "nullBehaviour",
    "description",
    "tip",
    "warning",
}


class ReferenceError(Exception):
    """The reference data does not have the expected form."""


@dataclass
class Argument:
    name: str
    description: str = ""
    default: str | None = None
    secret: bool = False


@dataclass
class ArgumentGroup:
    name: str
    plugin_id: str | None = None
    plugin_type: str | None = None
    condition: str | None = None
    arguments: list[Argument] = field(default_factory=list)


@dataclass
class Plugin:
    name: str
    id: str
    trigger: str
    type: str
    description: str = ""
    external: bool = False
    provider: str | None = None
    arguments: list[Argument] = field(default_factory=list)
    condition: str | None = None

    @property
    def path(self) -> str:
        """Path of the plugin below the plugin index, such as validation/dns/route53."""
        return f"{self.type.replace('.', '/')}/{slug(self.trigger)}"


@dataclass
class Setting:
    """A value in settings.json, or a group of values when it has children."""

    name: str
    path: str
    attributes: dict[str, str] = field(default_factory=dict)
    children: list["Setting"] = field(default_factory=list)

    @property
    def is_group(self) -> bool:
        return "type" not in self.attributes


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _clean(text: str) -> str:
    return text.replace(NON_BREAKING_HYPHEN, "-")


def _unquote(raw: str, where: str) -> str:
    """Value of a scalar that is written on one line."""
    raw = raw.strip()
    if not raw.startswith('"'):
        return _clean(raw)
    if len(raw) < 2 or not raw.endswith('"'):
        raise ReferenceError(f"{where}: unterminated string: {raw[:60]}")
    return _clean(_unescape(raw[1:-1], where))


def _unescape(body: str, where: str) -> str:
    out, i = [], 0
    while i < len(body):
        char = body[i]
        if char == "\\":
            if i + 1 >= len(body) or body[i + 1] not in '\\"':
                raise ReferenceError(f"{where}: unexpected escape in: {body[:60]}")
            out.append(body[i + 1])
            i += 2
        elif char == '"':
            raise ReferenceError(f"{where}: unescaped quote in: {body[:60]}")
        else:
            out.append(char)
            i += 1
    return "".join(out)


def _ends_string(line: str) -> bool:
    """True when the line ends with a quote that is not escaped."""
    stripped = line.rstrip()
    if not stripped.endswith('"'):
        return False
    backslashes = len(stripped[:-1]) - len(stripped[:-1].rstrip("\\"))
    return backslashes % 2 == 0


def _blocks(lines: list[str], marker: str) -> list[list[str]]:
    """Split a sequence into its entries. Each entry starts with the marker line."""
    blocks: list[list[str]] = []
    for line in lines:
        if line.rstrip() == marker:
            blocks.append([])
        elif blocks:
            blocks[-1].append(line)
        elif line.strip():
            raise ReferenceError(f"text before the first entry: {line[:60]}")
    return blocks


def _pairs(lines: list[str], indent: int, where: str) -> dict[str, str]:
    """Scalar `key: value` lines at one indentation level."""
    pattern = re.compile(rf"^ {{{indent}}}([A-Za-z][\w-]*):(?: (.*))?$")
    result: dict[str, str] = {}
    for line in lines:
        if not line.strip():
            continue
        match = pattern.match(line)
        if not match:
            raise ReferenceError(f"{where}: unexpected line: {line[:60]}")
        key, value = match.group(1), match.group(2)
        if key in result:
            raise ReferenceError(f"{where}: {key} is given twice")
        result[key] = "" if value is None else _unquote(value, f"{where} {key}")
    return result


def parse_arguments(text: str) -> list[ArgumentGroup]:
    groups = []
    for block in _blocks(text.splitlines(), "-"):
        try:
            split = next(i for i, line in enumerate(block) if line.rstrip() == " arguments:")
        except StopIteration:
            raise ReferenceError("arguments.yml: an entry has no arguments list") from None
        head = _pairs(block[:split], 1, "arguments.yml")
        unknown = set(head) - {"name", "pluginid", "plugintype", "condition"}
        if unknown or "name" not in head:
            raise ReferenceError(f"arguments.yml: unexpected keys {sorted(unknown)} in {head.get('name')}")
        group = ArgumentGroup(
            name=head["name"],
            plugin_id=head.get("pluginid"),
            plugin_type=head.get("plugintype"),
            condition=head.get("condition"),
        )
        for entry in _blocks(block[split + 1:], "  -"):
            values = _pairs(entry, 3, f"arguments.yml {group.name}")
            unknown = set(values) - {"name", "description", "default", "secret"}
            if unknown or "name" not in values:
                raise ReferenceError(f"arguments.yml: unexpected keys {sorted(unknown)} in {group.name}")
            group.arguments.append(
                Argument(
                    name=values["name"],
                    description=values.get("description", ""),
                    default=values.get("default"),
                    secret=values.get("secret") == "true",
                )
            )
        groups.append(group)
    if not groups:
        raise ReferenceError("arguments.yml: no entries")
    return groups


def parse_plugins(text: str) -> list[Plugin]:
    plugins = []
    for block in _blocks(text.splitlines(), "-"):
        try:
            split = next(i for i, line in enumerate(block) if line.rstrip() == " options:")
        except StopIteration:
            raise ReferenceError("plugins.yml: an entry has no options") from None
        head = _pairs(block[:split], 1, "plugins.yml")
        known = {"name", "id", "trigger", "external", "schema", "provider", "page", "download", "description", "type"}
        unknown = set(head) - known
        missing = {"name", "id", "trigger", "type"} - set(head)
        if unknown or missing:
            raise ReferenceError(
                f"plugins.yml: {head.get('name')}: unexpected keys {sorted(unknown)}, missing {sorted(missing)}"
            )
        plugins.append(
            Plugin(
                name=head["name"],
                id=head["id"],
                trigger=head["trigger"],
                type=head["type"],
                description=head.get("description", ""),
                external=head.get("external") == "true",
                provider=head.get("provider"),
            )
        )
    if not plugins:
        raise ReferenceError("plugins.yml: no entries")
    return plugins


def parse_settings(text: str) -> list[Setting]:
    """Top-level groups of settings.json, in the order the client declares them."""
    lines = text.splitlines()
    root = Setting(name="", path="")
    stack: list[tuple[int, Setting]] = [(-2, root)]
    key_line = re.compile(r"^( *)([A-Za-z]\w*):(?: (.*))?$")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip():
            continue
        match = key_line.match(line)
        if not match or len(match.group(1)) % 2:
            raise ReferenceError(f"settings.yml line {i}: unexpected line: {line[:60]}")
        indent, key, value = len(match.group(1)), match.group(2), match.group(3)
        while stack[-1][0] >= indent:
            stack.pop()
        parent = stack[-1][1]
        if indent != stack[-1][0] + 2:
            raise ReferenceError(f"settings.yml line {i}: unexpected indentation")
        if key in SETTING_ATTRIBUTES:
            if value is None:
                value, i = _block_string(lines, i)
            else:
                value = _unquote(value, f"settings.yml line {i}")
            if key in parent.attributes:
                raise ReferenceError(f"settings.yml line {i}: {key} is given twice")
            parent.attributes[key] = value
        else:
            if value is not None:
                raise ReferenceError(f"settings.yml line {i}: unknown attribute {key}")
            path = f"{parent.path}.{key}" if parent.path else key
            node = Setting(name=key, path=path)
            parent.children.append(node)
            stack.append((indent, node))
    if not root.children:
        raise ReferenceError("settings.yml: no entries")
    return root.children


def _block_string(lines: list[str], i: int) -> tuple[str, int]:
    """A quoted string that starts on the line after its key and may span lines.

    A single line break joins two lines with a space and an empty line
    starts a new paragraph, as in YAML.
    """
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i >= len(lines) or not lines[i].lstrip().startswith('"'):
        raise ReferenceError(f"settings.yml line {i + 1}: expected a quoted string")
    start = i
    parts = [lines[i].lstrip()[1:]]
    while not _ends_string(lines[i]) or (i == start and not parts[0].strip()):
        i += 1
        if i >= len(lines):
            raise ReferenceError(f"settings.yml line {start + 1}: unterminated string")
        parts.append(lines[i].strip())
    parts[-1] = parts[-1].rstrip()[:-1]
    paragraphs, current = [], []
    for part in parts:
        if part.strip():
            current.append(part.strip())
        elif current:
            paragraphs.append(" ".join(current))
            current = []
    if current:
        paragraphs.append(" ".join(current))
    text = "\n\n".join(_unescape(p, f"settings.yml line {start + 1}") for p in paragraphs)
    return _clean(text), i + 1


@dataclass
class Reference:
    main: list[ArgumentGroup]
    plugins: list[Plugin]
    settings: list[Setting]


PLUGIN_TYPES = [
    ("source", "Source"),
    ("order", "Order"),
    ("validation.http", "HTTP validation"),
    ("validation.dns", "DNS validation"),
    ("validation.dns-persist", "Persistent DNS validation"),
    ("validation.tls-alpn", "TLS-ALPN validation"),
    ("validation", "Other validation"),
    ("csr", "CSR"),
    ("store", "Store"),
    ("installation", "Installation"),
]


def load(folder: Path = REFERENCE_DIR) -> Reference:
    texts = {}
    for name in FILES:
        path = folder / name
        if not path.is_file():
            raise ReferenceError(f"{path} is missing")
        texts[name] = path.read_text(encoding="utf-8-sig")
    groups = parse_arguments(texts["arguments.yml"])
    plugins = parse_plugins(texts["plugins.yml"])
    by_id = {plugin.id: plugin for plugin in plugins}
    if len(by_id) != len(plugins):
        raise ReferenceError("plugins.yml: a plugin identifier is used twice")
    main = []
    for group in groups:
        if group.plugin_id is None:
            main.append(group)
            continue
        plugin = by_id.get(group.plugin_id)
        if plugin is None:
            raise ReferenceError(f"arguments.yml: {group.name} names an unknown plugin {group.plugin_id}")
        plugin.arguments = group.arguments
        plugin.condition = group.condition
    known_types = {key for key, _ in PLUGIN_TYPES}
    for plugin in plugins:
        if plugin.type not in known_types:
            raise ReferenceError(f"plugins.yml: {plugin.name} has the unknown type {plugin.type}")
    order = {key: n for n, (key, _) in enumerate(PLUGIN_TYPES)}
    plugins.sort(key=lambda p: (order[p.type], p.name.lower(), p.trigger.lower()))
    paths = [plugin.path for plugin in plugins]
    if len(set(paths)) != len(paths):
        raise ReferenceError("plugins.yml: two plugins share a type and trigger")
    return Reference(main=main, plugins=plugins, settings=parse_settings(texts["settings.yml"]))


def _normalized(name: str, text: str) -> str:
    """Text of a reference file with a stable order and line endings.

    The client lists external plugins in the order in which the file
    system returns them, which differs between machines.
    """
    text = text.replace("\r\n", "\n").lstrip("\ufeff")
    if name == "settings.yml":
        return text.rstrip("\n") + "\n"
    entries = ["\n".join(block).rstrip("\n") for block in _blocks(text.split("\n"), "-")]

    def key(entry: str) -> tuple[str, str]:
        fields = dict(re.findall(r"(?m)^ (\w+): (.*)$", entry))
        ident = fields.get("pluginid", fields.get("id", "")).strip('"')
        # Entries that belong to no plugin keep their place at the top.
        return ("1" + ident if ident else "0", "")

    ordered = sorted(enumerate(entries), key=lambda item: (key(item[1]), item[0]))
    return "".join(f"-\n{entry}\n\n" for _, entry in ordered)


def _complete(source: Path) -> None:
    if (source / PARTIAL).exists():
        raise ReferenceError(f"{source} was generated without the Windows plugins. Generate the files on Windows.")


def _run(command: list[str], folder: Path) -> None:
    result = subprocess.run(command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    if result.returncode != 0:
        tail = "\n".join(result.stdout.splitlines()[-40:])
        raise ReferenceError(f"`{' '.join(command)}` failed with exit code {result.returncode}:\n{tail}")


def _runtime(partial: bool) -> str:
    """Runtime identifier to build the client for."""
    arm = platform.machine().lower() in ("arm64", "aarch64")
    if sys.platform == "win32":
        return "win-arm64" if arm else "win-x64"
    if not partial:
        raise ReferenceError(
            "The client only describes its Windows plugins on Windows. Run this command there, "
            "or pass --partial to try the build on this system without changing the reference."
        )
    if sys.platform == "linux":
        return "linux-arm64" if arm else "linux-x64"
    raise ReferenceError("The client is built for Windows and Linux only.")


def plugin_projects(root: Path = ROOT) -> list[Path]:
    """Projects of the plugins that are part of a release, as build/02-build.ps1 selects them."""
    projects = []
    for folder in sorted((root / "src").glob("plugin.*")):
        if ".common." in folder.name or folder.name.endswith(".reference"):
            continue
        project = folder / f"wacs.{folder.name.removeprefix('plugin.')}.csproj"
        if project.is_file():
            projects.append(project)
    return projects


def generate(folder: Path, partial: bool = False) -> None:
    """Build the client with every plugin next to it and let it write the reference files to `folder`."""
    runtime = _runtime(partial)
    if shutil.which("dotnet") is None:
        raise ReferenceError("The .NET SDK was not found. Install the version that global.json names.")
    folder.mkdir(parents=True, exist_ok=True)
    folder = folder.resolve()
    if any(folder.iterdir()):
        raise ReferenceError(f"{folder} is not empty")
    client = folder / "client"
    print(f"Building the client for {runtime}.", flush=True)
    _run(["dotnet", "publish", "src/main/wacs.csproj", "-c", "Release", "-r", runtime, "--self-contained", "-o", str(client), "--nologo"], ROOT)
    projects = plugin_projects()
    for number, project in enumerate(projects, 1):
        print(f"Building plugin {number} of {len(projects)}: {project.parent.name}", flush=True)
        output = folder / "plugins" / project.parent.name
        _run(["dotnet", "publish", str(project), "-c", "Release", "-o", str(output), "--nologo"], ROOT)
        # The client keeps its own copy of a library that a plugin also brings.
        for source in output.rglob("*"):
            target = client / source.relative_to(output)
            if source.is_file() and not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
    program = client / ("wacs.exe" if sys.platform == "win32" else "wacs")
    result = subprocess.run([str(program), "--docs"], cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    missing = [name for name in FILES if not (folder / name).is_file()]
    if missing:
        tail = "\n".join(result.stdout.splitlines()[-40:])
        raise ReferenceError(f"`wacs --docs` did not write {', '.join(missing)}:\n{tail}")
    if partial and sys.platform != "win32":
        (folder / PARTIAL).write_text("Generated without the Windows plugins.\n", encoding="utf-8")
    plugins = len(parse_plugins((folder / "plugins.yml").read_text(encoding="utf-8-sig")))
    print(f"Wrote the reference files for {plugins} plugins to {folder}.")


def update(source: Path) -> None:
    _complete(source)
    REFERENCE_DIR.mkdir(exist_ok=True)
    for name in FILES:
        text = (source / name).read_text(encoding="utf-8-sig")
        (REFERENCE_DIR / name).write_text(_normalized(name, text), encoding="utf-8", newline="\n")
    reference = load()
    print(f"Updated {REFERENCE_DIR} with {len(reference.plugins)} plugins.")


def check(source: Path) -> bool:
    """Compare the committed reference data with fresh output of the client."""
    _complete(source)
    current = True
    for name in FILES:
        fresh = _normalized(name, (source / name).read_text(encoding="utf-8-sig"))
        kept = (REFERENCE_DIR / name).read_text(encoding="utf-8")
        if fresh != kept:
            current = False
            print(f"{name} differs from the output of this build of the client.")
    if current:
        print("The reference data matches this build of the client.")
    else:
        print("website/reference is out of date. See \"Update the reference\" in website/README.md.")
    return current


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Keeps the reference data of the documentation site.")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("generate", help="build the client and let it write the reference files to an empty folder")
    build.add_argument("folder", type=Path)
    build.add_argument("--partial", action="store_true", help="allow a build without the Windows plugins, which cannot update the reference")
    for name, text in (
        ("check", "compare the files of a folder with website/reference"),
        ("update", "copy the files of a folder to website/reference"),
    ):
        commands.add_parser(name, help=text).add_argument("folder", type=Path)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "generate":
            generate(arguments.folder, arguments.partial)
        elif arguments.command == "update":
            update(arguments.folder)
        elif not check(arguments.folder):
            return 1
        return 0
    except (OSError, ReferenceError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
