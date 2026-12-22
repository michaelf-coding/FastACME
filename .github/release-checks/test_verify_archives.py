"""Exercise the same archive checks for both client variants and plugins."""
import tempfile
import unittest
import zipfile
from pathlib import Path

from verify_archives import verify


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dist = self.root / "dist"
        (self.dist / "Scripts").mkdir(parents=True)
        for name in ("LICENSE", "ATTRIBUTION.md", "dist/Scripts/README.txt", "dist/Web_Config.xml"):
            (self.root / name).write_text(name, encoding="utf-8")
        self.notices = {"LICENSE": "LICENSE", "ATTRIBUTION.md": "ATTRIBUTION.md"}
        self.client = {**self.notices, "Scripts/README.txt": "dist/Scripts/README.txt", "Web_Config.xml": "dist/Web_Config.xml"}

    def check(self, name, contents):
        path = self.root / name
        with zipfile.ZipFile(path, "w") as package:
            for entry, content in contents.items():
                package.writestr(entry, content)
        verify(path, self.root)

    def test_expected_content(self):
        for kind in ("pluggable", "trimmed"):
            self.check(f"FastACME.v1.0.0.linux-x64.{kind}.zip", self.client)
        self.check("plugin.test.v1.0.0.zip", {**self.notices, "test.dll": "library"})
        self.check("FastACME.1.0.0.nupkg", self.notices)

    def test_missing_or_changed_content(self):
        for name in ("plugin.test.v1.0.0.zip", "FastACME.1.0.0.nupkg", "FastACME.v1.0.0.win-x64.pluggable.zip"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "ATTRIBUTION"):
                self.check(name, {"LICENSE": "LICENSE"})
        with self.assertRaisesRegex(ValueError, "Scripts/README.txt"):
            self.check("FastACME.v1.0.0.win-x64.trimmed.zip", {**self.client, "Scripts/README.txt": "stale"})

    def test_missing_script_pointer_in_the_source_distribution(self):
        (self.dist / "Scripts/README.txt").unlink()
        with self.assertRaisesRegex(ValueError, "Scripts/README.txt"):
            self.check("FastACME.v1.0.0.win-x64.pluggable.zip", self.notices | {"Web_Config.xml": "dist/Web_Config.xml"})
