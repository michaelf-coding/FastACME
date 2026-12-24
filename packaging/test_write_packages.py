"""Tests for write_packages.py. Run with: python3 -m unittest discover -s packaging"""
import tempfile
import unittest
from pathlib import Path

import write_packages as target


class WritePackagesTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        names = [f"FastACME.v2.10.0.win-{a}-setup.exe" for a in target.ARCHITECTURES] + ["FastACME.2.10.0.nupkg"]
        (self.folder / "SHA256SUMS.txt").write_text("".join(f"{str(i) * 64}  {n}\n" for i, n in enumerate(names, 1)))

    def write(self, *extra):
        self.assertEqual(target.main(["2.10.0", str(self.folder), str(self.folder / "out"), *extra]), 0)
        return {p.relative_to(self.folder / "out").as_posix(): p.read_text(encoding="utf-8")
                for p in (self.folder / "out").rglob("*") if p.is_file()}

    def test_writes_every_file_without_placeholders(self):
        files = self.write()
        self.assertEqual(set(files), {
            "winget/FastACME.FastACME.yaml", "winget/FastACME.FastACME.installer.yaml",
            "winget/FastACME.FastACME.locale.en-US.yaml", "chocolatey/fastacme.nuspec",
            "chocolatey/tools/chocolateyInstall.ps1"})
        for name, text in files.items():
            for placeholder in ("$version$", "$url$", "$sha256$"):
                self.assertNotIn(placeholder, text, name)

    def test_uses_the_address_and_digest_of_each_installer(self):
        files = self.write()
        address = target.RELEASES + "/download/v2.10.0/FastACME.v2.10.0.win-"
        installer = files["winget/FastACME.FastACME.installer.yaml"]
        self.assertIn(f"InstallerUrl: {address}x64-setup.exe\n  InstallerSha256: {'1' * 64}\n", installer)
        self.assertIn(f"InstallerUrl: {address}arm64-setup.exe\n  InstallerSha256: {'2' * 64}\n", installer)
        script = files["chocolatey/tools/chocolateyInstall.ps1"]
        self.assertIn(f"'{address}x64-setup.exe'", script)
        self.assertIn(f"'{'1' * 64}'", script)

    def test_product_code_matches_the_installer(self):
        script = Path(__file__).resolve().parents[1] / "build/installer/fastacme.iss"
        self.assertIn(f'#define AppGuid "{target.PRODUCT.removesuffix("_is1")}"', script.read_text(encoding="utf-8"))

    def test_rejects_prereleases_and_releases_without_installer(self):
        self.assertEqual(target.main(["2.10.0-rc.1", str(self.folder), str(self.folder / "out")]), 2)
        (self.folder / "SHA256SUMS.txt").write_text(f"{'1' * 64}  FastACME.2.10.0.nupkg\n")
        with self.assertRaises(ValueError):
            target.main(["2.10.0", str(self.folder), str(self.folder / "out")])


if __name__ == "__main__":
    unittest.main()
