"""Compare notices and distributed client files with the checked-out release."""
import sys
import zipfile
from pathlib import Path


def verify(path: Path, root: Path) -> None:
    files = {name: root / name for name in ("LICENSE", "ATTRIBUTION.md")}
    if path.suffix == ".zip" and path.name.startswith("FastACME."):
        dist = root / "dist"
        if not (dist / "Scripts/README.txt").is_file():
            raise ValueError("The client distribution is missing dist/Scripts/README.txt.")
        files.update({p.relative_to(dist).as_posix(): p for p in dist.rglob("*") if p.is_file()})
    with zipfile.ZipFile(path) as package:
        for name, source in files.items():
            if package.namelist().count(name) != 1 or package.read(name) != source.read_bytes():
                raise ValueError(f"{path.name} has missing, duplicate or changed content for {name}.")


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    archives = [p for p in folder.iterdir() if p.suffix in (".zip", ".nupkg")]
    if not archives:
        raise SystemExit(f"No release archives found in {folder}")
    for archive in archives:
        verify(archive, Path(__file__).resolve().parents[2])
    print(f"Verified contents of {len(archives)} archives.")
