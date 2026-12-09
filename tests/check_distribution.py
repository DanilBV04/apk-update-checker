"""Verify the two generated Python distributions before they are releasable."""
from email import policy
from email.parser import BytesParser
from pathlib import Path
import sys
import tarfile
from zipfile import ZipFile
from contextlib import closing


def single(values, label):
    values = list(values)
    if len(values) != 1:
        raise ValueError(f"Expected exactly one {label}; found {len(values)}")
    return values[0]


def verify_metadata(raw, label):
    metadata = BytesParser(policy=policy.default).parsebytes(raw)
    for field, expected in {
        "Name": "apk-update-checker",
        "Requires-Python": ">=3.10",
        "License-Expression": "MIT",
    }.items():
        if metadata.get_all(field) != [expected]:
            raise ValueError(f"{label}: missing or unexpected {field}")
    if metadata.get_all("Requires-Dist"):
        raise ValueError(f"{label}: found an unexpected runtime dependency")
    version = single(metadata.get_all("Version", []), f"{label} version")
    if not version:
        raise ValueError(f"{label}: empty version")
    return version


def check(directory):
    wheel_path = single(directory.glob("*.whl"), "wheel")
    source_path = single(directory.glob("*.tar.gz"), "source archive")
    with ZipFile(wheel_path) as wheel:
        names = wheel.namelist()
        metadata = single((n for n in names if n.endswith(".dist-info/METADATA")), "wheel METADATA")
        dist_info = metadata.removesuffix("/METADATA")
        if "apk_update_check.py" not in names or f"{dist_info}/licenses/LICENSE" not in names:
            raise ValueError("Wheel is missing its command module or license")
        wheel_version = verify_metadata(wheel.read(metadata), "Wheel")
    with tarfile.open(source_path, "r:gz") as source:
        members = [member for member in source.getmembers() if member.isfile()]
        metadata = single((m for m in members if m.name.count("/") == 1
                           and m.name.endswith("/PKG-INFO")), "source PKG-INFO")
        root = metadata.name.split("/", 1)[0]
        names = {m.name for m in members}
        if not {f"{root}/{name}" for name in ("README.md", "LICENSE", "pyproject.toml", "apk_update_check.py")} <= names:
            raise ValueError("Source archive is missing a required source file")
        with closing(source.extractfile(metadata)) as stream:
            source_version = verify_metadata(stream.read(), "Source archive")
    if wheel_version != source_version:
        raise ValueError("Wheel and source archive report different versions")
    print(f"Verified Python distributions for version {wheel_version}.")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
