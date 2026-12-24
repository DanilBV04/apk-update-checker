"""Compare two local Android APK files without installing either one."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile

VERSION = "0.1.0.dev0"
PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
DIGEST = re.compile(r"[0-9a-fA-F]{64}")
SDK_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
ABI = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
NATIVE_LIBRARY = re.compile(r"lib/([^/]+)/lib[^/]+\.so")


class InspectionError(Exception):
    """The necessary evidence could not be read or is unsupported."""


class Refused(InspectionError):
    """The supplied APK fails signature verification."""


class ApkChanged(InspectionError):
    """A local APK changed while readers were using it."""


class ToolTimeout(InspectionError):
    """An Android tool did not return within the fixed inspection timeout."""


class UnsupportedSplit(InspectionError):
    """The package is a split or requires other APK files."""


class UnsupportedSigners(InspectionError):
    """Signature verification passed but the APK has multiple signing certificates."""


@dataclass(frozen=True)
class Apk:
    application_id: str
    version_code: int
    certificate_sha256: str
    min_sdk: int | None = None
    native_abis: tuple[str, ...] | None = None
    target_sdk: int | None = None
    debuggable: bool | None = None
    signature_schemes: tuple[str, ...] | None = None
    test_only: bool | None = None
    declared_permissions: tuple[str, ...] | None = None
    size_bytes: int | None = None
    version_name: str | None = None


@dataclass(frozen=True)
class Result:
    status: str
    reason: str
    message: str
    installed: Apk | None = None
    candidate: Apk | None = None
    apk_sha256: str | None = None
    installed_apk_sha256: str | None = None
    candidate_apk_sha256: str | None = None
    added_permissions: tuple[str, ...] | None = None
    removed_permissions: tuple[str, ...] | None = None
    unapproved_permissions: tuple[str, ...] | None = None
    forbidden_permissions: tuple[str, ...] | None = None
    unlisted_permissions: tuple[str, ...] | None = None
    declared_permissions: tuple[str, ...] | None = None
    apk_size_bytes: int | None = None
    apk_growth_bytes: int | None = None
    apk_version_name: str | None = None


def parse_badging(output: str) -> tuple[str, int]:
    lines = [line for line in output.splitlines() if line.startswith("package: ")]
    if len(lines) != 1:
        raise InspectionError("Expected one APK package declaration.")
    match = re.match(r"package: name='([^']+)' versionCode='(\d{1,10})'(?:\s|$)", lines[0])
    if not match or not PACKAGE.fullmatch(match[1]):
        raise InspectionError("Could not read a valid application ID and version code.")
    code = int(match[2])
    if not 1 <= code <= 2_147_483_647:
        raise InspectionError("Only positive standard version codes are supported.")
    return match[1], code


def api_level(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,10}", value) or not 1 <= int(value) <= 2_147_483_647:
        raise argparse.ArgumentTypeError("expected a positive integer Android API level")
    return int(value)


def standard_version_code(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,10}", value) or not 1 <= int(value) <= 2_147_483_647:
        raise argparse.ArgumentTypeError("expected an integer version code between 1 and 2147483647")
    return int(value)


def parse_min_sdk(badging: str, manifest: str = "") -> int | None:
    lines = [line for line in badging.splitlines() if line.lstrip().startswith("sdkVersion:")]
    if not lines:
        # Android defaults to API 1 only when no minimum is declared.
        # Missing badging evidence must not override an explicit declaration.
        if re.search(r"(?m)^\s*A:\s*android:minSdkVersion(?:\(|=|\s|$)", manifest):
            return None
        return 1
    if len(lines) != 1:
        return None
    match = re.fullmatch(r"sdkVersion:'([^']+)'", lines[0])
    if not match:
        return None
    try:
        return api_level(match[1])
    except argparse.ArgumentTypeError:
        return None


def parse_target_sdk(badging: str) -> int | None:
    lines = [line for line in badging.splitlines() if line.lstrip().startswith("targetSdkVersion:")]
    match = re.fullmatch(r"targetSdkVersion:'([0-9]{1,10})'", lines[0]) if len(lines) == 1 else None
    if not match:
        return None
    try:
        return api_level(match[1])
    except argparse.ArgumentTypeError:
        return None


def check_manifest_tree(output: str) -> None:
    if len(re.findall(r"(?m)^\s*E: manifest(?:\s|\(|$)", output)) != 1:
        raise InspectionError("Could not inspect the compiled APK manifest.")
    # Reject feature/configuration splits, base packages that require splits, and
    # versionCodeMajor, which aapt badging can omit from the short version code.
    if re.search(r"(?m)^\s*(?:A: (?:split|configForSplit)(?:\(|=)|E: uses-split(?:\s|\(|$))", output):
        raise UnsupportedSplit("Split APKs are not supported; provide one standalone APK per version.")
    for line in output.splitlines():
        if re.search(r"^\s*A: android:(?:isSplitRequired|isFeatureSplit|versionCodeMajor)(?:\(|=)", line):
            if not re.search(r"=\(type 0x(?:10|12)\)0x0(?:\s|$)", line):
                if re.search(r"android:(?:isSplitRequired|isFeatureSplit)(?:\(|=)", line):
                    raise UnsupportedSplit("This APK depends on splits; provide one standalone APK per version.")
                raise InspectionError("Extended version codes are not supported.")


def parse_declared_permissions(output: str) -> tuple[str, ...] | None:
    lines = output.splitlines()
    roots = [(i, match[1]) for i, line in enumerate(lines)
             if (match := re.fullmatch(r"( *)E: manifest(?: +.*)?", line))]
    if len(roots) != 1:
        return None
    root, indent = roots[0]
    indent += "  "
    tag = re.compile(re.escape(indent) + r"E: uses-permission(?:-sdk-(?:23|m))?(?: +.*)?")
    permission_tag = re.compile(r"E:\s*uses-permission(?:[-\s(]|$)")
    name = re.compile(re.escape(indent) + r'  A: android:name(?:\([^)]+\))?="([A-Za-z0-9_.]+)"(?: \(Raw: "\1"\))?')
    name_attr = re.compile(r"A:\s*android:name(?:\(|=|\s|$)")
    current = None
    found = set()
    for line in lines[root + 1:]:
        stripped = line.lstrip()
        if permission_tag.match(stripped) and not tag.fullmatch(line):
            return None
        if stripped.startswith("E: "):
            if current is not None:
                if len(current) != 1:
                    return None
                found.add(current[0])
            current = [] if tag.fullmatch(line) else None
        elif current is not None and name_attr.match(stripped):
            match = name.fullmatch(line)
            if match is None:
                return None
            current.append(match[1])
    if current is not None:
        if len(current) != 1:
            return None
        found.add(current[0])
    return tuple(sorted(found))


def version_name_expectation(value: str) -> str:
    if not 1 <= len(value) <= 255 or not value.isprintable() or any(c in value for c in ('"', '\\')):
        raise argparse.ArgumentTypeError("expected a non-empty literal version name (up to 255 printable characters, no double quotes or backslashes)")
    return value


def parse_version_name(manifest: str) -> str | None:
    root = re.search(r"(?m)^( *)E: manifest(?: +.*)?$", manifest)
    if root is None:
        return None
    prefix = root[1] + "  "
    attrs = []
    for line in manifest[root.end():].splitlines():
        if line.lstrip().startswith("E: "):
            break
        if line.startswith(prefix + "A: android:versionName("):
            attrs.append(line[len(prefix):])
    if len(attrs) != 1:
        return None
    match = re.fullmatch(
        r'A: android:versionName\(0x0101021c\)="([^"\\]*)"(?: \(Raw: "\1"\))?', attrs[0]
    )
    if not match:
        return None
    try:
        return version_name_expectation(match[1])
    except argparse.ArgumentTypeError:
        return None


def parse_application_boolean(output: str, name: str) -> bool | None:
    lines = output.splitlines()
    roots = [(i, match[1]) for i, line in enumerate(lines)
             if (match := re.fullmatch(r"( *)E: manifest(?: +.*)?", line))]
    if len(roots) != 1:
        return None
    root, indent = roots[0]
    app_tag = re.escape(indent + "  ") + r"E: application(?: +.*)?"
    apps = [i for i in range(root + 1, len(lines)) if re.fullmatch(app_tag, lines[i])]
    if len(apps) != 1:
        return None
    attribute_prefix = indent + "    A: "
    attr_name = re.compile(re.escape(f"{attribute_prefix}android:{name}") + r"(?:\(|=|\s|$)")
    attrs = []
    child_seen = False
    for line in lines[apps[0] + 1:]:
        if not line.strip():
            continue
        if line.startswith(indent + "  E: "):
            break  # Next direct child of the manifest, not of application.
        if line.startswith(attribute_prefix):
            if child_seen:
                return None  # Application attributes cannot follow child elements.
            if attr_name.match(line):
                attrs.append(line)
        elif line.startswith(indent + "    E: "):
            child_seen = True
        elif child_seen and line.startswith(indent + "      ") and line.lstrip().startswith(("E: ", "A: ", "N: ")):
            continue  # Descendant metadata is not an application attribute.
        else:
            return None  # Unexpected structure must not prove a flag absent.
    if not attrs:
        return False  # Both supported flags default to false when absent.
    if len(attrs) != 1:
        return None
    value = re.search(r"=\(type 0x12\)0x([0-9a-fA-F]+)(?:\s|$)", attrs[0])
    return bool(int(value[1], 16)) if value else None


def parse_test_only(output: str) -> bool | None:
    return parse_application_boolean(output, "testOnly")


def parse_signer(output: str) -> str:
    # --verbose reports the number of verified signers; --print-certs emits
    # numbered certificate digests. Both must agree before trusting identity.
    lines = output.splitlines()
    counts = [line for line in lines if line.lstrip().startswith("Number of signers:")]
    count = re.fullmatch(r"Number of signers: ([1-9][0-9]{0,9})", counts[0]) if len(counts) == 1 else None
    if count is None:
        raise InspectionError("Expected one verified signer count.")
    digests = [line for line in lines if line.lstrip().startswith("Signer #")
               and "certificate SHA-256 digest" in line]
    if int(count[1]) != len(digests):
        raise InspectionError("Verified signer count does not match the certificate digests.")
    values = []
    for number, line in enumerate(digests, start=1):
        match = re.fullmatch(rf"Signer #{number} certificate SHA-256 digest: ([0-9a-fA-F]{{64}})", line)
        if match is None:
            raise InspectionError("Invalid or ambiguous verified signer certificate evidence.")
        values.append(match[1].lower())
    if len(values) > 1:
        raise UnsupportedSigners("Multiple verified signing certificates; only single-signer APKs are supported.")
    return values[0]


def parse_signature_schemes(output: str) -> tuple[str, ...] | None:
    observed = {}
    pattern = r"Verified using (v(?:1|2|3(?:\.1)?)) scheme \([^)]*\): (true|false)"
    known_heading = r"Verified\s+using\s+v(?:1|2|3(?:\.1)?)(?=\s|$)"
    for line in output.splitlines():
        line = line.strip()
        if not re.match(known_heading, line):
            continue  # Ignore unrelated records, including unrecognized schemes.
        match = re.fullmatch(pattern, line)
        if match is None or match[1] in observed:
            return None  # Malformed or duplicate known evidence cannot establish a scheme.
        observed[match[1]] = match[2] == "true"
    if not any(scheme in observed for scheme in ("v2", "v3", "v3.1")):
        return None
    return tuple(scheme for scheme in ("v1", "v2", "v3", "v3.1") if observed.get(scheme))


def find_build_tools(roots: list[Path], exe: str) -> Path | None:
    for root in roots:
        try:
            versions = [(tuple(map(int, match.groups())), directory)
                        for directory in (root / "build-tools").iterdir()
                        if (match := SDK_VERSION.fullmatch(directory.name))]
        except OSError:
            # An unavailable auto-discovery location must not hide a usable one.
            continue
        for _, directory in sorted(versions, reverse=True):
            try:
                if (directory / exe).is_file() and (directory / "lib" / "apksigner.jar").is_file():
                    return directory.resolve()
            except (OSError, RuntimeError):
                continue
    return None


def sdk_commands(explicit: Path | None) -> tuple[list[str], list[str]]:
    exe = "aapt.exe" if os.name == "nt" else "aapt"
    if explicit is not None:
        path = explicit.resolve()
        if not path.is_dir():
            raise InspectionError(
                "--build-tools directory not found. Use an installed build-tools/<version> directory."
            )
        missing = [name for name in (exe, "lib/apksigner.jar") if not (path / name).is_file()]
        if missing:
            raise InspectionError(
                f"--build-tools is missing {', '.join(missing)}. "
                "Use the build-tools/<version> directory, not the SDK root or platform-tools."
            )
    else:
        roots = [Path(os.environ[key]) for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT") if os.environ.get(key)]
        if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
            roots.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk")
        if sys.platform.startswith("linux"):
            roots.append(Path.home() / "Android" / "Sdk")
        if sys.platform == "darwin":
            roots.append(Path.home() / "Library" / "Android" / "sdk")
        path = find_build_tools(roots, exe)
        if path is None:
            raise InspectionError(
                "No complete Android SDK Build Tools installation found. "
                "Install Build Tools (not Platform Tools), then set ANDROID_HOME to the SDK root "
                "or pass --build-tools with an installed build-tools/<version> directory."
            )
    java = shutil.which("java")
    if os.environ.get("JAVA_HOME"):
        home_java = Path(os.environ["JAVA_HOME"]) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if home_java.is_file():
            java = str(home_java.resolve())
    if not java:
        raise InspectionError("Java is required; set JAVA_HOME or add java to PATH.")
    return [str(path / exe)], [str(Path(java).resolve()), "-jar", str(path / "lib" / "apksigner.jar")]


def require_apk_extension(path: Path) -> None:
    extension = path.suffix.lower()
    if extension == ".aab":
        raise InspectionError("Android App Bundles (.aab) are not supported. Provide a standalone .apk from the publisher.")
    if extension in {".apks", ".apkm", ".xapk"}:
        raise InspectionError(
            "APK collections (.apks, .apkm, .xapk) are not supported. "
            "Provide a standalone .apk from the publisher; do not rename the archive or use a split by itself."
        )
    if extension != ".apk":
        raise InspectionError("Provide a local file ending in .apk.")


def abi_name(value: str) -> str:
    if not ABI.fullmatch(value):
        raise argparse.ArgumentTypeError("expected an Android ABI name such as arm64-v8a or x86_64")
    return value


def read_native_abis(path: Path) -> tuple[str, ...]:
    try:
        with regular_apk_source(path) as source, ZipFile(source) as archive:
            names = [entry.orig_filename for entry in archive.infolist()]
            # ZipInfo.filename strips NUL suffixes and can normalize path
            # separators on Windows. Do not invent a standard Android path.
            if any("\x00" in name for name in names):
                raise InspectionError("The APK contains an invalid archive member name.")
            matches = (NATIVE_LIBRARY.fullmatch(name) for name in names)
            return tuple(sorted({match[1] for match in matches if match and ABI.fullmatch(match[1])}))
    except (BadZipFile, OSError, UnicodeDecodeError):
        raise InspectionError("Could not read the APK’s native library directory.") from None


def needs_portable_apk_path(path: Path) -> bool:
    return os.name == "nt" and not str(path).isascii()


@contextmanager
def regular_apk_source(path: Path):
    # A path checked as a regular file can be replaced before open. Never wait
    # for a pipe writer on POSIX; validate the descriptor before reading.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Expected a regular APK file")
        with os.fdopen(fd, "rb", closefd=False) as source:
            yield source
    finally:
        os.close(fd)


def apk_file_stamp(path: Path) -> tuple[int, ...]:
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


@contextmanager
def stable_apk(path: Path):
    before = apk_file_stamp(path)
    try:
        yield before[2]  # Measured size of the input covered by this guard.
    finally:
        try:
            after = apk_file_stamp(path)
        except OSError:
            raise ApkChanged("The APK disappeared or became unreadable during the check. Retry with a finished file.") from None
        if after != before:
            raise ApkChanged("The APK changed during the check. Retry with a finished file.") from None


def inspect(path: Path, commands: tuple[list[str], list[str]], *, tool_timeout: int = 60) -> Apk:
    require_apk_extension(path)
    if not path.is_file():
        raise InspectionError("Provide an existing local .apk file.")
    path = path.resolve(strict=True)
    with stable_apk(path) as size:
        if not needs_portable_apk_path(path):
            return replace(inspect_with_tools(path, commands, tool_timeout), size_bytes=size)
        # Windows aapt can reject paths with non-ASCII characters. All readers
        # inspect the same private copy using an ASCII filename in its own folder.
        try:
            with tempfile.TemporaryDirectory(prefix="apk-checker-path-") as folder:
                copy = Path(folder) / "input.apk"
                with regular_apk_source(path) as source, copy.open("wb") as target:
                    shutil.copyfileobj(source, target, 1024 * 1024)
                size = copy.stat().st_size
                return replace(inspect_with_tools(copy, commands, tool_timeout, cwd=copy.parent), size_bytes=size)
        except OSError:
            raise InspectionError("Could not stage the APK for the Windows tools. Check temporary disk space.") from None


def inspect_with_tools(path: Path, commands: tuple[list[str], list[str]], tool_timeout: int,
                       *, cwd: Path | None = None) -> Apk:
    aapt, signer = commands
    apk = path.name if cwd is not None else str(path)

    def run(args: list[str], label: str, signature: bool = False) -> str:
        try:
            p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=tool_timeout, check=False, cwd=cwd)
        except subprocess.TimeoutExpired:
            raise ToolTimeout(f"{label} timed out after {tool_timeout} seconds.") from None
        except OSError:
            raise InspectionError(f"{label} could not start.") from None
        if p.returncode:
            # apksigner can also fail to start (for example, a bad Java version).
            # Only classify an explicit verifier rejection as an invalid signature.
            if signature and re.search(r"(?m)^DOES NOT VERIFY\s*$", p.stdout + "\n" + p.stderr):
                raise Refused("Android's signature verifier rejected this APK.")
            raise InspectionError(f"{label} could not verify the input.")
        return p.stdout

    manifest = run([*aapt, "dump", "xmltree", apk, "AndroidManifest.xml"], "Manifest reader")
    check_manifest_tree(manifest)
    badging = run([*aapt, "dump", "badging", apk], "APK metadata reader")
    application_id, version = parse_badging(badging)
    verification = run([*signer, "verify", "--verbose", "--print-certs", apk], "APK signature verifier", True)
    certificate = parse_signer(verification)
    debuggable = parse_application_boolean(manifest, "debuggable")
    if any(line.strip() == "application-debuggable" for line in badging.splitlines()):
        debuggable = True  # A positive badging result must still refuse under the policy.
    return Apk(application_id, version, certificate, parse_min_sdk(badging, manifest),
               read_native_abis(path), parse_target_sdk(badging), debuggable,
               parse_signature_schemes(verification), parse_test_only(manifest),
               parse_declared_permissions(manifest), version_name=parse_version_name(manifest))


def compare(installed: Apk, candidate: Apk) -> Result:
    def result(status: str, reason: str, message: str) -> Result:
        return Result(status, reason, message, installed, candidate)

    if installed.application_id != candidate.application_id:
        return result("refused", "package_mismatch", "The APKs have different application IDs.")
    if installed.certificate_sha256 != candidate.certificate_sha256:
        return result("refused", "signer_mismatch", "The signing certificates differ. Do not uninstall to force an update.")
    if candidate.version_code <= installed.version_code:
        return result("refused", "not_newer", "The candidate must have a higher version code.")
    return result("pass", "file_checks_passed",
                  "Same application ID and verified signer; the candidate is newer. No install was attempted.")


def check_setup(build_tools: Path | None) -> Result:
    try:
        aapt, signer = sdk_commands(build_tools)
    except (InspectionError, OSError) as exc:
        detail = str(exc) if isinstance(exc, InspectionError) else "Cannot access the Android SDK or Java."
        return Result("unknown", "setup_unavailable", f"SDK setup: {detail}")
    versions = []
    for label, command, version_line in (
        ("aapt", [*aapt, "version"], r"Android Asset Packaging Tool, v([0-9.]{1,16}(?:-[0-9]{1,16})?)"),
        ("apksigner (Java)", [*signer, "version"], r"([0-9]+(?:\.[0-9]+){1,4})"),
    ):
        try:
            completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       encoding="utf-8", errors="replace", timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return Result("unknown", "setup_unavailable", f"{label} could not run to completion.")
        if completed.returncode:
            return Result("unknown", "setup_unavailable", f"{label} could not report its version.")
        for line in (completed.stdout or "").splitlines():
            match = re.fullmatch(version_line, line.strip()) if len(line) <= 64 else None
            if match:
                versions.append(f"{label.split()[0]} {match[1]}")
                break
    folder = Path(aapt[0]).parent.name
    if len(folder) <= 24 and SDK_VERSION.fullmatch(folder):
        versions.insert(0, f"Build Tools folder {folder}")
    details = f" ({'; '.join(versions)})" if versions else ""
    return Result("pass", "setup_ready", f"aapt and apksigner can run{details}. No APK was checked.")


def expected_digest(value: str) -> str:
    if not DIGEST.fullmatch(value):
        raise argparse.ArgumentTypeError("expected exactly 64 hexadecimal characters")
    return value.lower()


def expected_signer_fingerprint(value: str) -> str:
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}", value):
        value = value.replace(":", "")
    if not DIGEST.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a SHA-256 fingerprint: 64 hex digits or 32 colon-separated bytes")
    return value.lower()


def permission_name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.]{1,255}", value) or not any(c.isalnum() for c in value):
        raise argparse.ArgumentTypeError("expected an exact Android permission name")
    return value


def expected_package(value: str) -> str:
    if not PACKAGE.fullmatch(value):
        raise argparse.ArgumentTypeError("expected a valid multi-part Android application ID")
    return value


def checksum_output_basename(name: str) -> str:
    if not name or not name.isprintable() or "/" in name or "\\" in name:
        raise argparse.ArgumentTypeError("APK basename must be printable and must not contain slashes or backslashes")
    return name


def read_regular_file(path: Path, limit: int) -> bytes:
    """Read at most limit + 1 bytes without accepting a pipe or device."""
    if not path.is_file():
        raise OSError("Expected a regular file")
    # On POSIX, a file replaced by a FIFO after is_file() must not block open.
    # Validate the opened descriptor as well; do not rely on pathname metadata.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Expected a regular file")
        with os.fdopen(fd, "rb", closefd=False) as source:
            return source.read(limit + 1)
    finally:
        os.close(fd)


def load_checksum_file(path: Path, apk_basename: str) -> str:
    """Read one exact basename from a trusted GNU-style SHA256SUMS file."""
    limit = 1024 * 1024
    try:
        raw = read_regular_file(path, limit)
    except OSError:
        raise argparse.ArgumentTypeError("could not read a regular checksum file") from None
    if len(raw) > limit:
        raise argparse.ArgumentTypeError("checksum file exceeds the 1 MiB limit")
    try:
        lines = raw.decode("utf-8-sig").splitlines()
    except UnicodeError:
        raise argparse.ArgumentTypeError("checksum file must be UTF-8") from None
    matches = []
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        entry = re.fullmatch(r"([0-9a-fA-F]{64}) [ *](.+)", line)
        if entry is None:
            raise argparse.ArgumentTypeError("expected GNU-style SHA-256 checksum lines")
        digest, name = entry.groups()
        if name == apk_basename:
            matches.append(digest.lower())
    if not matches:
        raise argparse.ArgumentTypeError("checksum file has no exact entry for the APK basename")
    if len(matches) != 1:
        raise argparse.ArgumentTypeError("checksum file has duplicate entries for the APK basename")
    return matches[0]


def snapshot_candidate(candidate: Path, snapshot: Path) -> str:
    if not candidate.is_file():
        raise OSError("Expected a regular APK file")
    digest = hashlib.sha256()
    with stable_apk(candidate), regular_apk_source(candidate) as source, snapshot.open("wb") as copy:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
            copy.write(chunk)
    return digest.hexdigest()


class ChecksumMismatch(InspectionError):
    """The local copy differs from the trusted digest."""


class ChecksumUnavailable(InspectionError):
    """The file could not be copied and hashed."""


def hashed_copy(path: Path, expected: str | None, cleanup: ExitStack) -> tuple[Path, str]:
    try:
        folder = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="apk-checker-"))
        copied = Path(folder) / "candidate.apk"
        actual = snapshot_candidate(path, copied)
    except OSError:
        raise ChecksumUnavailable from None
    if expected is not None and actual != expected:
        raise ChecksumMismatch
    # Inspect the same bytes that were hashed.
    return copied, actual


def checksum_failure(error: ChecksumMismatch | ChecksumUnavailable, label: str) -> Result:
    if isinstance(error, ChecksumMismatch):
        return Result("refused", "checksum_mismatch", f"The {label} does not match the expected SHA-256 checksum.")
    return Result("unknown", "checksum_unavailable",
                  f"Could not copy and hash the {label}. Check file access and temporary disk space.")


def check_version_name(result: Result, expected: str | None) -> Result:
    if expected is None or result.status != "pass" or result.candidate is None:
        return result
    actual = result.candidate.version_name
    if actual is None:
        return replace(result, status="unknown", reason="version_name_unknown",
                       message="Could not read a supported literal version name from the APK manifest.")
    if actual != expected:
        return replace(result, status="refused", reason="unexpected_version_name", apk_version_name=actual,
                       message="The APK does not have the expected version name.")
    return replace(result, apk_version_name=actual)


def apk_size_message(size: int, maximum: int) -> str:
    return f"The APK is {size} bytes; the limit is {maximum} bytes."


def early_apk_size_refusal(path: Path, maximum: int | None) -> Result | None:
    # A size violation alone is sufficient to refuse. Never pass an APK here:
    # the final check still measures the bytes actually inspected.
    if maximum is None or not path.is_file():
        return None
    with stable_apk(path) as size:
        if size > maximum:
            return Result("refused", "apk_too_large", apk_size_message(size, maximum),
                          apk_size_bytes=size)
    return None


def check_apk_size(result: Result, maximum: int | None) -> Result:
    if maximum is None or result.status != "pass" or result.candidate is None:
        return result
    size = result.candidate.size_bytes
    if size is None:
        return replace(result, status="unknown", reason="apk_size_unknown",
                       message="Could not determine the APK file size.")
    if size > maximum:
        return replace(result, status="refused", reason="apk_too_large", apk_size_bytes=size,
                       message=apk_size_message(size, maximum))
    return replace(result, apk_size_bytes=size)


def check_apk_growth(result: Result, maximum: int | None) -> Result:
    if maximum is None or result.status != "pass" or result.installed is None or result.candidate is None:
        return result
    old_size, new_size = result.installed.size_bytes, result.candidate.size_bytes
    if old_size is None or new_size is None:
        return replace(result, status="unknown", reason="apk_size_unknown",
                       message="Could not determine the file size of both APKs.")
    growth = new_size - old_size
    if growth > maximum:
        return replace(result, status="refused", reason="apk_growth_exceeded", apk_growth_bytes=growth,
                       message=f"The candidate APK grew by {growth} bytes; the limit is {maximum} bytes.")
    return replace(result, apk_growth_bytes=growth)


def report_declared_permissions(result: Result) -> Result:
    apk = result.candidate
    if result.status != "pass" or apk is None:
        return result
    if apk.declared_permissions is None:
        return replace(result, status="unknown", reason="permissions_unknown",
                       message="Could not read the APK's declared permission names.")
    return replace(result, declared_permissions=apk.declared_permissions)


def check_allowed_permissions(result: Result, allowed: set[str] | None) -> Result:
    apk = result.candidate
    # An explicitly empty allowlist requires an APK with no declarations.
    if allowed is None or result.status != "pass" or apk is None:
        return result
    if apk.declared_permissions is None:
        return replace(result, status="unknown", reason="permissions_unknown",
                       message="Could not read the APK's declared permission names.")
    unlisted = tuple(sorted(set(apk.declared_permissions) - allowed))
    if unlisted:
        return replace(result, status="refused", reason="unlisted_permissions",
                       message="The APK declares permissions not listed in the release policy.",
                       unlisted_permissions=unlisted)
    return result


def check_forbidden_permissions(result: Result, denied: set[str] | None) -> Result:
    apk = result.candidate
    if not denied or result.status != "pass" or apk is None:
        return result
    if apk.declared_permissions is None:
        return replace(result, status="unknown", reason="permissions_unknown",
                       message="Could not read the APK's declared permission names.")
    blocked = tuple(sorted(denied.intersection(apk.declared_permissions)))
    if blocked:
        return replace(result, status="refused", reason="forbidden_permissions",
                       message="The APK declares permissions forbidden by the release rules.",
                       forbidden_permissions=blocked)
    return result


def check_device_requirements(
    result: Result, device_api: int | None, device_abis: list[str] | None,
    minimum_target_sdk: int | None = None, reject_debuggable: bool = False,
    require_modern_signature: bool = False, reject_test_only: bool = False,
) -> Result:
    apk = result.candidate
    if result.status != "pass" or apk is None:
        return result
    if device_api is not None:
        if apk.min_sdk is None:
            return replace(result, status="unknown", reason="minimum_sdk_unknown",
                           message="Could not determine a numeric minimum Android API level.")
        if apk.min_sdk > device_api:
            return replace(result, status="refused", reason="device_api_too_low",
                           message=f"The APK needs Android API {apk.min_sdk}; the supplied device API is {device_api}.")
    if minimum_target_sdk is not None:
        if apk.target_sdk is None:
            return replace(result, status="unknown", reason="target_sdk_unknown",
                           message="Could not determine a numeric target Android API level.")
        if apk.target_sdk < minimum_target_sdk:
            return replace(result, status="refused", reason="target_sdk_too_low",
                           message=f"The APK targets Android API {apk.target_sdk}; the required target is "
                                   f"API {minimum_target_sdk} or higher.")
    if reject_debuggable:
        if apk.debuggable is None:
            return replace(result, status="unknown", reason="debuggable_unknown",
                           message="Could not determine whether the APK is debuggable.")
        if apk.debuggable:
            return replace(result, status="refused", reason="debuggable_apk",
                           message="The APK enables application debugging. Use a non-debuggable build.")
    if reject_test_only:
        if apk.test_only is None:
            return replace(result, status="unknown", reason="test_only_unknown",
                           message="Could not determine whether the APK is marked test-only.")
        if apk.test_only:
            return replace(result, status="refused", reason="test_only_apk",
                           message="The APK is marked test-only. Use a standard distributable build.")
    if require_modern_signature:
        if apk.signature_schemes is None:
            return replace(result, status="unknown", reason="signature_scheme_unknown",
                           message="The signature verifier did not report the signing schemes.")
        if not set(apk.signature_schemes).intersection(("v2", "v3", "v3.1")):
            return replace(result, status="refused", reason="modern_signature_required",
                           message="No APK Signature Scheme v2, v3, or v3.1 signature verified.")
    if device_abis:
        if apk.native_abis is None:
            return replace(result, status="unknown", reason="native_abi_unknown",
                           message="Could not determine the APK’s packaged native ABIs.")
        if apk.native_abis and set(apk.native_abis).isdisjoint(device_abis):
            return replace(result, status="refused", reason="device_abi_mismatch",
                           message="The APK’s packaged native libraries do not match a supplied device ABI.")
    return result


def check_pair(
    installed: Path, candidate: Path, build_tools: Path | None,
    expected_sha256: str | None = None,
    expected_application_id: str | None = None,
    expected_signer_sha256: str | None = None,
    device_api: int | None = None,
    expected_version_code: int | None = None,
    device_abis: list[str] | None = None,
    *, tool_timeout: int = 60, expected_installed_sha256: str | None = None,
    expected_installed_version_code: int | None = None,
    show_sha256: bool = False, minimum_target_sdk: int | None = None,
    reject_debuggable: bool = False, require_modern_signature: bool = False, reject_test_only: bool = False,
    show_permission_changes: bool = False, allowed_added_permissions: set[str] | None = None,
    reject_min_sdk_increase: bool = False, reject_native_abi_loss: bool = False,
    denied_permissions: set[str] | None = None, show_permissions: bool = False,
    allowed_permissions: set[str] | None = None,
    max_apk_bytes: int | None = None, expected_version_name: str | None = None,
    max_apk_growth_bytes: int | None = None, reject_target_sdk_decrease: bool = False,
) -> Result:
    before = after = None
    installed_digest = candidate_digest = None
    try:
        side = "Installed APK"
        require_apk_extension(installed)
        side = "Candidate APK"
        require_apk_extension(candidate)
        if oversized := early_apk_size_refusal(candidate, max_apk_bytes):
            return oversized
        with ExitStack() as cleanup:
            if expected_sha256 is not None or show_sha256:
                candidate, candidate_digest = hashed_copy(candidate, expected_sha256, cleanup)
            if expected_installed_sha256 is not None or show_sha256:
                side = "Installed APK"
                installed, installed_digest = hashed_copy(installed, expected_installed_sha256, cleanup)
            side = "SDK setup"
            commands = sdk_commands(build_tools)
            side = "Installed APK"
            before = inspect(installed, commands, tool_timeout=tool_timeout)
            side = "Candidate APK"
            after = inspect(candidate, commands, tool_timeout=tool_timeout)
            if (expected_application_id is not None
                    and (before.application_id != expected_application_id
                         or after.application_id != expected_application_id)):
                return Result("refused", "unexpected_application_id",
                              "Both APKs must match the expected Android application ID.", before, after)
            if (expected_signer_sha256 is not None
                    and (before.certificate_sha256 != expected_signer_sha256
                         or after.certificate_sha256 != expected_signer_sha256)):
                return Result("refused", "unexpected_signer",
                              "Both APKs must match the expected signing certificate.", before, after)
            result = compare(before, after)
            if (result.status == "pass" and expected_installed_version_code is not None
                    and before.version_code != expected_installed_version_code):
                return Result("refused", "unexpected_installed_version_code",
                              f"The installed-build APK has version code {before.version_code}; "
                              f"expected {expected_installed_version_code}.", before, after)
            if (result.status == "pass" and expected_version_code is not None
                    and after.version_code != expected_version_code):
                return Result("refused", "unexpected_version_code",
                              f"The candidate has version code {after.version_code}; "
                              f"the expected version code is {expected_version_code}.", before, after)
            result = check_device_requirements(result, device_api, device_abis, minimum_target_sdk,
                                               reject_debuggable, require_modern_signature, reject_test_only)
            result = check_version_name(result, expected_version_name)
            result = check_apk_size(result, max_apk_bytes)
            result = check_apk_growth(result, max_apk_growth_bytes)
            result = check_forbidden_permissions(result, denied_permissions)
            result = check_allowed_permissions(result, allowed_permissions)
            if show_permissions:
                result = report_declared_permissions(result)
            if result.status == "pass":
                if reject_min_sdk_increase:
                    if before.min_sdk is None or after.min_sdk is None:
                        return replace(result, status="unknown", reason="minimum_sdk_unknown",
                                       message="Could not read the minimum Android API from both APKs.")
                    if after.min_sdk > before.min_sdk:
                        return replace(result, status="refused", reason="minimum_sdk_increased",
                                       message=f"The minimum Android API rose from {before.min_sdk} to {after.min_sdk}.")
                if reject_target_sdk_decrease:
                    if before.target_sdk is None or after.target_sdk is None:
                        return replace(result, status="unknown", reason="target_sdk_unknown",
                                       message="Could not read the target Android API from both APKs.")
                    if after.target_sdk < before.target_sdk:
                        return replace(result, status="refused", reason="target_sdk_decreased",
                                       message=f"The target Android API fell from {before.target_sdk} to {after.target_sdk}.")
                if reject_native_abi_loss:
                    if before.native_abis is None or after.native_abis is None:
                        return replace(result, status="unknown", reason="native_abis_unknown",
                                       message="Could not read the packaged native ABIs in both APKs.")
                    if after.native_abis:
                        if not before.native_abis:
                            return replace(result, status="refused", reason="native_abi_restricted",
                                           message="The candidate introduces a packaged native ABI restriction.")
                        lost = sorted(set(before.native_abis) - set(after.native_abis))
                        if lost:
                            return replace(result, status="refused", reason="native_abi_lost",
                                           message="The candidate drops packaged native ABIs: " + ", ".join(lost) + ".")
                if show_permission_changes or allowed_added_permissions is not None:
                    if before.declared_permissions is None or after.declared_permissions is None:
                        return replace(result, status="unknown", reason="permissions_unknown",
                                       message="Could not read the declared permission names in both APKs.")
                    previous, current = set(before.declared_permissions), set(after.declared_permissions)
                    added = current - previous
                    result = replace(result, added_permissions=tuple(sorted(added)),
                                     removed_permissions=tuple(sorted(previous - current)))
                    if allowed_added_permissions is not None:
                        blocked = tuple(sorted(added - allowed_added_permissions))
                        if blocked:
                            return replace(result, status="refused", reason="unexpected_added_permissions",
                                           message="The candidate declares unapproved new permissions.",
                                           unapproved_permissions=blocked)
                if show_sha256:
                    result = replace(result, installed_apk_sha256=installed_digest,
                                     candidate_apk_sha256=candidate_digest)
                if expected_installed_sha256 is not None:
                    result = replace(result, message="Installed APK SHA-256 matched. " + result.message)
                if expected_sha256 is not None:
                    result = replace(result, message="Candidate SHA-256 matched. " + result.message)
            return result
    except (ChecksumMismatch, ChecksumUnavailable) as exc:
        return checksum_failure(exc, "installed APK" if side == "Installed APK" else "candidate APK")
    except ApkChanged as exc:
        return Result("unknown", "apk_changed", f"{side}: {exc}", before, after)
    except ToolTimeout as exc:
        return Result("unknown", "tool_timeout", f"{side}: {exc}", before, after)
    except UnsupportedSplit as exc:
        return Result("unknown", "unsupported_split", f"{side}: {exc}", before, after)
    except UnsupportedSigners as exc:
        return Result("unknown", "unsupported_signers", f"{side}: {exc}", before, after)
    except Refused as exc:
        return Result("refused", "invalid_signature", f"{side}: {exc}", before, after)
    except (InspectionError, OSError) as exc:
        detail = str(exc) if isinstance(exc, InspectionError) else "Cannot access a local input."
        return Result("unknown", "cannot_inspect", f"{side}: {detail}", before, after)


def inspect_single(
    path: Path, build_tools: Path | None, expected_sha256: str | None = None, *,
    expected_application_id: str | None = None, expected_signer_sha256: str | None = None,
    expected_version_code: int | None = None, tool_timeout: int = 60,
    device_api: int | None = None, device_abis: list[str] | None = None,
    show_sha256: bool = False, minimum_target_sdk: int | None = None,
    reject_debuggable: bool = False, require_modern_signature: bool = False, reject_test_only: bool = False,
    denied_permissions: set[str] | None = None, show_permissions: bool = False,
    allowed_permissions: set[str] | None = None,
    max_apk_bytes: int | None = None, expected_version_name: str | None = None,
) -> Result:
    side = "APK"
    digest = None
    try:
        require_apk_extension(path)
        if oversized := early_apk_size_refusal(path, max_apk_bytes):
            return oversized
        with ExitStack() as cleanup:
            if expected_sha256 is not None or show_sha256:
                path, digest = hashed_copy(path, expected_sha256, cleanup)
            elif not path.is_file():
                raise InspectionError("Provide an existing local .apk file.")
            side = "SDK setup"
            commands = sdk_commands(build_tools)
            side = "APK"
            apk = inspect(path, commands, tool_timeout=tool_timeout)
    except (ChecksumMismatch, ChecksumUnavailable) as exc:
        return checksum_failure(exc, "APK")
    except ApkChanged as exc:
        return Result("unknown", "apk_changed", f"{side}: {exc}")
    except ToolTimeout as exc:
        return Result("unknown", "tool_timeout", f"{side}: {exc}")
    except UnsupportedSplit as exc:
        return Result("unknown", "unsupported_split", f"{side}: {exc}")
    except UnsupportedSigners as exc:
        return Result("unknown", "unsupported_signers", f"{side}: {exc}")
    except Refused as exc:
        return Result("refused", "invalid_signature", f"{side}: {exc}")
    except (InspectionError, OSError) as exc:
        detail = str(exc) if isinstance(exc, InspectionError) else "Cannot access a local input."
        return Result("unknown", "cannot_inspect", f"{side}: {detail}")
    if expected_application_id is not None and apk.application_id != expected_application_id:
        return Result("refused", "unexpected_application_id",
                      "The APK does not match the expected Android application ID.", candidate=apk)
    if expected_signer_sha256 is not None and apk.certificate_sha256 != expected_signer_sha256:
        return Result("refused", "unexpected_signer",
                      "The APK does not match the expected signing certificate.", candidate=apk)
    if expected_version_code is not None and apk.version_code != expected_version_code:
        return Result("refused", "unexpected_version_code",
                      f"The APK has version code {apk.version_code}; expected {expected_version_code}.",
                      candidate=apk)
    message = "APK signature verified. No update comparison was made."
    if expected_sha256 is not None:
        message = "APK SHA-256 matched. " + message
    result = Result("pass", "apk_inspected", message, candidate=apk)
    outcome = check_device_requirements(result, device_api, device_abis, minimum_target_sdk,
                                        reject_debuggable, require_modern_signature, reject_test_only)
    outcome = check_version_name(outcome, expected_version_name)
    outcome = check_apk_size(outcome, max_apk_bytes)
    outcome = check_forbidden_permissions(outcome, denied_permissions)
    outcome = check_allowed_permissions(outcome, allowed_permissions)
    if show_permissions:
        outcome = report_declared_permissions(outcome)
    return replace(outcome, apk_sha256=digest) if show_sha256 and outcome.status == "pass" else outcome


def timeout_seconds(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,3}", value) or not 1 <= int(value) <= 600:
        raise argparse.ArgumentTypeError("expected a whole number of seconds from 1 through 600")
    return int(value)


def apk_size_limit(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,19}", value) or not 1 <= int(value) <= 2**63 - 1:
        raise argparse.ArgumentTypeError("expected a positive APK size in bytes (at most 9223372036854775807)")
    return int(value)


def apk_growth_limit(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,19}", value) or int(value) > 2**63 - 1:
        raise argparse.ArgumentTypeError("expected a nonnegative APK growth limit in bytes")
    return int(value)


def permission_list(value: list[object], *, allow_empty: bool = False) -> list[str]:
    names = []
    for item in value:
        if not isinstance(item, str):
            raise argparse.ArgumentTypeError("expected an array of exact Android permission names")
        names.append(permission_name(item))
    if not names and not allow_empty:
        raise argparse.ArgumentTypeError("expected at least one permission name")
    return names


POLICY_FIELDS = {
    "deny_permission": (list, permission_list),
    "allowed_permissions": (list, lambda value: permission_list(value, allow_empty=True)),
    "expected_package": (str, expected_package),
    "expected_signer_sha256": (str, expected_signer_fingerprint),
    "minimum_target_sdk": (int, lambda value: api_level(str(value))),
    "max_apk_bytes": (int, lambda value: apk_size_limit(str(value))),
    "max_apk_growth_bytes": (int, lambda value: apk_growth_limit(str(value))),
    "reject_debuggable": (bool, bool),
    "reject_test_only": (bool, bool),
    "require_modern_signature": (bool, bool),
    "reject_min_sdk_increase": (bool, bool),
    "reject_target_sdk_decrease": (bool, bool),
    "reject_native_abi_loss": (bool, bool),
}
MAX_POLICY_BYTES = 64 * 1024


def unique_policy_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate policy key")
        result[key] = value
    return result


def apply_policy(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.check_setup:
        parser.error("--check-setup does not take --policy")
    try:
        payload = read_regular_file(args.policy, MAX_POLICY_BYTES)
    except OSError:
        parser.error("--policy could not be read; provide a regular local file")
    if len(payload) > MAX_POLICY_BYTES:
        parser.error("--policy must be at most 64 KiB")
    try:
        policy = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_policy_keys)
    except (ValueError, RecursionError):
        parser.error("--policy must contain valid UTF-8 JSON without duplicate keys")
    if not isinstance(policy, dict) or not policy:
        parser.error("--policy must contain a non-empty JSON object")
    if policy.keys() - POLICY_FIELDS.keys():
        parser.error("--policy contains an unknown key")

    for key, value in policy.items():
        expected_type, validate = POLICY_FIELDS[key]
        direct = getattr(args, key)
        if type(value) is not expected_type:
            parser.error(f"--policy field {key} must be of type {expected_type.__name__}")
        try:
            parsed = validate(value)
        except argparse.ArgumentTypeError as exc:
            parser.error(f"--policy field {key}: {exc}")
        if expected_type is bool:
            setattr(args, key, direct or parsed)
        elif expected_type is list:
            setattr(args, key, [*(direct or []), *parsed])
        elif direct is None or direct == parsed:
            setattr(args, key, parsed)
        else:
            parser.error(f"--policy field {key} conflicts with --{key.replace('_', '-')}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.set_defaults(allowed_permissions=None)  # This allowlist comes only from a policy file.
    p.add_argument("installed", nargs="?", type=Path, help="APK corresponding to the installed build")
    p.add_argument("candidate", nargs="?", type=Path, help="newer APK to check")
    p.add_argument("--build-tools", type=Path, help="directory containing aapt and lib/apksigner.jar")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check-setup", action="store_true", help="check the Android tools without APK inputs")
    mode.add_argument("--inspect", type=Path, metavar="APK", help="inspect a single APK without comparing an update")
    mode.add_argument("--validate-policy", type=Path, metavar="JSON",
                      help="check a release policy file without APK inputs or Android tools")
    p.add_argument("--checksum-file", type=Path, metavar="SHA256SUMS",
                   help="get the expected candidate or inspected APK checksum from a trusted checksum file")
    p.add_argument("--expected-sha256", type=expected_digest, metavar="HEX",
                   help="trusted SHA-256 checksum for the candidate or inspected APK (64 hexadecimal characters)")
    p.add_argument("--deny-permission", metavar="NAME", type=permission_name, action="append",
                   help="refuse any APK declaring this exact permission name (repeatable)")
    p.add_argument("--reject-added-permissions", action="store_true",
                   help="refuse a candidate declaring newly requested permission names")
    p.add_argument("--allow-added-permission", metavar="NAME", type=permission_name, action="append",
                   help="allow this exact new permission name under --reject-added-permissions (repeatable)")
    p.add_argument("--show-permissions", action="store_true",
                   help="list all declared permission names in the candidate or inspected APK")
    p.add_argument("--show-permission-changes", action="store_true",
                   help="report declared permission names added or removed by a passing comparison")
    p.add_argument("--show-sha256", action="store_true",
                   help="report the APK file checksum(s) after successful verification")
    p.add_argument("--expected-installed-sha256", type=expected_digest, metavar="HEX",
                   help="trusted SHA-256 checksum for the installed-build APK (comparison only)")
    p.add_argument("--expected-package", type=expected_package, metavar="APPLICATION_ID",
                   help="require each APK to have this Android application ID")
    p.add_argument("--expected-signer-sha256", type=expected_signer_fingerprint, metavar="FINGERPRINT",
                   help="require each verified signer to match a trusted certificate SHA-256 fingerprint")
    p.add_argument("--device-api", type=api_level, metavar="LEVEL",
                   help="check the candidate or inspected APK against this Android API level")
    p.add_argument("--expected-version-name", type=version_name_expectation, metavar="NAME",
                   help="require this exact literal version name for the candidate or inspected APK")
    p.add_argument("--expected-version-code", type=standard_version_code, metavar="CODE",
                   help="require this exact version code for the candidate or inspected APK")
    p.add_argument("--expected-installed-version-code", type=standard_version_code, metavar="CODE",
                   help="require this exact version code for the installed-build APK (comparison only)")
    p.add_argument("--reject-native-abi-loss", action="store_true",
                   help="refuse an update that reduces packaged native ABI coverage relative to the baseline")
    p.add_argument("--reject-min-sdk-increase", action="store_true",
                   help="refuse an update that raises the minimum Android API of the baseline APK")
    p.add_argument("--reject-target-sdk-decrease", action="store_true",
                   help="refuse an update that lowers the target Android API of the baseline APK")
    p.add_argument("--max-apk-growth-bytes", type=apk_growth_limit, metavar="BYTES",
                   help="refuse a candidate that grows by more than this many bytes (comparison only)")
    p.add_argument("--max-apk-bytes", type=apk_size_limit, metavar="BYTES",
                   help="refuse a candidate or inspected APK larger than this file size in bytes")
    p.add_argument("--minimum-target-sdk", type=api_level, metavar="LEVEL",
                   help="require the candidate or inspected APK to target at least this Android API level")
    p.add_argument("--reject-debuggable", action="store_true",
                   help="refuse an APK that enables application debugging (candidate or inspection)")
    p.add_argument("--reject-test-only", action="store_true",
                   help="refuse a test-only candidate or inspected APK")
    p.add_argument("--require-modern-signature", action="store_true",
                   help="require a verified v2, v3, or v3.1 signature on the candidate or inspected APK")
    p.add_argument("--device-abi", type=abi_name, action="append", metavar="ABI",
                   help="supply an ABI supported by the device (repeat to supply several)")
    p.add_argument("--tool-timeout", type=timeout_seconds, metavar="SECONDS",
                   help="limit each APK tool invocation (1–600 seconds; default: 60)")
    p.add_argument("--policy", type=Path, metavar="JSON", help="apply a reusable release policy from a JSON file")
    output_mode = p.add_mutually_exclusive_group()
    output_mode.add_argument("--json", action="store_true", help="machine-readable result")
    output_mode.add_argument("--emit-sha256sum", action="store_true",
                             help="print one GNU SHA-256 checksum line after successful --inspect")
    p.add_argument("--version", action="version", version=VERSION)
    args = p.parse_args(argv)
    if args.emit_sha256sum:
        if args.inspect is None:
            p.error("--emit-sha256sum requires --inspect APK")
        if args.installed is not None or args.candidate is not None:
            p.error("--inspect does not take positional APK arguments")
        try:
            checksum_basename = checksum_output_basename(args.inspect.name)
        except argparse.ArgumentTypeError as exc:
            p.error(f"--emit-sha256sum: {exc}")
    if args.validate_policy is not None:
        if any(value is not None and value is not False
               for key, value in vars(args).items() if key not in {"validate_policy", "json"}):
            p.error("--validate-policy only accepts --json and a policy file; it takes no APKs or other options")
        args.policy = args.validate_policy
    if args.policy is not None:
        apply_policy(p, args)
    if args.checksum_file is not None:
        if args.check_setup:
            p.error("--check-setup does not take --checksum-file")
        if args.expected_sha256 is not None:
            p.error("--checksum-file cannot be combined with --expected-sha256")
        if args.inspect is not None:
            if args.installed is not None or args.candidate is not None:
                p.error("--inspect does not take positional APK arguments")
            checksum_apk = args.inspect
        else:
            if args.installed is None or args.candidate is None:
                p.error("--checksum-file requires a candidate or an inspected APK")
            checksum_apk = args.candidate
        try:
            args.expected_sha256 = load_checksum_file(args.checksum_file, checksum_apk.name)
        except argparse.ArgumentTypeError as exc:
            p.error(f"--checksum-file: {exc}")
    if args.max_apk_growth_bytes is not None and (args.check_setup or args.inspect is not None):
        p.error("--max-apk-growth-bytes requires two APKs")
    if args.reject_native_abi_loss and (args.check_setup or args.inspect is not None):
        p.error("--reject-native-abi-loss requires two APKs")
    if args.reject_min_sdk_increase and (args.check_setup or args.inspect is not None):
        p.error("--reject-min-sdk-increase requires two APKs")
    if args.reject_target_sdk_decrease and (args.check_setup or args.inspect is not None):
        p.error("--reject-target-sdk-decrease requires two APKs")
    if args.allow_added_permission and not args.reject_added_permissions:
        p.error("--allow-added-permission requires --reject-added-permissions")
    if args.reject_added_permissions and (args.check_setup or args.inspect is not None):
        p.error("--reject-added-permissions requires two APKs")
    if args.show_permission_changes and (args.check_setup or args.inspect is not None):
        p.error("--show-permission-changes requires two APKs")
    if args.show_sha256 and args.check_setup:
        p.error("--check-setup does not take --show-sha256")
    if args.expected_installed_sha256 is not None and (args.check_setup or args.inspect is not None):
        p.error("--expected-installed-sha256 is only for comparing two APKs")
    if args.expected_installed_version_code is not None and (args.check_setup or args.inspect is not None):
        p.error("--expected-installed-version-code is only for comparing two APKs")
    if args.validate_policy is not None:
        outcome = Result("pass", "policy_valid", "Release policy is valid. No APK was checked.")
    elif args.check_setup:
        if args.max_apk_bytes is not None:
            p.error("--check-setup does not take --max-apk-bytes")
        if args.show_permissions:
            p.error("--check-setup does not take --show-permissions")
        if args.deny_permission:
            p.error("--check-setup does not take --deny-permission")
        if args.tool_timeout is not None:
            p.error("--check-setup does not take --tool-timeout")
        if args.installed is not None or args.candidate is not None:
            p.error("--check-setup does not take APK arguments")
        if args.expected_sha256 is not None:
            p.error("--check-setup does not take --expected-sha256")
        if args.expected_package is not None:
            p.error("--check-setup does not take --expected-package")
        if args.expected_signer_sha256 is not None:
            p.error("--check-setup does not take --expected-signer-sha256")
        if args.device_api is not None:
            p.error("--check-setup does not take --device-api")
        if args.expected_version_name is not None:
            p.error("--check-setup does not take --expected-version-name")
        if args.expected_version_code is not None:
            p.error("--check-setup does not take --expected-version-code")
        if args.device_abi:
            p.error("--check-setup does not take --device-abi")
        if args.minimum_target_sdk is not None:
            p.error("--check-setup does not take --minimum-target-sdk")
        if args.reject_debuggable:
            p.error("--check-setup does not take --reject-debuggable")
        if args.reject_test_only:
            p.error("--check-setup does not take --reject-test-only")
        if args.require_modern_signature:
            p.error("--check-setup does not take --require-modern-signature")
        outcome = check_setup(args.build_tools)
    elif args.inspect is not None:
        if args.installed is not None or args.candidate is not None:
            p.error("--inspect does not take positional APK arguments")
        outcome = inspect_single(
            args.inspect, args.build_tools, args.expected_sha256,
            expected_application_id=args.expected_package,
            expected_signer_sha256=args.expected_signer_sha256,
            expected_version_code=args.expected_version_code, tool_timeout=args.tool_timeout or 60,
            device_api=args.device_api, device_abis=args.device_abi,
            show_sha256=args.show_sha256 or args.emit_sha256sum,
            minimum_target_sdk=args.minimum_target_sdk, reject_debuggable=args.reject_debuggable,
            require_modern_signature=args.require_modern_signature, reject_test_only=args.reject_test_only,
            denied_permissions=set(args.deny_permission or ()), show_permissions=args.show_permissions,
            allowed_permissions=None if args.allowed_permissions is None else set(args.allowed_permissions),
            max_apk_bytes=args.max_apk_bytes, expected_version_name=args.expected_version_name,
        )
    else:
        if args.installed is None or args.candidate is None:
            p.error("provide both installed and candidate APKs, or use --check-setup")
        outcome = check_pair(args.installed, args.candidate, args.build_tools,
                             args.expected_sha256, args.expected_package,
                             args.expected_signer_sha256, args.device_api,
                             expected_version_code=args.expected_version_code, device_abis=args.device_abi,
                             tool_timeout=args.tool_timeout or 60,
                             expected_installed_sha256=args.expected_installed_sha256,
                             expected_installed_version_code=args.expected_installed_version_code,
                             show_sha256=args.show_sha256, minimum_target_sdk=args.minimum_target_sdk,
                             reject_debuggable=args.reject_debuggable,
                             require_modern_signature=args.require_modern_signature, reject_test_only=args.reject_test_only,
                             reject_min_sdk_increase=args.reject_min_sdk_increase,
                             reject_target_sdk_decrease=args.reject_target_sdk_decrease,
                             reject_native_abi_loss=args.reject_native_abi_loss,
                             denied_permissions=set(args.deny_permission or ()), show_permissions=args.show_permissions,
                             allowed_permissions=(None if args.allowed_permissions is None
                                                  else set(args.allowed_permissions)),
                             max_apk_bytes=args.max_apk_bytes, expected_version_name=args.expected_version_name,
                             max_apk_growth_bytes=args.max_apk_growth_bytes,
                             show_permission_changes=args.show_permission_changes,
                             allowed_added_permissions=(set(args.allow_added_permission or ())
                                                        if args.reject_added_permissions else None))
    if args.emit_sha256sum:
        if outcome.status != "pass":
            print(f"{outcome.status.upper()}: {outcome.message}", file=sys.stderr)
            return {"refused": 1, "unknown": 2}[outcome.status]
        if outcome.apk_sha256 is None:
            print("UNKNOWN: Could not determine the verified APK checksum.", file=sys.stderr)
            return 2
        # Explicit UTF-8 and LF for a portable GNU binary-mode checksum line.
        sys.stdout.buffer.write(f"{outcome.apk_sha256} *{checksum_basename}\n".encode("utf-8"))
        return 0
    if args.json:
        report = asdict(outcome)
        for field in ("apk_sha256", "installed_apk_sha256", "candidate_apk_sha256",
                      "added_permissions", "removed_permissions", "unapproved_permissions", "forbidden_permissions",
                      "declared_permissions", "apk_size_bytes", "apk_growth_bytes", "apk_version_name",
                      "unlisted_permissions"):
            if report[field] is None:
                report.pop(field)
        for side in ("installed", "candidate"):
            if report[side] is None:
                continue
            report[side].pop("declared_permissions")
            report[side].pop("size_bytes")
            report[side].pop("version_name")
            if args.minimum_target_sdk is None and not args.reject_target_sdk_decrease:
                report[side].pop("target_sdk")
            if not args.reject_debuggable:
                report[side].pop("debuggable")
            if not args.reject_test_only:
                report[side].pop("test_only")
            if not args.require_modern_signature:
                report[side].pop("signature_schemes")
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"{outcome.status.upper()}: {outcome.message}")
        if outcome.apk_version_name is not None:
            print(f"APK version name: {outcome.apk_version_name}")
        if outcome.status == "pass" and outcome.apk_growth_bytes is not None:
            print(f"APK file-size change: {outcome.apk_growth_bytes:+d} bytes")
        if outcome.status == "pass" and outcome.apk_size_bytes is not None:
            print(f"APK file size: {outcome.apk_size_bytes} bytes")
        if outcome.declared_permissions is not None:
            print("Declared permissions: " + (", ".join(outcome.declared_permissions) or "none"))
        if outcome.unlisted_permissions:
            print("Unlisted declared permissions: " + ", ".join(outcome.unlisted_permissions))
        if outcome.forbidden_permissions:
            print("Forbidden declared permissions: " + ", ".join(outcome.forbidden_permissions))
        before, after = outcome.installed, outcome.candidate
        if outcome.reason == "apk_inspected" and after:
            print(f"{after.application_id} (version code {after.version_code})")
            print(f"Signing certificate SHA-256: {after.certificate_sha256}")
            if outcome.apk_sha256 is not None:
                print(f"APK file SHA-256: {outcome.apk_sha256}")
            if after.min_sdk is not None:
                print(f"Minimum Android API: {after.min_sdk}")
            if after.native_abis:
                print("Packaged native ABIs: " + ", ".join(after.native_abis))
        elif before and after:
            print(f"{before.application_id} ({before.version_code}) -> "
                  f"{after.application_id} ({after.version_code})")
            if outcome.installed_apk_sha256 is not None:
                print(f"Installed-build APK file SHA-256: {outcome.installed_apk_sha256}")
            if outcome.candidate_apk_sha256 is not None:
                print(f"Candidate APK file SHA-256: {outcome.candidate_apk_sha256}")
            if outcome.added_permissions is not None:
                print("Declared permissions added: " + (", ".join(outcome.added_permissions) or "none"))
                print("Declared permissions removed: " + (", ".join(outcome.removed_permissions or ()) or "none"))
                if outcome.unapproved_permissions:
                    print("Unapproved new permissions: " + ", ".join(outcome.unapproved_permissions))
            if outcome.reason in {"signer_mismatch", "unexpected_signer"}:
                print(f"Installed-build certificate SHA-256: {before.certificate_sha256}")
                print(f"Candidate certificate SHA-256: {after.certificate_sha256}")
        elif after and outcome.reason.startswith("unexpected_"):
            print(f"Inspected: {after.application_id} (version code {after.version_code})")
            if outcome.reason == "unexpected_signer":
                print(f"Signing certificate SHA-256: {after.certificate_sha256}")
    return {"pass": 0, "refused": 1, "unknown": 2}[outcome.status]


if __name__ == "__main__":
    sys.exit(main())
