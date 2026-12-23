"""Opt-in CLI integration checks using disposable, locally generated APKs."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile


CHECKER = Path(__file__).resolve().parents[1] / "apk_update_check.py"


def executable(name):
    return name + (".exe" if os.name == "nt" else "")


def jdk_tool(name):
    home = os.environ.get("JAVA_HOME")
    if home:
        path = Path(home) / "bin" / executable(name)
        if path.is_file():
            return str(path.resolve())
    path = shutil.which(name)
    if path:
        return path
    raise RuntimeError(f"JDK tool not found: {name}. Set JAVA_HOME or update PATH.")


def run(args, cwd):
    return subprocess.run(
        args, cwd=cwd, capture_output=True, encoding="utf-8", errors="replace", timeout=90
    )


def tool(args, cwd):
    result = run(args, cwd)
    if result.returncode:
        raise RuntimeError(f"{Path(args[0]).name} failed ({result.returncode}):\n{result.stderr}")


def build_fixtures(root, aapt, signer, keytool, android_jar, *, demo=False):
    # This password protects throwaway fixtures only; neither store is reused.
    password = "disposable-fixture"
    for alias in ("first", "second"):
        tool(
            [keytool, "-genkeypair", "-noprompt", "-storetype", "PKCS12",
             "-keystore", f"{alias}.p12", "-storepass", password, "-keypass", password,
             "-alias", alias, "-dname", f"CN=APK Checker Fixture {alias}",
             "-keyalg", "RSA", "-keysize", "2048", "-validity", "30"],
            root,
        )

    def build(name, version, alias=None, package="org.example.apkchecker", major="", split="", min_sdk=24, native_abi=None, debuggable=False, signing_options=(), test_only=False, permissions=(), version_name=None, target_sdk=28):
        debug = ' android:debuggable="true"' if debuggable else ''
        test_flag = ' android:testOnly="true"' if test_only else ''
        declarations = ''.join(f'  <uses-permission android:name="{item}"/>\n' for item in permissions)
        name_attr = f' android:versionName="{version_name}"' if version_name is not None else ''
        manifest = root / "AndroidManifest.xml"
        manifest.write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
            f' package="{package}" android:versionCode="{version}"{name_attr}{major}{split}>\n'
            f'  <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="{target_sdk}"/>\n'
            f'{declarations}  <application android:hasCode="false"{debug}{test_flag}/>\n'
            '</manifest>\n',
            encoding="utf-8",
        )
        output = root / f"{name}.apk"
        unsigned = root / f"{name}-unsigned.apk" if alias else output
        tool([aapt, "package", "-M", manifest, "-I", android_jar, "-F", unsigned], root)
        if native_abi:
            # Layout placeholder only: no native code is executed by this test.
            with ZipFile(unsigned, "a") as archive:
                archive.writestr(f"lib/{native_abi}/libfixture.so", b"native-layout-fixture")
        if alias:
            tool(
                [*signer, "sign", "--ks", f"{alias}.p12", "--ks-key-alias", alias,
                 "--ks-pass", f"pass:{password}", "--key-pass", f"pass:{password}",
                 *signing_options, "--out", output, unsigned],
                root,
            )
        return output

    installed = build("installed", 7, "first")
    newer = build("newer", 8, "first", min_sdk=28, version_name="1.4.0 RC 1")
    pairs = [
        ("newer with same signer", installed, newer, (0, "pass", "file_checks_passed")),
        ("different signer", installed, build("other-signer", 8, "second"),
         (1, "refused", "signer_mismatch")),
    ]
    if demo:
        return pairs

    unsigned_pair = build("multi-signer-input", 8)
    multi_signer = root / "multi-signer.apk"
    # APK Signature Scheme v2 supports multiple signers without signer rotation.
    def signer_args(alias):
        return ["--ks", f"{alias}.p12", "--ks-key-alias", alias,
                "--ks-pass", f"pass:{password}", "--key-pass", f"pass:{password}"]
    tool([*signer, "sign", "--v3-signing-enabled", "false", "--v4-signing-enabled", "false",
          "--out", multi_signer, *signer_args("first"), "--next-signer",
          *signer_args("second"), unsigned_pair], root)
    tool([*signer, "verify", multi_signer], root)
    split = build("split", 8, "first", split=' split="config.en"')
    tool([*signer, "verify", split], root)
    build("lower-target-candidate", 8, "first", target_sdk=27)
    build("native-candidate", 8, "first", native_abi="arm64-v8a")
    build("native-baseline-x86", 7, "first", native_abi="x86_64")
    build("debuggable-candidate", 8, "first", debuggable=True)
    build("test-only-candidate", 8, "first", test_only=True)
    build("permissions-before", 7, "first", permissions=("android.permission.CAMERA", "android.permission.INTERNET"))
    build("permissions-after", 8, "first", permissions=("android.permission.RECORD_AUDIO", "android.permission.INTERNET"))
    # Inert, SDK-24 fixture for old signature compatibility, not installed.
    build("v1-only-candidate", 8, "first", signing_options=(
        "--v1-signing-enabled", "true", "--v2-signing-enabled", "false",
        "--v3-signing-enabled", "false", "--v4-signing-enabled", "false",
    ))
    corrupt = root / "not-a-zip.apk"
    corrupt.write_bytes(b"synthetic unreadable APK fixture\n")
    return pairs + [
        ("different app ID", installed, build("other-app", 8, "first", "org.example.other"),
         (1, "refused", "package_mismatch")),
        ("downgrade", newer, installed, (1, "refused", "not_newer")),
        ("equal version", installed, installed, (1, "refused", "not_newer")),
        ("unsigned candidate", installed, build("unsigned", 8),
         (1, "refused", "invalid_signature")),
        ("valid candidate with two signers", installed, multi_signer,
         (2, "unknown", "unsupported_signers")),
        ("valid baseline with two signers", multi_signer, newer,
         (2, "unknown", "unsupported_signers")),
        ("signed split APK as candidate", installed, split, (2, "unknown", "unsupported_split")),
        ("unreadable candidate", installed, corrupt, (2, "unknown", "cannot_inspect")),
        ("extended version code", installed,
         build("extended", 8, "first", major=' android:versionCodeMajor="1"'),
         (2, "unknown", "cannot_inspect")),
    ]


def fingerprints(root):
    return {p.name: hashlib.sha256(p.read_bytes()).digest() for p in root.iterdir()
            if p.is_file() and p.suffix.lower() == ".apk"}


def compare(checker, root, build_tools, name, installed, candidate, expected, options):
    result = run(
        [*checker, installed, candidate,
         "--build-tools", build_tools, "--json", *options],
        root,
    )
    report = json.loads(result.stdout)
    observed = (result.returncode, report.get("status"), report.get("reason"))
    if observed != expected:
        raise RuntimeError(f"{name}: expected {expected}, got {observed}: {report}")
    return result.returncode, report


def exercise(root, build_tools, android_jar, *, checker, demo=False):
    aapt = build_tools / executable("aapt")
    signer_jar = build_tools / "lib" / "apksigner.jar"
    for required in (aapt, signer_jar, android_jar):
        if not required.is_file():
            raise RuntimeError(f"Required SDK file not found: {required}")
    signer = [jdk_tool("java"), "-jar", signer_jar]
    baseline = build_fixtures(root, aapt, signer, jdk_tool("keytool"), android_jar, demo=demo)
    if demo:
        before = fingerprints(root)
        for case in baseline:
            exit_code, report = compare(checker, root, build_tools, *case, options=[])
            installed = report["installed"]
            candidate = report["candidate"]
            if ((installed["version_code"], candidate["version_code"]) != (7, 8)
                    or installed["application_id"] != candidate["application_id"]):
                raise RuntimeError("Demo APK metadata did not match the fixtures.")
            status, reason = report["status"], report["reason"]
            print(f"{case[0]} (v7 -> v8): {status} ({reason}, exit {exit_code})")
        if fingerprints(root) != before:
            raise RuntimeError("The checker changed the generated APK files.")
        print("Both demo cases matched expectations; APK files unchanged.")
        return

    cases = [(*case, []) for case in baseline]
    _, installed, newer, _ = baseline[0]
    _, _, wrong_signer, _ = baseline[1]
    certificate = run([*signer, "verify", "--print-certs", installed], root)
    if certificate.returncode:
        raise RuntimeError("Could not verify the disposable fixture signer")
    fingerprint = re.search(r"Signer #1 certificate SHA-256 digest: ([a-fA-F0-9]{64})", certificate.stdout)
    if fingerprint is None:
        raise RuntimeError("Could not read the disposable fixture certificate fingerprint")
    grouped_fingerprint = ":".join(fingerprint[1][i:i + 2] for i in range(0, 64, 2)).upper()
    policy_path = root / "Release policy.json"
    policy_path.write_text(json.dumps({
        "expected_package": "org.example.apkchecker",
        "expected_signer_sha256": grouped_fingerprint,
        "reject_debuggable": True,
        "reject_test_only": True,
        "require_modern_signature": True,
    }), encoding="utf-8")
    cases += [
        ("signed release meets reusable policy", installed, newer,
         (0, "pass", "file_checks_passed"), ["--policy", policy_path, "--expected-version-code", "8"]),
        ("debuggable APK refused by reusable policy", installed, root / "debuggable-candidate.apk",
         (1, "refused", "debuggable_apk"), ["--policy", policy_path]),
    ]
    # A downloaded APK may have spaces, accented letters, and an uppercase suffix.
    named_installed = root / "Café installed 7.apk"
    named_candidate = root / "Café candidate 8.APK"
    shutil.copyfile(installed, named_installed)
    shutil.copyfile(newer, named_candidate)
    cases += [
        ("compare APKs with spaces and accents", named_installed, named_candidate,
         (0, "pass", "file_checks_passed"), ["--max-apk-bytes", str(named_candidate.stat().st_size)]),
        ("verify checksum with spaces and accents", named_installed, named_candidate,
         (0, "pass", "file_checks_passed"),
         ["--expected-sha256", hashlib.sha256(named_candidate.read_bytes()).hexdigest()]),
        ("comparison with a custom tool timeout", installed, newer, (0, "pass", "file_checks_passed"),
         ["--tool-timeout", "120"]),
        ("matching native device ABI", installed, root / "native-candidate.apk", (0, "pass", "file_checks_passed"),
         ["--device-abi", "armeabi-v7a", "--device-abi", "arm64-v8a"]),
        ("no matching native device ABI", installed, root / "native-candidate.apk", (1, "refused", "device_abi_mismatch"),
         ["--device-abi", "x86_64"]),
        ("no standard packaged native libraries", installed, newer, (0, "pass", "file_checks_passed"),
         ["--device-abi", "x86_64"]),
        ("candidate at exact expected version", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-version-code", "8"]),
        ("newer candidate at wrong release version", installed, newer, (1, "refused", "unexpected_version_code"),
         ["--expected-version-code", "9"]),
        ("both APKs at expected versions", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-installed-version-code", "7", "--expected-version-code", "8"]),
        ("installed APK is not the expected baseline", installed, newer,
         (1, "refused", "unexpected_installed_version_code"),
         ["--expected-installed-version-code", "6", "--expected-version-code", "8"]),
        ("candidate satisfies target SDK floor", installed, newer, (0, "pass", "file_checks_passed"),
         ["--minimum-target-sdk", "28"]),
        ("candidate falls below target SDK floor", installed, newer, (1, "refused", "target_sdk_too_low"),
         ["--minimum-target-sdk", "29"]),
        ("test-only candidate is allowed without opt-in", installed, root / "test-only-candidate.apk",
         (0, "pass", "file_checks_passed"), []),
        ("test-only candidate refused under release policy", installed, root / "test-only-candidate.apk",
         (1, "refused", "test_only_apk"), ["--reject-test-only", "--reject-debuggable"]),
        ("standard candidate meets test-only policy", installed, newer,
         (0, "pass", "file_checks_passed"), ["--reject-test-only"]),
        ("debuggable candidate is allowed without opt-in", installed, root / "debuggable-candidate.apk",
         (0, "pass", "file_checks_passed"), []),
        ("debuggable candidate refused under release policy", installed, root / "debuggable-candidate.apk",
         (1, "refused", "debuggable_apk"), ["--reject-debuggable"]),
        ("non-debuggable candidate meets release policy", installed, newer,
         (0, "pass", "file_checks_passed"), ["--reject-debuggable"]),
        ("modern signature passes release policy", installed, newer,
         (0, "pass", "file_checks_passed"), ["--require-modern-signature"]),
        ("legacy signature allowed by default", installed, root / "v1-only-candidate.apk",
         (0, "pass", "file_checks_passed"), []),
        ("legacy signature rejected by opted-in policy", installed, root / "v1-only-candidate.apk",
         (1, "refused", "modern_signature_required"), ["--require-modern-signature"]),
        ("trusted signer using colon-separated fingerprint", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-signer-sha256", grouped_fingerprint]),
        ("device API below new minimum", installed, newer, (1, "refused", "device_api_too_low"),
         ["--device-api", "27"]),
        ("device API matches new minimum", installed, newer, (0, "pass", "file_checks_passed"),
         ["--device-api", "28"]),
        ("trusted signer certificate", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-signer-sha256", fingerprint[1].upper()]),
        ("matching pair with an untrusted signer", installed, newer, (1, "refused", "unexpected_signer"),
         ["--expected-signer-sha256", "0" * 64]),
        ("expected app ID", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-package", "org.example.apkchecker"]),
        ("both inputs for a different app", installed, newer, (1, "refused", "unexpected_application_id"),
         ["--expected-package", "org.example.other"]),
        ("both installed and candidate checksums match", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-installed-sha256", hashlib.sha256(installed.read_bytes()).hexdigest(),
          "--expected-sha256", hashlib.sha256(newer.read_bytes()).hexdigest()]),
        ("wrong installed checksum", installed, newer, (1, "refused", "checksum_mismatch"),
         ["--expected-installed-sha256", hashlib.sha256(newer.read_bytes()).hexdigest()]),
        ("installed APK unavailable for checksum", root / "missing.apk", newer, (2, "unknown", "checksum_unavailable"),
         ["--expected-installed-sha256", "0" * 64]),
        ("matching checksum", installed, newer, (0, "pass", "file_checks_passed"),
         ["--expected-sha256", hashlib.sha256(newer.read_bytes()).hexdigest().upper()]),
        ("wrong checksum", installed, newer, (1, "refused", "checksum_mismatch"),
         ["--expected-sha256", hashlib.sha256(installed.read_bytes()).hexdigest()]),
        ("matching checksum does not bypass signer", installed, wrong_signer, (1, "refused", "signer_mismatch"),
         ["--expected-sha256", hashlib.sha256(wrong_signer.read_bytes()).hexdigest()]),
        ("candidate unavailable for checksum", installed, root / "missing.apk", (2, "unknown", "checksum_unavailable"),
         ["--expected-sha256", "0" * 64]),
    ]

    before = fingerprints(root)
    _, report = compare(checker, root, build_tools, "declared permission changes",
                        root / "permissions-before.apk", root / "permissions-after.apk",
                        (0, "pass", "file_checks_passed"), ["--show-permission-changes"])
    if (report.get("added_permissions"), report.get("removed_permissions")) != (
        ["android.permission.RECORD_AUDIO"], ["android.permission.CAMERA"]
    ):
        raise RuntimeError(f"Incorrect declared permission diff: {report}")
    _, report = compare(checker, root, build_tools, "no declared permission changes",
                        installed, newer, (0, "pass", "file_checks_passed"), ["--show-permission-changes"])
    if (report.get("added_permissions"), report.get("removed_permissions")) != ([], []):
        raise RuntimeError(f"Incorrect empty permission diff: {report}")
    print("PASS: declared permission additions, removals and no-change")
    _, report = compare(checker, root, build_tools, "unapproved new permission",
                        root / "permissions-before.apk", root / "permissions-after.apk",
                        (1, "refused", "unexpected_added_permissions"), ["--reject-added-permissions"])
    if report.get("unapproved_permissions") != ["android.permission.RECORD_AUDIO"]:
        raise RuntimeError(f"Incorrect blocked permissions: {report}")
    compare(checker, root, build_tools, "explicitly approved new permission",
            root / "permissions-before.apk", root / "permissions-after.apk",
            (0, "pass", "file_checks_passed"),
            ["--reject-added-permissions", "--allow-added-permission", "android.permission.RECORD_AUDIO"])
    compare(checker, root, build_tools, "no additions under strict permission policy",
            installed, newer, (0, "pass", "file_checks_passed"), ["--reject-added-permissions"])
    print("PASS: strict permission gate blocks unexpected additions and accepts approved changes")

    _, report = compare(checker, root, build_tools, "forbidden permission already in baseline",
                        root / "permissions-before.apk", root / "permissions-after.apk",
                        (1, "refused", "forbidden_permissions"),
                        ["--deny-permission", "android.permission.INTERNET"])
    if report.get("forbidden_permissions") != ["android.permission.INTERNET"]:
        raise RuntimeError(f"Incorrect forbidden permissions: {report}")
    compare(checker, root, build_tools, "removed permission does not fail candidate policy",
            root / "permissions-before.apk", root / "permissions-after.apk",
            (0, "pass", "file_checks_passed"), ["--deny-permission", "android.permission.CAMERA"])
    deny_policy = root / "Deny policy.json"
    deny_policy.write_text('{"deny_permission":["android.permission.RECORD_AUDIO"]}', encoding="utf-8")
    result = run([*checker, "--inspect", root / "permissions-after.apk", "--build-tools", build_tools,
                  "--policy", deny_policy, "--deny-permission", "android.permission.INTERNET", "--json"], root)
    report = json.loads(result.stdout)
    if (result.returncode, report.get("reason"), report.get("forbidden_permissions")) != (
        1, "forbidden_permissions", ["android.permission.INTERNET", "android.permission.RECORD_AUDIO"]
    ):
        raise RuntimeError(f"Standalone permission policy did not combine both sources: {report}")
    print("PASS: forbidden permission in baseline, candidate-only check, and standalone policy")

    _, report = compare(checker, root, build_tools, "candidate permission inventory",
                        root / "permissions-before.apk", root / "permissions-after.apk",
                        (0, "pass", "file_checks_passed"), ["--show-permissions", "--show-permission-changes"])
    if report.get("declared_permissions") != ["android.permission.INTERNET", "android.permission.RECORD_AUDIO"]:
        raise RuntimeError(f"Incorrect candidate permission inventory: {report}")
    if report.get("removed_permissions") != ["android.permission.CAMERA"]:
        raise RuntimeError(f"Missing simultaneous permission differences: {report}")
    result = run([*checker, "--inspect", newer, "--build-tools", build_tools,
                  "--show-permissions", "--json"], root)
    report = json.loads(result.stdout)
    if (result.returncode, report.get("declared_permissions")) != (0, []):
        raise RuntimeError(f"Expected an empty verified permission inventory: {report}")
    result = run([*checker, "--inspect", root / "permissions-after.apk", "--build-tools", build_tools,
                  "--show-permissions"], root)
    if result.returncode or "Declared permissions: android.permission.INTERNET, android.permission.RECORD_AUDIO" not in result.stdout:
        raise RuntimeError("Inspection did not print the expected permission inventory.")
    print("PASS: candidate and single-APK permission inventories in text and JSON")

    apk_length = newer.stat().st_size
    size_policy = root / "Size policy.json"
    size_policy.write_text(json.dumps({"max_apk_bytes": apk_length}), encoding="utf-8")
    _, report = compare(checker, root, build_tools, "size cap at exact file size using policy",
                        installed, newer, (0, "pass", "file_checks_passed"), ["--policy", size_policy])
    if report.get("apk_size_bytes") != apk_length:
        raise RuntimeError(f"Expected measured candidate size: {report}")
    result = run([*checker, "--inspect", newer, "--build-tools", build_tools, "--show-sha256",
                  "--max-apk-bytes", str(apk_length - 1), "--json"], root)
    report = json.loads(result.stdout)
    if (result.returncode, report.get("reason"), report.get("apk_size_bytes")) != (1, "apk_too_large", apk_length):
        raise RuntimeError(f"Expected size refusal before inspection: {report}")
    print("PASS: maximum APK size at boundary and for a larger signed APK")

    larger = root / "native-candidate.apk"
    growth = larger.stat().st_size - installed.stat().st_size
    if growth <= 0:
        raise RuntimeError("Expected native fixture to be larger than the baseline")
    growth_policy = root / "Growth policy.json"
    growth_policy.write_text(json.dumps({"max_apk_growth_bytes": growth}), encoding="utf-8")
    _, result_growth = compare(checker, root, build_tools, "growth at exact policy boundary",
                               installed, larger, (0, "pass", "file_checks_passed"), ["--policy", growth_policy])
    _, result_refused = compare(checker, root, build_tools, "growth above release budget",
                                installed, larger, (1, "refused", "apk_growth_exceeded"),
                                ["--max-apk-growth-bytes", str(growth - 1), "--show-sha256"])
    if result_growth.get("apk_growth_bytes") != growth or result_refused.get("apk_growth_bytes") != growth:
        raise RuntimeError("Growth check did not report the actual signed APK size difference.")
    print("PASS: APK growth at policy boundary and above the CLI limit")

    sums = root / "SHA256SUMS"
    candidate_digest = hashlib.sha256(newer.read_bytes()).hexdigest()
    sums.write_text(f"{'0' * 64}  another.apk\n{candidate_digest} *{newer.name}\n", encoding="utf-8")
    compare(checker, root, build_tools, "checksum file selects candidate basename", installed, newer,
            (0, "pass", "file_checks_passed"), ["--checksum-file", sums])
    sums.write_text(f"{'0' * 64}  {newer.name}\n", encoding="utf-8")
    result = run([*checker, "--inspect", newer, "--build-tools", build_tools,
                  "--checksum-file", sums, "--json"], root)
    report = json.loads(result.stdout)
    if (result.returncode, report.get("reason")) != (1, "checksum_mismatch"):
        raise RuntimeError(f"Expected checksum-file mismatch before inspection: {report}")
    print("PASS: trusted checksum file for comparison and single-file inspection")

    aggregate = root / "emitted.sha256"
    emitted = run([*checker, "--inspect", named_candidate, "--build-tools", build_tools,
                   "--emit-sha256sum", "--expected-version-code", "8"], root)
    digest = hashlib.sha256(named_candidate.read_bytes()).hexdigest()
    if (emitted.returncode, emitted.stdout, emitted.stderr) != (0, f"{digest} *{named_candidate.name}\n", ""):
        raise RuntimeError(f"Incorrect checksum output: {emitted}")
    aggregate.write_text(emitted.stdout, encoding="utf-8")
    roundtrip = run([*checker, "--inspect", named_candidate, "--build-tools", build_tools,
                     "--checksum-file", aggregate, "--json"], root)
    if (roundtrip.returncode, json.loads(roundtrip.stdout).get("reason")) != (0, "apk_inspected"):
        raise RuntimeError(f"Emitted checksum did not round-trip: {roundtrip}")
    for path, opts, code, message in (
        (root / "newer-unsigned.apk", [], 1, "REFUSED"),
        (root / "missing.apk", [], 2, "UNKNOWN"),
        (named_candidate, ["--expected-version-code", "9"], 1, "REFUSED"),
    ):
        rejected = run([*checker, "--inspect", path, "--build-tools", build_tools,
                        "--emit-sha256sum", *opts], root)
        if rejected.returncode != code or rejected.stdout or message not in rejected.stderr:
            raise RuntimeError(f"Unverified APK should not emit checksum output: {rejected}")
    print("PASS: verified checksum emission, round-trip, and silent stdout on failures")

    _, report = compare(checker, root, build_tools, "signed literal version name matches",
                        installed, newer, (0, "pass", "file_checks_passed"),
                        ["--expected-version-name", "1.4.0 RC 1", "--expected-version-code", "8"])
    if report.get("apk_version_name") != "1.4.0 RC 1":
        raise RuntimeError(f"Expected the exact candidate version name: {report}")
    compare(checker, root, build_tools, "correct version code but wrong version name",
            installed, newer, (1, "refused", "unexpected_version_name"),
            ["--expected-version-name", "1.4.0 rc 1", "--expected-version-code", "8"])
    result = run([*checker, "--inspect", installed, "--build-tools", build_tools,
                  "--expected-version-name", "1.4.0", "--json"], root)
    if (result.returncode, json.loads(result.stdout).get("reason")) != (2, "version_name_unknown"):
        raise RuntimeError("Reading an absent APK version name did not return unknown.")
    print("PASS: signed literal version name, exact mismatch, and missing name")

    allow_policy = root / "Allow policy.json"
    allow_policy.write_text('{"allowed_permissions":["android.permission.RECORD_AUDIO"]}', encoding="utf-8")
    _, report = compare(checker, root, build_tools, "unlisted permission already present in baseline",
                        root / "permissions-before.apk", root / "permissions-after.apk",
                        (1, "refused", "unlisted_permissions"), ["--policy", allow_policy])
    if report.get("unlisted_permissions") != ["android.permission.INTERNET"]:
        raise RuntimeError(f"Incorrect unlisted permissions: {report}")

    def inspect_allowlist(path, expected, options=()):
        result = run([*checker, "--inspect", path, "--build-tools", build_tools,
                      "--policy", allow_policy, "--json", *options], root)
        report = json.loads(result.stdout)
        if (result.returncode, report.get("reason")) != expected:
            raise RuntimeError(f"Permission allowlist returned an unexpected verdict: {report}")
        return report

    allow_policy.write_text('{"allowed_permissions":[]}', encoding="utf-8")
    inspect_allowlist(newer, (0, "apk_inspected"))
    report = inspect_allowlist(root / "permissions-after.apk", (1, "unlisted_permissions"))
    if report.get("unlisted_permissions") != ["android.permission.INTERNET", "android.permission.RECORD_AUDIO"]:
        raise RuntimeError(f"Empty allowlist did not require zero permissions: {report}")
    allow_policy.write_text(
        '{"allowed_permissions":["android.permission.INTERNET","android.permission.RECORD_AUDIO"]}',
        encoding="utf-8",
    )
    inspect_allowlist(root / "permissions-after.apk", (0, "apk_inspected"))
    inspect_allowlist(root / "permissions-after.apk", (1, "forbidden_permissions"),
                      ["--deny-permission", "android.permission.INTERNET"])
    print("PASS: exact permission allowlist, empty allowlist, and explicit deny precedence")
    compare(checker, root, build_tools, "higher minimum Android API is refused",
            installed, newer, (1, "refused", "minimum_sdk_increased"), ["--reject-min-sdk-increase"])
    compare(checker, root, build_tools, "unchanged minimum Android API passes",
            root / "permissions-before.apk", root / "permissions-after.apk",
            (0, "pass", "file_checks_passed"), ["--reject-min-sdk-increase"])
    print("PASS: minimum Android API release gate detects dropped platform support")
    lower_target = root / "lower-target-candidate.apk"
    compare(checker, root, build_tools, "target SDK may decrease without opt-in",
            installed, lower_target, (0, "pass", "file_checks_passed"), [])
    _, report = compare(checker, root, build_tools, "lower target SDK refused by release gate",
                        installed, lower_target, (1, "refused", "target_sdk_decreased"),
                        ["--reject-target-sdk-decrease"])
    if (report["installed"].get("target_sdk"), report["candidate"].get("target_sdk")) != (28, 27):
        raise RuntimeError(f"Incorrect reported target SDK regression: {report}")
    compare(checker, root, build_tools, "unchanged target SDK accepted by release gate",
            installed, newer, (0, "pass", "file_checks_passed"), ["--reject-target-sdk-decrease"])
    target_policy = root / "Target SDK policy.json"
    target_policy.write_text('{"reject_target_sdk_decrease":true}', encoding="utf-8")
    compare(checker, root, build_tools, "lower target SDK refused by reusable policy",
            installed, lower_target, (1, "refused", "target_sdk_decreased"), ["--policy", target_policy])
    print("PASS: baseline target SDK regression gate and reusable policy")

    compare(checker, root, build_tools, "existing x86 coverage lost",
            root / "native-baseline-x86.apk", root / "native-candidate.apk",
            (1, "refused", "native_abi_lost"), ["--reject-native-abi-loss"])
    compare(checker, root, build_tools, "introducing native ABI restrictions is refused",
            installed, root / "native-candidate.apk", (1, "refused", "native_abi_restricted"),
            ["--reject-native-abi-loss"])
    compare(checker, root, build_tools, "dropping native library requirements is allowed",
            root / "native-baseline-x86.apk", newer, (0, "pass", "file_checks_passed"),
            ["--reject-native-abi-loss"])
    print("PASS: the native ABI gate detects lost coverage and accepts portable candidates")
    for case in cases:
        compare(checker, root, build_tools, *case)
        print(f"PASS: {case[0]}")
    for name, apk, expected in (
        ("inspect signed APK", root / "installed.apk", (0, "pass", "apk_inspected")),
        ("inspect unsigned APK", root / "unsigned.apk", (1, "refused", "invalid_signature")),
        ("inspect signed split APK", root / "split.apk", (2, "unknown", "unsupported_split")),
        ("inspect valid APK with two signers", root / "multi-signer.apk", (2, "unknown", "unsupported_signers")),
    ):
        result = run([*checker, "--inspect", apk,
                      "--build-tools", build_tools, "--json"], root)
        report = json.loads(result.stdout)
        observed = result.returncode, report["status"], report["reason"]
        if observed != expected or report["installed"] is not None:
            raise RuntimeError(f"{name}: expected {expected}, got {observed}: {report}")
        candidate = report["candidate"]
        if result.returncode == 0 and (candidate["version_code"] != 7
                                       or candidate["certificate_sha256"] != fingerprint[1].lower()):
            raise RuntimeError(f"{name}: metadata did not match the fixture")
        if result.returncode != 0 and candidate is not None:
            raise RuntimeError(f"{name}: failed inspection included metadata")
        print(f"PASS: {name}")
    signed = root / "installed.apk"
    unsigned = root / "unsigned.apk"
    for name, apk, digest, expected in (
        ("inspect with matching checksum", signed, hashlib.sha256(signed.read_bytes()).hexdigest(),
         (0, "pass", "apk_inspected")),
        ("inspect with wrong checksum", signed, "0" * 64, (1, "refused", "checksum_mismatch")),
        ("inspect checksum does not bypass signature", unsigned, hashlib.sha256(unsigned.read_bytes()).hexdigest(),
         (1, "refused", "invalid_signature")),
    ):
        result = run([*checker, "--inspect", apk, "--expected-sha256", digest,
                      "--build-tools", build_tools, "--json"], root)
        report = json.loads(result.stdout)
        observed = result.returncode, report["status"], report["reason"]
        if observed != expected:
            raise RuntimeError(f"{name}: expected {expected}, got {observed}: {report}")
        print(f"PASS: {name}")
    for name, package, cert, version, expected in (
        ("inspect release metadata", "org.example.apkchecker", fingerprint[1], "7", (0, "apk_inspected")),
        ("inspect wrong package", "org.example.other", fingerprint[1], "7", (1, "unexpected_application_id")),
        ("inspect wrong signer", "org.example.apkchecker", "0" * 64, "7", (1, "unexpected_signer")),
        ("inspect wrong version", "org.example.apkchecker", fingerprint[1], "8", (1, "unexpected_version_code")),
    ):
        result = run([*checker, "--inspect", signed,
                      "--expected-package", package, "--expected-signer-sha256", cert,
                      "--expected-version-code", version, "--expected-sha256",
                      hashlib.sha256(signed.read_bytes()).hexdigest(),
                      "--build-tools", build_tools, "--json"], root)
        report = json.loads(result.stdout)
        if ((result.returncode, report["reason"]) != expected or report["installed"] is not None
                or report["candidate"]["version_code"] != 7):
            raise RuntimeError(f"{name}: unexpected inspection result: {report}")
        print(f"PASS: {name}")
    for case_name, observed_apk, args, expected_reason in (
        ("text comparison signer diagnostics", wrong_signer, [installed, wrong_signer], "comparison"),
        ("text inspection signer diagnostics", signed,
         ["--inspect", signed, "--expected-signer-sha256", "0" * 64], "single"),
    ):
        result = run([*checker, *args, "--build-tools", build_tools], root)
        observed_cert = run([*signer, "verify", "--print-certs", observed_apk], root)
        observed = re.search(r"Signer #1 certificate SHA-256 digest: ([a-fA-F0-9]{64})", observed_cert.stdout)
        if observed_cert.returncode or observed is None:
            raise RuntimeError(f"{case_name}: could not read the fixture certificate")
        report = result.stdout.splitlines()
        expected_lines = (
            [f"Installed-build certificate SHA-256: {fingerprint[1].lower()}",
             f"Candidate certificate SHA-256: {observed[1].lower()}"] if expected_reason == "comparison"
            else ["Inspected: org.example.apkchecker (version code 7)",
                  f"Signing certificate SHA-256: {observed[1].lower()}"]
        )
        if (result.returncode != 1 or not report or not report[0].startswith("REFUSED:")
                or not all(line in report for line in expected_lines)
                or str(root) in result.stdout):
            raise RuntimeError(f"{case_name}: unexpected text result: {report}")
        print(f"PASS: {case_name}")
    for name, apk, options, expected in (
        ("inspect matching Android API and ABI", root / "native-candidate.apk",
         ["--device-api", "24", "--device-abi", "arm64-v8a"], (0, "apk_inspected")),
        ("inspect target SDK above policy floor", newer,
         ["--minimum-target-sdk", "27"], (0, "apk_inspected")),
        ("inspect target SDK below policy floor", newer,
         ["--minimum-target-sdk", "29"], (1, "target_sdk_too_low")),
        ("inspect refuses test-only app under release policy", root / "test-only-candidate.apk",
         ["--reject-test-only"], (1, "test_only_apk")),
        ("inspect refuses debuggable app under release policy", root / "debuggable-candidate.apk",
         ["--reject-debuggable"], (1, "debuggable_apk")),
        ("inspect rejects v1-only signature under policy", root / "v1-only-candidate.apk",
         ["--require-modern-signature"], (1, "modern_signature_required")),
        ("inspect API below minimum", newer, ["--device-api", "27"], (1, "device_api_too_low")),
        ("inspect incompatible ABI", root / "native-candidate.apk",
         ["--device-abi", "x86_64"], (1, "device_abi_mismatch")),
        ("inspect with no packaged ABI requirement", newer,
         ["--device-abi", "x86_64"], (0, "apk_inspected")),
    ):
        result = run([*checker, "--inspect", apk, "--build-tools",
                      build_tools, "--json", *options], root)
        report = json.loads(result.stdout)
        if ((result.returncode, report["reason"]) != expected or report["installed"] is not None
                or report["candidate"]["version_code"] != 8):
            raise RuntimeError(f"{name}: unexpected inspection result: {report}")
        print(f"PASS: {name}")
    for name, apk, options, expected in (
        ("report verified APK digest", newer, [], (0, "apk_inspected")),
        ("no digest reported for unsigned APK", root / "unsigned.apk", [], (1, "invalid_signature")),
        ("wrong expected digest remains a refusal", newer, ["--expected-sha256", "0" * 64], (1, "checksum_mismatch")),
    ):
        result = run([*checker, "--inspect", apk, "--build-tools", build_tools,
                      "--show-sha256", "--json", *options], root)
        report = json.loads(result.stdout)
        if (result.returncode, report.get("reason")) != expected:
            raise RuntimeError(f"{name}: unexpected verdict: {report}")
        if expected[0] == 0:
            if report.get("apk_sha256") != hashlib.sha256(apk.read_bytes()).hexdigest():
                raise RuntimeError(f"{name}: incorrect file checksum")
        elif "apk_sha256" in report:
            raise RuntimeError(f"{name}: a refusal must not report a checksum")
        print(f"PASS: {name}")
    for name, baseline, candidate, options, expected in (
        ("report both verified file checksums", installed, newer, [], (0, "file_checks_passed")),
        ("report both after enforcing trusted checksums", installed, newer,
         ["--expected-sha256", hashlib.sha256(newer.read_bytes()).hexdigest(),
          "--expected-installed-sha256", hashlib.sha256(installed.read_bytes()).hexdigest()],
         (0, "file_checks_passed")),
        ("no file checksums for a wrong-signer pair", installed, wrong_signer,
         [], (1, "signer_mismatch")),
        ("no file checksums for a missing baseline", root / "missing.apk", newer,
         [], (2, "checksum_unavailable")),
    ):
        result = run([*checker, baseline, candidate, "--build-tools", build_tools,
                      "--show-sha256", "--json", *options], root)
        report = json.loads(result.stdout)
        if (result.returncode, report.get("reason")) != expected or "apk_sha256" in report:
            raise RuntimeError(f"{name}: unexpected comparison: {report}")
        for field, apk in (("installed_apk_sha256", baseline), ("candidate_apk_sha256", candidate)):
            if expected[0] == 0 and report.get(field) != hashlib.sha256(apk.read_bytes()).hexdigest():
                raise RuntimeError(f"{name}: incorrect {field}")
            if expected[0] != 0 and field in report:
                raise RuntimeError(f"{name}: a failed comparison must not report {field}")
        print(f"PASS: {name}")
    if fingerprints(root) != before:
        raise RuntimeError("The checker changed the generated APK files.")
    print(f"All {len(cases) + 28} CLI cases passed; APK files unchanged.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-tools", type=Path, required=True, help="SDK build-tools version directory")
    parser.add_argument("--android-jar", type=Path, required=True, help="android.jar from SDK platform API 28 or later")
    parser.add_argument("--demo", action="store_true",
                        help="show just the same-signer and different-signer update cases")
    parser.add_argument("--checker-command", type=Path,
                        help="path to the installed apk-update-check executable; defaults to the source script")
    args = parser.parse_args()
    checker = [args.checker_command.resolve()] if args.checker_command else [sys.executable, "-B", CHECKER]
    try:
        with tempfile.TemporaryDirectory(prefix="apk checker fixtures ") as work:
            exercise(Path(work), args.build_tools.resolve(), args.android_jar.resolve(),
                     checker=checker, demo=args.demo)
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"Integration check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
