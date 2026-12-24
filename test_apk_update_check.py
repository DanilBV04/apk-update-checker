import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
from argparse import ArgumentTypeError
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile
from unittest.mock import call, patch

import apk_update_check as check


class CheckerTests(unittest.TestCase):
    current = check.Apk("org.example.app", 7, "a" * 64)
    same_signer = check.Apk("org.example.app", 8, "a" * 64)

    def test_version_reports_build_without_android_tools(self):
        with patch.object(check, "sdk_commands") as sdk, contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as caught:
                check.main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertEqual(output.getvalue().strip(), check.VERSION)
        sdk.assert_not_called()

    def test_package_and_version(self):
        self.assertEqual(check.parse_badging("package: name='org.example.app' versionCode='7' versionName='1'"),
                         ("org.example.app", 7))

    def test_malformed_metadata(self):
        for value in ("", "package: name='bad' versionCode='7'", "package: name='org.example.app' versionCode='0'"):
            with self.subTest(value=value), self.assertRaises(check.InspectionError):
                check.parse_badging(value)

    def test_split_and_extended_version_refused(self):
        for line in ('A: split="feature"', "E: uses-split (line=2)",
                     "A: android:isSplitRequired(0x01010591)=(type 0x12)0xffffffff",
                     "A: android:versionCodeMajor(0x01010576)=(type 0x10)0x1"):
            with self.subTest(line=line), self.assertRaises(check.InspectionError):
                check.check_manifest_tree("E: manifest (line=1)\n  " + line)
        check.check_manifest_tree("E: manifest (line=1)\n  A: android:versionCodeMajor=(type 0x10)0x0")

    def test_individual_split_has_specific_diagnostic(self):
        with self.assertRaises(check.UnsupportedSplit):
            check.check_manifest_tree('E: manifest (line=1)\n  A: split="config.en"')

    def test_min_sdk_metadata_uses_default_and_rejects_preview_names(self):
        self.assertEqual(check.parse_min_sdk("package: ..."), 1)
        self.assertEqual(check.parse_min_sdk("sdkVersion:'28'"), 28)
        self.assertIsNone(check.parse_min_sdk("sdkVersion:'Preview'"))
        self.assertIsNone(check.parse_min_sdk("sdkVersion:'26'\nsdkVersion:'28'"))

    def test_min_sdk_missing_badging_does_not_override_manifest_declaration(self):
        root = "  E: manifest (line=1)\n    E: uses-sdk (line=2)\n"
        attr = "      A: android:minSdkVersion(0x0101020c)="
        manifest = root + attr + "(type 0x10)0x1c\n"
        cases = (
            ("", "", 1),
            ("", root, 1),
            ("", manifest, None),
            ("", root + attr + "@0x7f010000", None),
            ("", root + attr + '"Preview"', None),
            ("sdkVersion:'28'", manifest, 28),
            (" sdkVersion:'28'", manifest, None),
            ("sdkVersion:'28'\n sdkVersion:'29'", manifest, None),
            ("sdkVersion:'Preview'", manifest, None),
            ("sdkVersion:'0'", manifest, None),
            ("", root + "      A: android:targetSdkVersion=(type 0x10)0x23", 1),
            ("", root + "      A: android:minSdkVersionExtra=0", 1),
        )
        for badging, tree, expected in cases:
            with self.subTest(badging=badging, manifest=tree):
                self.assertEqual(check.parse_min_sdk(badging, tree), expected)

    def test_device_api_requires_evidence_for_declared_minimum(self):
        root = "  E: manifest (line=1)\n    E: uses-sdk (line=2)\n"
        attr = "      A: android:minSdkVersion(0x0101020c)=(type 0x10)0x1c\n"
        badging = "package: name='org.example.app' versionCode='8'\n"
        signer = "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            with ZipFile(apk, "w"):
                pass
            for tree, metadata, expected in (
                (root + attr, badging, (2, "minimum_sdk_unknown")),
                (root + attr, badging + "sdkVersion:'28'\n", (1, "device_api_too_low")),
                (root, badging, (0, "apk_inspected")),
            ):
                with self.subTest(tree=tree, metadata=metadata):
                    responses = [subprocess.CompletedProcess([], 0, item) for item in
                                 (tree, metadata, signer)]
                    with patch.object(check, "sdk_commands", return_value=(["aapt"], ["apksigner"])), \
                         patch.object(check.subprocess, "run", side_effect=responses), \
                         contextlib.redirect_stdout(io.StringIO()) as stdout:
                        rc = check.main(["--inspect", str(apk), "--device-api", "24", "--json"])
                    report = json.loads(stdout.getvalue())
                    self.assertEqual((rc, report["reason"]), expected)

    def test_target_sdk_parser_and_required_floor(self):
        self.assertEqual(check.parse_target_sdk("targetSdkVersion:'28'"), 28)
        for badging in ("", "targetSdkVersion:'Preview'", "targetSdkVersion:'0'",
                        "targetSdkVersion:'26'\ntargetSdkVersion:'28'",
                        "targetSdkVersion:'28'\n targetSdkVersion:'26'", " targetSdkVersion:'28'"):
            with self.subTest(badging=badging):
                self.assertIsNone(check.parse_target_sdk(badging))
        for target, expected in ((28, (0, "file_checks_passed")),
                                 (27, (1, "target_sdk_too_low")),
                                 (None, (2, "target_sdk_unknown"))):
            apk = check.Apk("org.example.app", 8, "a" * 64, 24, (), target)
            with self.subTest(target=target), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, apk]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--minimum-target-sdk", "28", "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)
            self.assertEqual(report["candidate"]["target_sdk"], target)

    def test_target_sdk_regression_policy(self):
        for before, after, expected in (
            (35, 28, (1, "target_sdk_decreased")),
            (35, 35, (0, "file_checks_passed")),
            (35, 36, (0, "file_checks_passed")),
            (None, 35, (2, "target_sdk_unknown")),
            (35, None, (2, "target_sdk_unknown")),
        ):
            old = check.Apk("org.example.app", 7, "a" * 64, target_sdk=before)
            new = check.Apk("org.example.app", 8, "a" * 64, target_sdk=after)
            with self.subTest(before=before, after=after), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[old, new]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--reject-target-sdk-decrease", "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)
            self.assertEqual(report["installed"]["target_sdk"], before)
            self.assertEqual(report["candidate"]["target_sdk"], after)

    def test_target_sdk_regression_preserves_existing_checks(self):
        old = check.Apk("org.example.app", 7, "a" * 64, target_sdk=35)
        new = check.Apk("org.example.app", 8, "a" * 64, target_sdk=28)
        for candidate, flags, reason in (
            (new, [], "file_checks_passed"),
            (new, ["--reject-target-sdk-decrease", "--minimum-target-sdk", "30"], "target_sdk_too_low"),
            (check.replace(new, certificate_sha256="b" * 64), ["--reject-target-sdk-decrease"], "signer_mismatch"),
        ):
            with self.subTest(reason=reason), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[old, candidate]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                check.main(["old.apk", "new.apk", *flags, "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual(report["reason"], reason)
            if not flags:
                self.assertNotIn("target_sdk", report["candidate"])

    def test_target_sdk_regression_requires_pair(self):
        for args in (["--inspect", "one.apk"], ["--check-setup"]):
            with self.subTest(args=args), patch.object(check, "sdk_commands") as sdk, \
                 contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as caught:
                check.main([*args, "--reject-target-sdk-decrease"])
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("requires two APKs", error.getvalue())
            sdk.assert_not_called()

    def test_native_abi_coverage_policy(self):
        for before, after, expected in (
            (("arm64-v8a", "x86_64"), ("arm64-v8a",), (1, "native_abi_lost")),
            (("arm64-v8a",), ("arm64-v8a", "x86_64"), (0, "file_checks_passed")),
            ((), ("arm64-v8a",), (1, "native_abi_restricted")),
            (("arm64-v8a",), (), (0, "file_checks_passed")),
            ((), (), (0, "file_checks_passed")),
            (None, (), (2, "native_abis_unknown")),
        ):
            old = check.Apk("org.example.app", 7, "a" * 64, native_abis=before)
            new = check.Apk("org.example.app", 8, "a" * 64, native_abis=after)
            with self.subTest(before=before, after=after), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[old, new]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--reject-native-abi-loss", "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)

    def test_minimum_sdk_regression_policy(self):
        for before, after, expected in (
            (24, 28, (1, "minimum_sdk_increased")),
            (24, 24, (0, "file_checks_passed")),
            (24, 23, (0, "file_checks_passed")),
            (None, 28, (2, "minimum_sdk_unknown")),
            (24, None, (2, "minimum_sdk_unknown")),
        ):
            old = check.Apk("org.example.app", 7, "a" * 64, min_sdk=before)
            new = check.Apk("org.example.app", 8, "a" * 64, min_sdk=after)
            with self.subTest(before=before, after=after), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[old, new]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--reject-min-sdk-increase", "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)

    def test_permission_gate_requires_evidence_and_respects_exact_exceptions(self):
        old = check.Apk("org.example.app", 7, "a" * 64, declared_permissions=("android.permission.CAMERA",))
        new = check.Apk("org.example.app", 8, "a" * 64, declared_permissions=("android.permission.RECORD_AUDIO",))
        cases = [
            (new, [], (1, "unexpected_added_permissions")),
            (new, ["--allow-added-permission", "android.permission.CAMERA"], (1, "unexpected_added_permissions")),
            (new, ["--allow-added-permission", "android.permission.RECORD_AUDIO"], (0, "file_checks_passed")),
            (check.Apk("org.example.app", 8, "a" * 64), [], (2, "permissions_unknown")),
        ]
        for candidate, flags, expected in cases:
            with self.subTest(candidate=candidate, flags=flags), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[old, candidate]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--reject-added-permissions", *flags, "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)
            if rc == 1:
                self.assertEqual(report["unapproved_permissions"], ["android.permission.RECORD_AUDIO"])

    def test_permission_exceptions_cannot_be_used_without_gate(self):
        with patch.object(check, "sdk_commands") as sdk, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                check.main(["old.apk", "new.apk", "--allow-added-permission", "android.permission.CAMERA"])
        self.assertEqual(caught.exception.code, 2)
        sdk.assert_not_called()

    def test_declared_permissions_ignore_other_manifest_elements(self):
        manifest = (
            '  E: manifest (line=1)\n'
            '    E: permission (line=2)\n'
            '      A: android:name="org.example.custom"\n'
            '    E: uses-permission (line=3)\n'
            '      A: android:name(0x01010003)="android.permission.CAMERA"\n'
            '    E: uses-permission-sdk-23 (line=4)\n'
            '      A: android:name="android.permission.CAMERA"\n'
            '    E: application (line=5)\n'
        )
        self.assertEqual(check.parse_declared_permissions(manifest), ("android.permission.CAMERA",))
        self.assertIsNone(check.parse_declared_permissions(manifest + "    E: uses-permission (line=6)\n"))

    def test_permission_inventory_rejects_ambiguous_manifest_output(self):
        root = '  E: manifest (line=1)\n'
        tag = '    E: uses-permission (line=2)\n'
        name = '      A: android:name(0x01010003)="android.permission.CAMERA"\n'
        app = '    E: application (line=3)\n'
        cam = ("android.permission.CAMERA",)
        cases = (
            (root + app, ()),
            (root + tag + name + app, cam),
            (root + tag + name.rstrip() + ' (Raw: "android.permission.CAMERA")\n' + app, cam),
            (root + tag.replace("uses-permission", "uses-permission-sdk-23") + name, cam),
            (root + tag.replace("uses-permission", "uses-permission-sdk-m") + name, cam),
            (root + tag + name + tag + name, cam),
            (root + tag.replace("uses-permission", "permission") + name + app, ()),
            (root + app + '      E: meta-data (line=4)\n'
             '        A: android:name="android.permission.CAMERA"\n', ()),
            (root + " " + tag + name + app, None),
            (root + "\t" + tag.lstrip() + name + app, None),
            (root + tag.replace("uses-permission", "uses-permission-sdk-99") + name, None),
            (root + tag + app, None),
            (root + tag + "      A: android:name(0x01010003)=@0x7f010001\n", None),
            (root + tag + name + "      A: android:name(0x01010003)=@0x7f010001\n", None),
            (root + tag + name + " " + name, None),
            (root + tag + name.rstrip() + ' (Raw: "android.permission.RECORD_AUDIO")\n', None),
            (root + tag + name + root, None),
            (tag + name, None),
            (root + app + "  " + tag + "  " + name, None),
            (root + tag + name.replace("CAMERA", "RECORD_AUDIO") + tag + name,
             ("android.permission.CAMERA", "android.permission.RECORD_AUDIO")),
        )
        for manifest, expected in cases:
            with self.subTest(manifest=manifest):
                self.assertEqual(check.parse_declared_permissions(manifest), expected)

    def test_permission_policy_refuses_unrecognized_permission_structure(self):
        manifest = ("  E: manifest (line=1)\n"
                    "     E: uses-permission (line=2)\n"
                    '       A: android:name="android.permission.CAMERA"\n'
                    "    E: application (line=3)\n")
        badging = "package: name='org.example.app' versionCode='8'\n"
        signer = "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            with ZipFile(apk, "w"):
                pass
            responses = [subprocess.CompletedProcess([], 0, item) for item in
                         (manifest, badging, signer)]
            with patch.object(check, "sdk_commands", return_value=(["aapt"], ["apksigner"])), \
                 patch.object(check.subprocess, "run", side_effect=responses), \
                 contextlib.redirect_stdout(io.StringIO()) as stdout:
                rc = check.main(["--inspect", str(apk), "--deny-permission",
                                 "android.permission.CAMERA", "--json"])
            report = json.loads(stdout.getvalue())
            self.assertEqual((rc, report["reason"]), (2, "permissions_unknown"))

    def test_test_only_manifest_reads_application_flag(self):
        manifest = "  E: manifest (line=1)\n    E: application (line=2)\n"
        attr = "      A: android:testOnly(0x01010272)="
        for suffix, expected in (("", False), (attr + "(type 0x12)0x0", False),
                                 (attr + "(type 0x12)0xffffffff", True),
                                 (attr + "@0x7f010000", None),
                                 ("      E: meta-data (line=3)\n  " + attr + "(type 0x12)0xffffffff", False)):
            with self.subTest(suffix=suffix):
                self.assertIs(check.parse_test_only(manifest + suffix), expected)
        self.assertIsNone(check.parse_test_only("  E: manifest (line=1)"))

    def test_application_flags_do_not_default_false_on_malformed_structure(self):
        root = "  E: manifest (line=1)\n    E: application (line=2)\n"
        for name in ("debuggable", "testOnly"):
            attr = f"      A: android:{name}="
            enabled = attr + "(type 0x12)0xffffffff\n"
            disabled = attr + "(type 0x12)0x0\n"
            for suffix, expected in (
                ("", False),
                (enabled, True),
                (disabled, False),
                (attr + "@0x7f010000\n", None),
                (disabled + disabled, None),
                ("\n" + enabled, True),
                ("   " + enabled.lstrip(), None),
                ("unexpected output\n" + enabled, None),
                ("      E: meta-data (line=3)\n" + enabled, None),
                ("      E: meta-data (line=3)\n  " + enabled, False),
                ("    E: uses-permission (line=3)\n" + enabled, False),
                ("      E: activity (line=3)\n        E: intent-filter (line=4)\n"
                 "          E: action (line=5)\n            A: android:name=\"x\"\n", False),
                ('      A: android:label="Demo"\n' + enabled, True),
            ):
                with self.subTest(name=name, suffix=suffix):
                    self.assertIs(check.parse_application_boolean(root + suffix, name), expected)

    def test_test_only_policy_preserves_default_schema_and_refuses_unknown(self):
        for state, flag, expected in (
            (True, [], (0, "file_checks_passed")),
            (True, ["--reject-test-only"], (1, "test_only_apk")),
            (False, ["--reject-test-only"], (0, "file_checks_passed")),
            (None, ["--reject-test-only"], (2, "test_only_unknown")),
        ):
            apk = check.Apk("org.example.app", 8, "a" * 64, test_only=state)
            with self.subTest(state=state, flag=flag), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, apk]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", *flag, "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)
            if flag:
                self.assertIs(report["candidate"]["test_only"], state)
            else:
                self.assertNotIn("test_only", report["candidate"])

    def test_debuggable_policy_is_opt_in(self):
        apk = check.Apk("org.example.app", 8, "a" * 64, debuggable=True)
        for flag, expected in (([], (0, "file_checks_passed")),
                               (["--reject-debuggable"], (1, "debuggable_apk"))):
            with self.subTest(flag=flag), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, apk]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", *flag, "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), expected)
            self.assertEqual("debuggable" in report["candidate"], bool(flag))

    def test_debuggable_policy_reads_xmltree_even_without_badging_marker(self):
        root = "  E: manifest (line=1)\n    E: application (line=2)\n"
        flag = "      A: android:debuggable(0x0101000f)="
        badging = "package: name='org.example.app' versionCode='8'\n"
        signer = "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + "a" * 64
        cases = (
            ("", False, 0, "apk_inspected", ""),
            (flag + "(type 0x12)0x0\n", False, 0, "apk_inspected", ""),
            (flag + "(type 0x12)0xffffffff\n", True, 1, "debuggable_apk", ""),
            (flag + "@0x7f010000\n", None, 2, "debuggable_unknown", ""),
            ("unexpected output\n" + flag + "(type 0x12)0xffffffff\n", None, 2, "debuggable_unknown", ""),
            ("\n" + flag + "(type 0x12)0xffffffff\n", True, 1, "debuggable_apk", ""),
            (flag + "(type 0x12)0x0\n" + flag + "(type 0x12)0x0\n", None, 2, "debuggable_unknown", ""),
            ("", True, 1, "debuggable_apk", "application-debuggable\n"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            with ZipFile(apk, "w"):
                pass
            for attrs, value, expected_exit, reason, extra_badging in cases:
                with self.subTest(attrs=attrs, badging=extra_badging):
                    responses = [subprocess.CompletedProcess([], 0, item) for item in
                                 (root + attrs, badging + extra_badging, signer)]
                    with patch.object(check, "sdk_commands", return_value=(["aapt"], ["apksigner"])), \
                         patch.object(check.subprocess, "run", side_effect=responses), \
                         contextlib.redirect_stdout(io.StringIO()) as stdout:
                        rc = check.main(["--inspect", str(apk), "--reject-debuggable", "--json"])
                    report = json.loads(stdout.getvalue())
                    self.assertEqual((rc, report["reason"], report["candidate"]["debuggable"]),
                                     (expected_exit, reason, value))

    def test_reported_signature_schemes_and_required_policy(self):
        v2 = "Verified using v2 scheme (APK Signature Scheme v2): true"
        v31 = "Verified using v3.1 scheme (APK Signature Scheme v3.1): true"
        self.assertEqual(check.parse_signature_schemes(v2 + "\n" + v31), ("v2", "v3.1"))
        self.assertIsNone(check.parse_signature_schemes(v2 + "\n" + v2))
        self.assertIsNone(check.parse_signature_schemes("No signing scheme information"))
        for schemes, expected in ((("v2",), (0, "file_checks_passed")),
                                  (("v1",), (1, "modern_signature_required")),
                                  (None, (2, "signature_scheme_unknown"))):
            apk = check.Apk("org.example.app", 8, "a" * 64, signature_schemes=schemes)
            with self.subTest(schemes=schemes), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, apk]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--require-modern-signature", "--json"])
            self.assertEqual((rc, json.loads(output.getvalue())["reason"]), expected)

    def test_malformed_known_scheme_evidence_is_unknown(self):
        v1 = "Verified using v1 scheme (JAR signing): true"
        v2 = "Verified using v2 scheme (APK Signature Scheme v2): true"
        v3 = "Verified using v3 scheme (APK Signature Scheme v3): false"
        for malformed in (v2 + " trailing text", v2.replace("true", "false trailing text"),
                          v3.replace("false", "unknown"), "Verified using v2 scheme", v2.replace("using v2", "using  v2"),
                          "Verified using v3.1 scheme (APK Signature Scheme v3.1): ?"):
            with self.subTest(malformed=malformed):
                self.assertIsNone(check.parse_signature_schemes(v2 + "\n" + malformed))
        self.assertEqual(check.parse_signature_schemes(v1 + "\n" + v2 + "\n" + v3 +
                         "\nVerified using v4 scheme (APK Signature Scheme v4): false"), ("v1", "v2"))
        self.assertEqual(check.parse_signature_schemes(v1 + "\n" + v2.replace("true", "false")), ("v1",))

    def test_modern_signature_policy_cannot_pass_conflicting_verifier_output(self):
        manifest = "E: manifest (line=1)\n"
        badging = "package: name='org.example.app' versionCode='8'\n"
        signer = "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + "a" * 64
        v2 = "Verified using v2 scheme (APK Signature Scheme v2): true"
        conflict = "Verified using v2 scheme (APK Signature Scheme v2): false trailing text"
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            with ZipFile(apk, "w"):
                pass
            for report, flags, expected in (
                (signer + "\n" + v2, ["--require-modern-signature"], (0, "apk_inspected")),
                (signer + "\n" + v2 + "\n" + conflict, ["--require-modern-signature"], (2, "signature_scheme_unknown")),
                (signer + "\n" + v2 + "\n" + conflict, [], (0, "apk_inspected")),
            ):
                with self.subTest(expected=expected, flags=flags):
                    responses = [subprocess.CompletedProcess([], 0, item) for item in
                                 (manifest, badging, report)]
                    with patch.object(check, "sdk_commands", return_value=(["aapt"], ["apksigner"])), \
                         patch.object(check.subprocess, "run", side_effect=responses), \
                         contextlib.redirect_stdout(io.StringIO()) as output:
                        rc = check.main(["--inspect", str(apk), *flags, "--json"])
                    result = json.loads(output.getvalue())
                    self.assertEqual((rc, result["reason"]), expected)
                    if expected[0] == 2:
                        self.assertIsNone(result["candidate"]["signature_schemes"])

    def test_native_abi_check_uses_standard_library_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "native-fixture.apk"
            with ZipFile(apk, "w") as archive:
                for name in ("lib/arm64-v8a/libone.so", "lib/x86_64/libtwo.so",
                             "lib/arm64-v8a/libthree.so", "assets/lib/x86/libunused.so",
                             "lib/x86/README.txt"):
                    archive.writestr(name, "fixture")
            self.assertEqual(check.read_native_abis(apk), ("arm64-v8a", "x86_64"))

    def test_native_abi_inventory_uses_original_zip_member_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "native-fixture.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("lib/arm64-v8a/libother.so", "fixture")
                archive.writestr("lib/x86_64/libreal.so", "fixture")
            # Modify bytes after zipfile writes them so Windows does not
            # normalize separators while constructing the test archive.
            apk.write_bytes(apk.read_bytes().replace(b"lib/arm64-v8a/libother.so",
                                                      b"lib\\arm64-v8a\\libother.so"))
            self.assertEqual(check.read_native_abis(apk), ("x86_64",))

    def test_malformed_archive_member_names_return_cli_unknown(self):
        manifest = "E: manifest (line=1)\n"
        badging = "package: name='org.example.app' versionCode='8'\n"
        signer = "Number of signers: 1\nSigner #1 certificate SHA-256 digest: " + "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            with ZipFile(apk, "w") as archive:
                archive.writestr("lib/arm64-v8a/libx.soXjunk", "fixture")
            original = apk.read_bytes()
            nul_name = original.replace(b"lib/arm64-v8a/libx.soXjunk",
                                        b"lib/arm64-v8a/libx.so\x00junk")
            bad_utf8 = bytearray(original)
            # Flag the member UTF-8 then replace its first filename byte
            # with an illegal UTF-8 leading byte in local and central headers.
            for signature, flag_offset, name_offset in ((b"PK\x03\x04", 6, 30),
                                                         (b"PK\x01\x02", 8, 46)):
                offset = bad_utf8.index(signature)
                bad_utf8[offset + flag_offset + 1] |= 8
                bad_utf8[offset + name_offset] = 255
            for damaged in (nul_name, bytes(bad_utf8)):
                apk.write_bytes(damaged)
                responses = [subprocess.CompletedProcess([], 0, item) for item in
                             (manifest, badging, signer)]
                with patch.object(check, "sdk_commands", return_value=(["aapt"], ["apksigner"])), \
                     patch.object(check.subprocess, "run", side_effect=responses), \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    rc = check.main(["--inspect", str(apk), "--device-abi", "arm64-v8a", "--json"])
                report = json.loads(output.getvalue())
                self.assertEqual((rc, report["status"], report["reason"]),
                                 (2, "unknown", "cannot_inspect"))
                self.assertIsNone(report["candidate"])
                self.assertNotIn(str(apk), report["message"])

    def test_device_abis_accept_any_declared_match_or_no_standard_libraries(self):
        for libraries, expected in (
                (("arm64-v8a",), (0, "file_checks_passed")),
                (("x86_64",), (1, "device_abi_mismatch")),
                ((), (0, "file_checks_passed"))):
            apk = check.Apk("org.example.app", 8, "a" * 64, 28, libraries)
            with self.subTest(libraries=libraries), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, apk]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--device-abi", "armeabi-v7a",
                                 "--device-abi", "arm64-v8a", "--json"])
            self.assertEqual((rc, json.loads(output.getvalue())["reason"]), expected)

    def test_expected_version_code_keeps_the_newer_version_requirement(self):
        for after, version, expected in (
                (self.same_signer, "8", (0, "file_checks_passed")),
                (self.same_signer, "9", (1, "unexpected_version_code")),
                (self.current, "7", (1, "not_newer"))):
            with self.subTest(version=version), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, after]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--expected-version-code", version, "--json"])
            self.assertEqual((rc, json.loads(output.getvalue())["reason"]), expected)
        for value in ("0", "-1", "2147483648", "8.0", "v8"):
            with self.subTest(value=value), self.assertRaises(ArgumentTypeError):
                check.standard_version_code(value)

    def test_expected_installed_version_code_keeps_the_newer_version_requirement(self):
        for after, version, expected in (
                (self.same_signer, "7", (0, "file_checks_passed")),
                (self.same_signer, "6", (1, "unexpected_installed_version_code")),
                (self.current, "6", (1, "not_newer"))):
            with self.subTest(version=version, expected=expected), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, after]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--expected-installed-version-code", version, "--json"])
            self.assertEqual((rc, json.loads(output.getvalue())["reason"]), expected)
        for mode in (["--inspect", "old.apk"], ["--check-setup"]):
            with self.subTest(mode=mode), contextlib.redirect_stderr(io.StringIO()) as error, \
                 self.assertRaises(SystemExit) as caught:
                check.main([*mode, "--expected-installed-version-code", "7"])
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("only for comparing two APKs", error.getvalue())

    def test_device_api_check_preserves_nonpassing_comparisons(self):
        newer = check.Apk("org.example.app", 8, "a" * 64, 28)
        wrong_signer = check.Apk("org.example.app", 8, "b" * 64, 28)
        for candidate, api, expected in (
            (newer, 27, (1, "device_api_too_low")),
            (newer, 28, (0, "file_checks_passed")),
            (wrong_signer, 27, (1, "signer_mismatch")),
            (self.same_signer, 28, (2, "minimum_sdk_unknown")),
        ):
            with self.subTest(api=api, expected=expected), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, candidate]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--device-api", str(api), "--json"])
            self.assertEqual((rc, json.loads(output.getvalue())["reason"]), expected)

    def test_signer_shape_and_count(self):
        line = "Signer #1 certificate SHA-256 digest: " + "A" * 64
        second = "Signer #2 certificate SHA-256 digest: " + "B" * 64
        single = "Number of signers: 1\n" + line
        self.assertEqual(check.parse_signer(single), "a" * 64)
        with self.assertRaises(check.UnsupportedSigners):
            check.parse_signer("Number of signers: 2\n" + line + "\n" + second)
        for bad in ("", line, "Number of signers: 2\n" + line,
                    "Number of signers: 0\n" + line,
                    "Number of signers: ?\n" + line,
                    single + "\nNumber of signers: 1",
                    single + "\nNumber of signers: 2",
                    single + "\n  " + second,
                    single.replace("#1", "#2"), single[:-1] + "Z",
                    "Number of signers: 2\n" + line + "\n" + line):
            with self.subTest(bad=bad), self.assertRaises(check.InspectionError) as caught:
                check.parse_signer(bad)
            self.assertNotIsInstance(caught.exception, check.UnsupportedSigners)

    def test_incomplete_signer_evidence_stops_inspection(self):
        manifest = "E: manifest (line=1)\n"
        badging = "package: name='org.example.app' versionCode='8'\n"
        line = "Signer #1 certificate SHA-256 digest: " + "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "candidate.apk"
            with ZipFile(apk, "w"):
                pass
            for signer, expected in (
                ("Number of signers: 1\n" + line, (0, "apk_inspected")),
                ("Number of signers: 2\n" + line, (2, "cannot_inspect")),
                (line, (2, "cannot_inspect")),
            ):
                with self.subTest(signer=signer):
                    responses = [subprocess.CompletedProcess([], 0, item) for item in
                                 (manifest, badging, signer)]
                    with patch.object(check, "sdk_commands", return_value=(["aapt"], ["apksigner"])), \
                         patch.object(check.subprocess, "run", side_effect=responses), \
                         contextlib.redirect_stdout(io.StringIO()) as stdout:
                        rc = check.main(["--inspect", str(apk), "--json"])
                    report = json.loads(stdout.getvalue())
                    self.assertEqual((rc, report["reason"]), expected)
                    if rc != 0:
                        self.assertIsNone(report["candidate"])

    def test_compare_refuses_wrong_package_signer_and_downgrade(self):
        for apk, reason in [(check.Apk("org.example.other", 8, "a" * 64), "package_mismatch"),
                            (check.Apk("org.example.app", 8, "b" * 64), "signer_mismatch"),
                            (check.Apk("org.example.app", 6, "a" * 64), "not_newer"),
                            (self.current, "not_newer")]:
            with self.subTest(reason=reason):
                self.assertEqual(check.compare(self.current, apk).reason, reason)
        self.assertEqual(check.compare(self.current, self.same_signer).status, "pass")

    def test_portable_path_stages_identical_bytes_and_removes_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "Café example.APK"
            source.write_bytes(b"fixture")
            copies = []

            def verify_copy(path, commands, timeout, *, cwd):
                self.assertEqual(path.name, "input.apk")
                self.assertEqual(cwd, path.parent)
                self.assertEqual(path.read_bytes(), source.read_bytes())
                self.assertEqual(timeout, 60)
                copies.append(path)
                return self.current

            with patch.object(check, "needs_portable_apk_path", return_value=True), \
                 patch.object(check, "inspect_with_tools", side_effect=verify_copy):
                self.assertEqual(check.inspect(source, (["aapt"], ["signer"])),
                                 check.replace(self.current, size_bytes=source.stat().st_size))

            self.assertEqual(source.read_bytes(), b"fixture")
            self.assertEqual(len(copies), 1)
            self.assertFalse(copies[0].exists())

    def test_tool_timeout_override_reaches_both_cli_modes(self):
        for arguments in (["--inspect", "fixture.apk"], ["fixture.apk", "candidate.apk"]):
            with self.subTest(arguments=arguments), tempfile.TemporaryDirectory() as tmp, \
                 patch.object(check, "sdk_commands", return_value=(["aapt"], ["java"])), \
                 patch.object(check.subprocess, "run", side_effect=subprocess.TimeoutExpired("private", 120)) as run, \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                inputs = [str(Path(tmp) / arg) if arg.endswith(".apk") else arg for arg in arguments]
                for path in inputs:
                    if path.endswith(".apk"):
                        Path(path).touch()
                rc = check.main([*inputs, "--tool-timeout", "120", "--json"])
            report = json.loads(output.getvalue())
            self.assertEqual((rc, report["reason"]), (2, "tool_timeout"))
            self.assertIn("120 seconds", report["message"])
            self.assertNotIn("private", report["message"])
            self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_tool_timeout_is_bounded_and_not_a_setup_option(self):
        for args in (["--inspect", "fixture.apk", "--tool-timeout", "0"],
                     ["--inspect", "fixture.apk", "--tool-timeout", "601"],
                     ["--inspect", "fixture.apk", "--tool-timeout", "2.5"],
                     ["--check-setup", "--tool-timeout", "120"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as error:
                check.main(args)
            self.assertEqual(error.exception.code, 2)

    def test_tool_timeout_is_distinct_and_does_not_leak_paths_or_output(self):
        sensitive = "private-example"
        clean = subprocess.CompletedProcess([], 0, stdout="E: manifest (line=1)\n", stderr="")
        timed_out = subprocess.TimeoutExpired(sensitive, 60, output="secret output")
        could_not_start = OSError(sensitive)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.apk"
            path.touch()
            for args, side, failure, reason, message in (
                (["--inspect", str(path)], "APK", timed_out, "tool_timeout", "timed out after 60 seconds"),
                ([str(path), str(path)], "Installed APK", timed_out, "tool_timeout", "timed out after 60 seconds"),
                (["--inspect", str(path)], "APK", could_not_start, "cannot_inspect", "could not start"),
            ):
                with self.subTest(args=args, reason=reason), \
                     patch.object(check, "sdk_commands", return_value=(["aapt"], ["signer"])), \
                     patch.object(check.subprocess, "run", side_effect=[clean, failure]) as run, \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    rc = check.main([*args, "--json"])
                report = json.loads(output.getvalue())
                self.assertEqual((rc, report["reason"]), (2, reason))
                self.assertTrue(report["message"].startswith(side + ": APK metadata reader"))
                self.assertIn(message, report["message"])
                self.assertNotIn(sensitive, output.getvalue())
                self.assertNotIn("secret output", output.getvalue())
                self.assertEqual(run.call_args.kwargs["timeout"], 60)

    def test_inspect_checksum_checks_the_snapshot_and_deletes_it(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(check, "sdk_commands"), \
             patch.object(check, "inspect", return_value=self.current) as inspect, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(tmp) / "file.apk"
            path.write_bytes(b"fixture")
            digest = hashlib.sha256(b"fixture").hexdigest()
            rc = check.main(["--inspect", str(path), "--expected-sha256", digest, "--json"])
            copied = inspect.call_args.args[0]
            self.assertNotEqual(path, copied)
            self.assertFalse(copied.exists())
        self.assertEqual((rc, json.loads(output.getvalue())["reason"]), (0, "apk_inspected"))

    def test_inspect_mismatched_digest_prevents_sdk_start(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(check, "sdk_commands") as sdk, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(tmp) / "file.apk"
            path.write_bytes(b"fixture")
            rc = check.main(["--inspect", str(path), "--expected-sha256", "0" * 64, "--json"])
        self.assertEqual((rc, json.loads(output.getvalue())["reason"]), (1, "checksum_mismatch"))
        sdk.assert_not_called()

    def test_inspect_one_apk_is_not_an_update_verdict(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(check, "sdk_commands"), \
             patch.object(check, "inspect", return_value=self.current) as inspect, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(tmp) / "single.apk"
            path.touch()
            rc = check.main(["--inspect", str(path), "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual((rc, report["status"], report["reason"]), (0, "pass", "apk_inspected"))
        self.assertIsNone(report["installed"])
        self.assertEqual(report["candidate"]["version_code"], 7)
        self.assertEqual(report["candidate"]["certificate_sha256"], "a" * 64)
        inspect.assert_called_once()

    def test_inspect_rejects_combined_modes_before_sdk_resolution(self):
        for extra in (["installed.apk"], ["--check-setup"]):
            with self.subTest(extra=extra), patch.object(check, "sdk_commands") as sdk, \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                check.main(["--inspect", "example.apk", *extra])
            self.assertEqual(error.exception.code, 2)
            sdk.assert_not_called()

    def test_colon_fingerprint_is_only_accepted_for_signer_pinning(self):
        standard = ":".join(["AB"] * 32)
        self.assertEqual(check.expected_signer_fingerprint(standard), "ab" * 32)
        self.assertEqual(check.expected_signer_fingerprint("aB" * 32), "ab" * 32)
        for malformed in (standard + ":", standard.replace(":", "", 1), standard.replace(":", "-"),
                          " " + standard, "SHA256: " + standard, standard.replace("AB", "ZZ", 1)):
            with self.subTest(malformed=malformed), self.assertRaises(ArgumentTypeError):
                check.expected_signer_fingerprint(malformed)
        with self.assertRaises(ArgumentTypeError):
            check.expected_digest(standard)

    def test_expected_signer_validates_both_reported_certificates(self):
        wrong = check.Apk("org.example.app", 8, "b" * 64)
        for apk, fingerprint, code, reason in (
            (self.same_signer, "A" * 64, 0, "file_checks_passed"),
            (self.same_signer, "B" * 64, 1, "unexpected_signer"),
            (wrong, "A" * 64, 1, "unexpected_signer"),
            (wrong, "B" * 64, 1, "unexpected_signer"),
        ):
            with self.subTest(apk=apk, fingerprint=fingerprint), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, apk]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["old.apk", "new.apk", "--expected-signer-sha256", fingerprint, "--json"])
            self.assertEqual((rc, json.loads(output.getvalue())["reason"]), (code, reason))

    def test_expected_signer_rejects_setup_and_bad_digests(self):
        for args in (
            ["old.apk", "new.apk", "--expected-signer-sha256", "z" * 64],
            ["--check-setup", "--expected-signer-sha256", "a" * 64],
        ):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as error:
                check.main(args)
            self.assertEqual(error.exception.code, 2)

    def test_expected_package_rejects_matching_apks_for_another_app(self):
        for expected, code, reason in (
            ("org.example.app", 0, "file_checks_passed"),
            ("org.example.other", 1, "unexpected_application_id"),
        ):
            with self.subTest(expected=expected), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, self.same_signer]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["installed.apk", "candidate.apk", "--expected-package", expected, "--json"])
            result = json.loads(output.getvalue())
            self.assertEqual((rc, result["reason"]), (code, reason))
            self.assertEqual(result["installed"]["application_id"], "org.example.app")

    def test_documented_json_example_and_usage_error(self):
        import sys

        cli = Path(check.__file__).resolve()
        readme = (cli.parent / "README.md").read_text(encoding="utf-8")
        example = json.loads(readme.split("```json\n", 1)[1].split("\n```", 1)[0])
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "candidate.apk"
            candidate.write_bytes(b"disposable fixture; the SDK must not open this")
            result = subprocess.run(
                [sys.executable, str(cli), "installed.apk", str(candidate),
                 "--expected-sha256", "0" * 64, "--json"],
                capture_output=True, text=True, timeout=10,
            )
            usage = subprocess.run(
                [sys.executable, str(cli), str(candidate), "--json"],
                capture_output=True, text=True, timeout=10,
            )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), example)
        self.assertEqual(result.stderr, "")
        self.assertEqual(usage.returncode, 2)
        self.assertEqual(usage.stdout, "")
        self.assertIn("provide both installed and candidate APKs", usage.stderr)

    def test_json_and_exit_codes(self):
        variants = [(self.same_signer, 0, "pass"),
                    (self.current, 1, "refused"),
                    (check.Refused("bad signature"), 1, "refused"),
                    (check.InspectionError("file unreadable"), 2, "unknown")]
        for after, code, status in variants:
            with self.subTest(status=status), patch.object(check, "sdk_commands"), \
                 patch.object(check, "inspect", side_effect=[self.current, after]), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["/private/x.apk", "/private/y.apk", "--json"])
            self.assertEqual(rc, code)
            self.assertEqual(json.loads(output.getvalue())["status"], status)
            self.assertNotIn("/private/", output.getvalue())

    def test_bad_build_tools_override_has_actionable_diagnostic(self):
        aapt = "aapt.exe" if os.name == "nt" else "aapt"
        with tempfile.TemporaryDirectory(prefix="apk-checker-private-") as tmp:
            root = Path(tmp)
            (root / "build-tools").mkdir()
            partial = root / "build-tools" / "36.0.0"
            partial.mkdir()
            (partial / aapt).touch()
            cases = [
                (root / "missing", "directory not found"),
                (root, f"missing {aapt}, lib/apksigner.jar"),
                (partial, "missing lib/apksigner.jar"),
            ]
            for path, message in cases:
                with self.subTest(message=message), contextlib.redirect_stdout(io.StringIO()) as output:
                    rc = check.main(["installed.apk", "candidate.apk", "--build-tools", str(path), "--json"])
                result = json.loads(output.getvalue())
                self.assertEqual((rc, result["status"], result["reason"]), (2, "unknown", "cannot_inspect"))
                self.assertIn(message, result["message"])
                self.assertNotIn(root.name, result["message"])

    def test_linux_home_sdk_fallback_keeps_explicit_choices_first(self):
        exe = "aapt.exe" if os.name == "nt" else "aapt"

        def make_tools(root, version, complete=True):
            directory = root / "build-tools" / version
            (directory / "lib").mkdir(parents=True)
            (directory / exe).touch()
            if complete:
                (directory / "lib" / "apksigner.jar").touch()
            return directory.resolve()

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            fallback = home / "Android" / "Sdk"
            expected = make_tools(fallback, "36.0.0")
            make_tools(fallback, "37.0.0", complete=False)
            configured = home / "custom-sdk"
            custom = make_tools(configured, "35.0.0")
            with patch.object(Path, "home", return_value=home), \
                 patch.object(check.sys, "platform", "linux"), \
                 patch.object(check.shutil, "which", return_value="java"), \
                 patch.dict(os.environ, {}, clear=True):
                self.assertEqual(check.sdk_commands(None)[0], [str(expected / exe)])
                os.environ["ANDROID_HOME"] = str(configured)
                self.assertEqual(check.sdk_commands(None)[0], [str(custom / exe)])
                self.assertEqual(check.sdk_commands(expected)[0], [str(expected / exe)])

    def test_macos_home_sdk_and_java_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            tools = home / "Library" / "Android" / "sdk" / "build-tools" / "36.0.0"
            (tools / "lib").mkdir(parents=True)
            aapt = tools / ("aapt.exe" if os.name == "nt" else "aapt")
            aapt.touch()
            signer = tools / "lib" / "apksigner.jar"
            signer.touch()
            java_home = home / "Test JDK" / "Contents" / "Home"
            java = java_home / "bin" / ("java.exe" if os.name == "nt" else "java")
            java.parent.mkdir(parents=True)
            java.touch()
            with patch.object(Path, "home", return_value=home), \
                 patch.object(check.sys, "platform", "darwin"), \
                 patch.object(check.shutil, "which", return_value=None), \
                 patch.dict(os.environ, {"JAVA_HOME": str(java_home)}, clear=True):
                aapt_command, signer_command = check.sdk_commands(None)
            self.assertEqual(aapt_command, [str(aapt.resolve())])
            self.assertEqual(signer_command, [str(java.resolve()), "-jar", str(signer.resolve())])

    def test_auto_sdk_discovery_skips_unreadable_roots_in_priority_order(self):
        exe = "aapt.exe" if os.name == "nt" else "aapt"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inaccessible = root / "unreadable" / "build-tools"
            available = root / "available" / "build-tools"
            complete = available / "36.0.0"
            partial = available / "37.0.0"
            (complete / "lib").mkdir(parents=True)
            (complete / "lib" / "apksigner.jar").touch()
            (complete / exe).touch()
            partial.mkdir()
            (partial / exe).touch()
            visits = []
            original = Path.iterdir

            def iterdir(path):
                visits.append(path)
                if path == inaccessible:
                    raise PermissionError("unreadable")
                return original(path)

            env = {"ANDROID_HOME": str(inaccessible.parent), "ANDROID_SDK_ROOT": str(available.parent)}
            with patch.object(Path, "iterdir", iterdir), patch.dict(os.environ, env, clear=True), \
                 patch.object(check.shutil, "which", return_value="java"):
                self.assertEqual(check.sdk_commands(None)[0], [str(complete.resolve() / exe)])
            self.assertEqual(visits, [inaccessible, available])

    def test_missing_sdk_explains_the_two_path_types(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)), \
             patch.dict(os.environ, {}, clear=True), patch.object(check.sys, "platform", "linux"), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            rc = check.main(["installed.apk", "candidate.apk", "--json"])
        result = json.loads(output.getvalue())
        self.assertEqual((rc, result["status"], result["reason"]), (2, "unknown", "cannot_inspect"))
        self.assertIn("Build Tools (not Platform Tools)", result["message"])
        self.assertIn("ANDROID_HOME to the SDK root", result["message"])
        self.assertIn("--build-tools with an installed build-tools/<version>", result["message"])

    def test_unsupported_formats_report_the_affected_side_before_sdk_setup(self):
        for suffix, message in [(".AAB", "Android App Bundles"),
                                (".apks", "APK collections"),
                                (".apkm", "APK collections"),
                                (".xapk", "APK collections"),
                                (".zip", "ending in .apk")]:
            for index, side in enumerate(("Installed APK", "Candidate APK")):
                args = ["installed.APK", "candidate.apk", "--json"]
                args[index] = "/private/fixture" + suffix
                with self.subTest(suffix=suffix, side=side), patch.object(check, "sdk_commands") as sdk, \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    rc = check.main(args)
                sdk.assert_not_called()
                result = json.loads(output.getvalue())
                self.assertEqual((rc, result["status"], result["reason"]), (2, "unknown", "cannot_inspect"))
                self.assertTrue(result["message"].startswith(side + ": "))
                self.assertIn(message, result["message"])
                self.assertNotIn("fixture", result["message"])

    def test_check_setup_probes_both_tools_without_inspecting_apks(self):
        tools = (["/private/36.0.0/aapt"], ["/private/java", "-jar", "/private/apksigner.jar"])
        with patch.object(check, "sdk_commands", return_value=tools) as sdk, \
             patch.object(check.subprocess, "run") as run, patch.object(check, "inspect") as inspect, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            run.side_effect = [
                subprocess.CompletedProcess([], 0, "Android Asset Packaging Tool, v0.2-13193326\n/private/ignored"),
                subprocess.CompletedProcess([], 0, "0.9\n"),
            ]
            rc = check.main(["--check-setup", "--build-tools", "tool directory", "--json"])
        sdk.assert_called_once_with(Path("tool directory"))
        inspect.assert_not_called()
        flags = {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, "encoding": "utf-8",
                 "errors": "replace", "timeout": 15, "check": False}
        self.assertEqual(run.call_args_list,
                         [call([*tools[0], "version"], **flags), call([*tools[1], "version"], **flags)])
        result = json.loads(output.getvalue())
        self.assertEqual((rc, result["status"], result["reason"]), (0, "pass", "setup_ready"))
        self.assertIsNone(result["installed"])
        self.assertIsNone(result["candidate"])
        self.assertNotIn("/private/", output.getvalue())
        self.assertIn("Build Tools folder 36.0.0; aapt 0.2-13193326; apksigner 0.9", result["message"])

    def test_check_setup_ignores_unknown_version_output(self):
        tools = (["/local/private custom SDK/aapt"], ["java", "-jar", "apksigner.jar"])
        with patch.object(check, "sdk_commands", return_value=tools), \
             patch.object(check.subprocess, "run", return_value=subprocess.CompletedProcess(
                 [], 0, "unparsed output from /local/private custom SDK")):
            result = check.check_setup(None)
        self.assertEqual(result.reason, "setup_ready")
        self.assertEqual(result.message, "aapt and apksigner can run. No APK was checked.")

    def test_check_setup_reports_a_tool_failure_without_raw_output(self):
        tools = (["aapt"], ["java", "-jar", "apksigner.jar"])
        for failure, label in [(subprocess.TimeoutExpired("sensitive path", 15), "aapt"),
                               (subprocess.CompletedProcess([], 1), "apksigner (Java)")]:
            outcomes = [failure] if label == "aapt" else [subprocess.CompletedProcess([], 0), failure]
            with self.subTest(label=label), patch.object(check, "sdk_commands", return_value=tools), \
                 patch.object(check.subprocess, "run", side_effect=outcomes), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["--check-setup", "--json"])
            result = json.loads(output.getvalue())
            self.assertEqual((rc, result["status"], result["reason"]), (2, "unknown", "setup_unavailable"))
            self.assertIn(label, result["message"])
            self.assertNotIn("sensitive path", output.getvalue())

    def test_installed_checksum_refusal_identifies_file_before_sdk_lookup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(check, "sdk_commands") as sdk, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            path = Path(tmp) / "old.apk"
            path.write_bytes(b"disposable installed version")
            rc = check.main([str(path), "new.apk", "--expected-installed-sha256", "0" * 64, "--json"])
        self.assertEqual(rc, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["reason"], "checksum_mismatch")
        self.assertIn("installed APK", report["message"])
        self.assertIsNone(report["installed"])
        sdk.assert_not_called()

    def test_installed_checksum_only_applies_to_comparison(self):
        for args in (["--inspect", "single.apk"], ["--check-setup"]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), \
                 self.assertRaises(SystemExit) as error:
                check.main([*args, "--expected-installed-sha256", "0" * 64])
            self.assertEqual(error.exception.code, 2)

    def test_checksum_match_inspects_the_verified_copy_and_removes_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "candidate.apk"
            payload = b"fixture" * 200_000
            source.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            paths = []

            def inspect(path, commands, **kwargs):
                paths.append(path)
                if len(paths) == 1:
                    # Simulate a download being replaced after the checksum was read.
                    source.write_bytes(b"new file")
                    return self.current
                self.assertNotEqual(path, source)
                self.assertEqual(path.read_bytes(), payload)
                return self.same_signer

            with patch.object(check, "sdk_commands"), patch.object(check, "inspect", side_effect=inspect), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                rc = check.main(["installed.apk", str(source), "--expected-sha256", digest.upper(), "--json"])

            self.assertEqual(rc, 0)
            result = json.loads(output.getvalue())
            self.assertEqual((result["status"], result["reason"]), ("pass", "file_checks_passed"))
            self.assertIn("Candidate SHA-256 matched.", result["message"])
            self.assertFalse(paths[-1].exists())

    def test_checksum_failures_do_not_run_the_sdk(self):
        with tempfile.TemporaryDirectory(prefix="apk-checker-private-") as tmp:
            source = Path(tmp) / "candidate.apk"
            source.write_bytes(b"disposable fixture")
            for path, expected in [
                (source, (1, "refused", "checksum_mismatch")),
                (Path(tmp) / "missing.apk", (2, "unknown", "checksum_unavailable")),
            ]:
                with self.subTest(path=path), patch.object(check, "sdk_commands") as sdk, \
                     contextlib.redirect_stdout(io.StringIO()) as output:
                    rc = check.main(["installed.apk", str(path), "--expected-sha256", "0" * 64, "--json"])
                sdk.assert_not_called()
                result = json.loads(output.getvalue())
                self.assertEqual((rc, result["status"], result["reason"]), expected)
                self.assertNotIn(Path(tmp).name, output.getvalue())

    def test_checksum_flag_rejects_invalid_digest_and_setup_only(self):
        for args, message in [
            (["a.apk", "b.apk", "--expected-sha256", "g" * 64], "64 hexadecimal characters"),
            (["a.apk", "b.apk", "--expected-sha256", "a" * 63], "64 hexadecimal characters"),
            (["--check-setup", "--expected-sha256", "a" * 64], "does not take --expected-sha256"),
        ]:
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()) as error, \
                 self.assertRaises(SystemExit) as stopped:
                check.main(args)
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn(message, error.getvalue())

    def test_apk_change_ends_check_without_a_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "new.apk"
            apk.write_bytes(b"synthetic fixture")
            commands = (["aapt"], ["signer"])
            stamp = check.apk_file_stamp(apk)
            with patch.object(check, "sdk_commands", return_value=commands), \
                 patch.object(check, "inspect_with_tools", return_value=self.current), \
                 patch.object(check, "apk_file_stamp", side_effect=[stamp, (*stamp[:-1], stamp[-1] + 1)]):
                report = check.inspect_single(apk, None)
            self.assertEqual((report.status, report.reason), ("unknown", "apk_changed"))
            self.assertIsNone(report.candidate)
            with patch.object(check, "apk_file_stamp", side_effect=[stamp, FileNotFoundError()]):
                report = check.inspect_single(apk, None, expected_sha256="0" * 64)
            self.assertEqual((report.status, report.reason), ("unknown", "apk_changed"))
            self.assertIsNone(report.apk_sha256)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX named pipes are unavailable")
    def test_apk_snapshot_cannot_hang_on_fifo_path_swap(self):
        # Exercise the CLI in a subprocess so the regression would be a
        # bounded test failure, not a stuck test suite.
        script = """
import os, sys
from pathlib import Path
from unittest.mock import patch
import apk_update_check as check

path = Path(sys.argv[1])
original_path_open, original_os_open = Path.open, os.open
def replace_input(value):
    if Path(value) == path and path.is_file():
        path.unlink()
        os.mkfifo(path)
def swap_path_open(self, *args, **kwargs):
    replace_input(self)
    return original_path_open(self, *args, **kwargs)
def swap_os_open(value, *args, **kwargs):
    replace_input(value)
    return original_os_open(value, *args, **kwargs)

with patch.object(Path, 'open', swap_path_open), patch.object(os, 'open', swap_os_open), \
     patch.object(check, 'sdk_commands', side_effect=AssertionError('SDK must not start')):
    sys.exit(check.main(['--inspect', str(path), '--show-sha256', '--json']))
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.apk"
            path.write_bytes(b"fixture")
            result = subprocess.run([sys.executable, "-c", script, str(path)],
                                    cwd=Path(check.__file__).resolve().parent,
                                    capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["reason"], "apk_changed")
        self.assertIsNone(report["candidate"])
        self.assertNotIn("apk_sha256", report)

    def test_regular_apk_source_refuses_nonregular_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.apk"
            path.write_bytes(b"fixture")
            with patch.object(check.os, "fstat", return_value=type("Stat", (), {"st_mode": 0o010000})()):
                with self.assertRaisesRegex(OSError, "regular APK"):
                    with check.regular_apk_source(path):
                        self.fail("Nonregular descriptor was accepted")
            self.assertEqual(path.read_bytes(), b"fixture")

    def test_release_policy_applies_to_cli_checks(self):
        signer = "a" * 64
        policy = {
            "expected_package": "org.example.app", "expected_signer_sha256": signer,
            "minimum_target_sdk": 35, "reject_debuggable": True, "reject_test_only": True,
            "require_modern_signature": True, "reject_min_sdk_increase": True,
            "reject_native_abi_loss": True, "reject_target_sdk_decrease": True,
        }
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "policy.json"
            config.write_text(json.dumps(policy), encoding="utf-8")
            with patch.object(check, "check_pair", return_value=check.Result("pass", "ok", "pass")) as pair, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main([
                    "old.apk", "new.apk", "--policy", str(config),
                    "--expected-version-code", "42", "--expected-package", "org.example.app",
                ]), 0)
            self.assertEqual(pair.call_args.args[4:6], ("org.example.app", signer))
            self.assertEqual(pair.call_args.kwargs["expected_version_code"], 42)
            for key in ("minimum_target_sdk", "reject_debuggable", "reject_test_only",
                        "require_modern_signature", "reject_min_sdk_increase", "reject_native_abi_loss",
                        "reject_target_sdk_decrease"):
                self.assertEqual(pair.call_args.kwargs[key], policy[key])

            config.write_text('{"reject_debuggable": false, "minimum_target_sdk": 35}', encoding="utf-8")
            with patch.object(check, "inspect_single", return_value=check.Result("pass", "ok", "pass")) as inspect, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(check.main(["--inspect", "new.apk", "--policy", str(config),
                                             "--reject-debuggable"]), 0)
            self.assertTrue(inspect.call_args.kwargs["reject_debuggable"])
            self.assertEqual(inspect.call_args.kwargs["minimum_target_sdk"], 35)

    def test_invalid_or_conflicting_policy_stops_before_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "policy.json"
            normal = ["old.apk", "new.apk"]
            for payload, args, message in [
                (None, normal, "could not be read"),
                (b" " * 65_537, normal, "at most 64 KiB"),
                (b'["expected_package"]', normal, "non-empty JSON object"),
                (b'{}', normal, "non-empty JSON object"),
                (b'{"reject_debugable":true}', normal, "unknown key"),
                (b'{"reject_debuggable":true,"reject_debuggable":false}', normal, "duplicate keys"),
                (b'{"reject_debuggable":1}', normal, "must be of type bool"),
                (b'{"minimum_target_sdk":true}', normal, "must be of type int"),
                (b'{"minimum_target_sdk":0}', normal, "positive integer"),
                (b'{"expected_signer_sha256":"wrong"}', normal, "expected_signer_sha256"),
                (b'{"expected_package":"org.example.app"}', [*normal, "--expected-package", "org.other.app"],
                 "conflicts with --expected-package"),
                (b'{"reject_min_sdk_increase":true}', ["--inspect", "new.apk"], "requires two APKs"),
                (b'{"reject_target_sdk_decrease":true}', ["--inspect", "new.apk"], "requires two APKs"),
                (b'{"reject_target_sdk_decrease":1}', normal, "must be of type bool"),
                (b'{"reject_test_only":true}', ["--check-setup"], "does not take --policy"),
            ]:
                with self.subTest(message=message):
                    if payload is not None:
                        config.write_bytes(payload)
                    with patch.object(check, "sdk_commands") as sdk, \
                         contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as caught:
                        check.main([*args, "--policy", str(config)])
                    sdk.assert_not_called()
                    self.assertEqual(caught.exception.code, 2)
                    self.assertIn(message, error.getvalue())

    def test_forbidden_permission_rule_fails_closed(self):
        forbidden = {"android.permission.INTERNET", "android.permission.CAMERA"}
        initial = check.Result("pass", "ok", "pass", self.current, self.same_signer)
        missing = check.check_forbidden_permissions(initial, forbidden)
        self.assertEqual((missing.status, missing.reason), ("unknown", "permissions_unknown"))
        names = ("android.permission.INTERNET", "android.permission.CAMERA", "android.permission.VIBRATE")
        candidate = check.replace(self.same_signer, declared_permissions=names)
        result = check.replace(initial, candidate=candidate)
        refused = check.check_forbidden_permissions(result, forbidden)
        self.assertEqual((refused.status, refused.reason), ("refused", "forbidden_permissions"))
        self.assertEqual(refused.forbidden_permissions, tuple(sorted(forbidden)))
        self.assertIs(check.check_forbidden_permissions(result, {"android.permission.camera"}), result)

    def test_policy_and_cli_add_to_permission_deny_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "policy.json"
            policy.write_text('{"deny_permission":["android.permission.CAMERA"]}', encoding="utf-8")
            with patch.object(check, "inspect_single", return_value=check.Result("pass", "ok", "pass")) as inspect, \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = check.main(["--inspect", "new.apk", "--policy", str(policy),
                                 "--deny-permission", "android.permission.INTERNET"])
            self.assertEqual(rc, 0)
            self.assertEqual(inspect.call_args.kwargs["denied_permissions"], {
                "android.permission.CAMERA", "android.permission.INTERNET",
            })
            for entry in ("[]", "[12]", '["android.permission.*"]'):
                policy.write_text('{"deny_permission":' + entry + '}', encoding="utf-8")
                with self.subTest(entry=entry), patch.object(check, "inspect_single") as inspect, \
                     contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as caught:
                    check.main(["--inspect", "new.apk", "--policy", str(policy)])
                inspect.assert_not_called()
                self.assertIn("deny_permission", error.getvalue())
                self.assertEqual(caught.exception.code, 2)

    def test_permission_inventory_distinguishes_empty_from_unknown(self):
        result = check.Result("pass", "ok", "pass", candidate=self.same_signer)
        unknown = check.report_declared_permissions(result)
        self.assertEqual((unknown.status, unknown.reason), ("unknown", "permissions_unknown"))
        self.assertIsNone(unknown.declared_permissions)

        empty = check.replace(result, candidate=check.replace(self.same_signer, declared_permissions=()))
        self.assertEqual(check.report_declared_permissions(empty).declared_permissions, ())
        refused = check.replace(empty, status="refused")
        self.assertIs(check.report_declared_permissions(refused), refused)

    def test_policy_and_checksum_require_regular_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in (Path(tmp), Path(tmp) / "missing.json"):
                for args, message in ((["--validate-policy", str(path)], "policy could not be read"),
                                      (["--inspect", "one.apk", "--checksum-file", str(path)],
                                       "could not read a regular checksum file")):
                    with self.subTest(path=path, args=args), patch.object(check, "sdk_commands") as sdk, \
                         contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as caught:
                        check.main(args)
                    self.assertEqual(caught.exception.code, 2)
                    self.assertIn(message, error.getvalue())
                    sdk.assert_not_called()

    def test_regular_file_read_is_bounded_and_checks_opened_descriptor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "regular.txt"
            path.write_bytes(b"abcde")
            self.assertEqual(check.read_regular_file(path, 3), b"abcd")
            self.assertEqual(check.read_regular_file(path, 5), b"abcde")
            # Simulate the path check succeeding before a nonregular descriptor is returned.
            with patch.object(check.os, "fstat", return_value=type("Stat", (), {"st_mode": 0o010000})()):
                with self.assertRaisesRegex(OSError, "regular file"):
                    check.read_regular_file(path, 5)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX named pipes are unavailable")
    def test_named_pipe_inputs_do_not_block_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            pipe = Path(tmp) / "configuration.fifo"
            os.mkfifo(pipe)
            script = Path(check.__file__).resolve()
            for args, message in ((["--validate-policy", str(pipe)], "policy could not be read"),
                                  (["old.apk", "new.apk", "--policy", str(pipe)], "policy could not be read"),
                                  (["--inspect", "one.apk", "--checksum-file", str(pipe)],
                                   "could not read a regular checksum file")):
                with self.subTest(args=args):
                    result = subprocess.run([sys.executable, str(script), *args],
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(message, result.stderr)
                    self.assertEqual(result.stdout, "")

    def test_validate_policy_checks_config_without_android_or_apks(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "release policy.json"
            signer = "a" * 64
            policy.write_text(json.dumps({"expected_signer_sha256": signer, "max_apk_bytes": 100,
                                          "reject_native_abi_loss": True, "reject_target_sdk_decrease": True}), encoding="utf-8")
            with patch.object(check, "sdk_commands") as sdk, contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(check.main(["--validate-policy", str(policy), "--json"]), 0)
            sdk.assert_not_called()
            report = json.loads(output.getvalue())
            self.assertEqual((report["status"], report["reason"]), ("pass", "policy_valid"))
            self.assertIsNone(report["candidate"])
            self.assertNotIn(signer, output.getvalue())

            for other in (["new.apk"], ["--expected-version-code", "8"], ["--policy", str(policy)],
                          ["--inspect", "new.apk"], ["--build-tools", "somewhere"]):
                with self.subTest(other=other), patch.object(check, "sdk_commands") as sdk, \
                     contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
                    check.main(["--validate-policy", str(policy), *other])
                self.assertEqual(caught.exception.code, 2)
                sdk.assert_not_called()

            policy.write_text('{"max_apk_bytes":false}', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as caught:
                check.main(["--validate-policy", str(policy), "--json"])
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("max_apk_bytes", error.getvalue())

    def test_size_budget_refuses_before_copy_or_sdk_in_both_cli_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "candidate.apk"
            candidate.write_bytes(b"x" * 50)
            installed = Path(tmp) / "installed.apk"
            installed.write_bytes(b"x" * 100)
            policy = Path(tmp) / "policy.json"
            policy.write_text('{"max_apk_bytes": 49}', encoding="utf-8")
            for mode in (["--inspect", str(candidate), "--max-apk-bytes", "49"],
                         [str(installed), str(candidate), "--policy", str(policy)]):
                with self.subTest(mode=mode), patch.object(check, "sdk_commands") as sdk, \
                     patch.object(check, "hashed_copy") as copy, contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(check.main([*mode, "--show-sha256", "--json"]), 1)
                sdk.assert_not_called()
                copy.assert_not_called()
                result = json.loads(output.getvalue())
                self.assertEqual((result["reason"], result["apk_size_bytes"]), ("apk_too_large", 50))
                self.assertIsNone(result["candidate"])
                self.assertNotIn("apk_sha256", result)

    def test_early_size_check_never_accepts_an_apk_or_caps_the_installed_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            installed = Path(tmp) / "installed.apk"
            installed.write_bytes(b"x" * 100)
            candidate = Path(tmp) / "candidate.apk"
            candidate.write_bytes(b"x" * 50)
            with patch.object(check, "sdk_commands", side_effect=check.InspectionError("no SDK")) as sdk:
                result = check.check_pair(installed, candidate, None, max_apk_bytes=50)
            sdk.assert_called_once_with(None)
            self.assertEqual((result.status, result.reason), ("unknown", "cannot_inspect"))

    def test_size_budget_includes_boundary_and_distinguishes_unknown(self):
        result = check.Result("pass", "ok", "pass", candidate=check.replace(self.same_signer, size_bytes=100))
        allowed = check.check_apk_size(result, 100)
        self.assertEqual((allowed.status, allowed.apk_size_bytes), ("pass", 100))
        refused = check.check_apk_size(result, 99)
        self.assertEqual((refused.status, refused.reason, refused.apk_size_bytes),
                         ("refused", "apk_too_large", 100))
        unknown = check.check_apk_size(check.replace(result, candidate=self.same_signer), 100)
        self.assertEqual((unknown.status, unknown.reason), ("unknown", "apk_size_unknown"))
        for value in ("0", "-1", "50M", "9223372036854775808"):
            with self.subTest(value=value), self.assertRaises(ArgumentTypeError):
                check.apk_size_limit(value)

    def test_literal_manifest_version_name(self):
        literal = '    A: android:versionName(0x0101021c)="2.0 RC 1" (Raw: "2.0 RC 1")'
        root = "  E: manifest (line=1)\n"
        child = "    E: application (line=2)\n"
        self.assertEqual(check.parse_version_name(root + literal + "\n" + child), "2.0 RC 1")
        for attrs in (
            literal + "\n" + literal,
            '    A: android:versionName(0x0101021c)=@0x7f010000',
            '    A: android:versionName(0x0101021c)="2.0" (Raw: "3.0")',
            '    A: android:versionName(0x0101021c)=""',
            child + "  " + literal,
        ):
            with self.subTest(attrs=attrs):
                self.assertIsNone(check.parse_version_name(root + attrs))

    def test_release_version_name_is_not_the_numeric_version_code(self):
        candidate = check.replace(self.same_signer, version_name="2.0 RC 1")
        outcome = check.Result("pass", "ok", "passed", candidate=candidate)
        self.assertEqual(check.check_version_name(outcome, "2.0 RC 1").apk_version_name, "2.0 RC 1")
        mismatch = check.check_version_name(outcome, "2.0 rc 1")
        self.assertEqual((mismatch.status, mismatch.reason), ("refused", "unexpected_version_name"))
        unknown = check.check_version_name(check.replace(outcome, candidate=self.same_signer), "2.0")
        self.assertEqual((unknown.status, unknown.reason), ("unknown", "version_name_unknown"))

    def test_permission_allowlist_distinguishes_omitted_empty_and_unreadable(self):
        candidate = check.replace(self.same_signer, declared_permissions=("android.permission.INTERNET",))
        result = check.Result("pass", "ok", "passed", candidate=candidate)
        self.assertIs(check.check_allowed_permissions(result, None), result)
        self.assertIs(check.check_allowed_permissions(
            result, {"android.permission.INTERNET", "android.permission.CAMERA"}), result)
        refused = check.check_allowed_permissions(result, set())
        self.assertEqual((refused.status, refused.reason, refused.unlisted_permissions),
                         ("refused", "unlisted_permissions", ("android.permission.INTERNET",)))
        unknown = check.check_allowed_permissions(check.replace(result, candidate=self.same_signer), set())
        self.assertEqual((unknown.status, unknown.reason), ("unknown", "permissions_unknown"))

    def test_permission_allowlist_policy_preserves_empty_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "policy.json"
            policy.write_text('{"allowed_permissions":[]}', encoding="utf-8")
            with patch.object(check, "inspect_single", return_value=check.Result("pass", "ok", "pass")) as inspect, \
                 contextlib.redirect_stdout(io.StringIO()):
                rc = check.main(["--inspect", "new.apk", "--policy", str(policy)])
            self.assertEqual(rc, 0)
            self.assertEqual(inspect.call_args.kwargs["allowed_permissions"], set())
            for value in ("null", '["android.permission.*"]', "[true]"):
                policy.write_text('{"allowed_permissions":' + value + '}', encoding="utf-8")
                with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()) as error, \
                     self.assertRaises(SystemExit) as caught:
                    check.main(["--validate-policy", str(policy)])
                self.assertIn("allowed_permissions", error.getvalue())
                self.assertEqual(caught.exception.code, 2)

    def test_apk_growth_budget_boundary_shrink_and_missing_size(self):
        baseline = check.replace(self.current, size_bytes=100)
        for size, cap, status, expected in ((101, 1, "pass", 1), (101, 0, "refused", 1),
                                             (100, 0, "pass", 0), (99, 0, "pass", -1),
                                             (None, 0, "unknown", None)):
            result = check.Result("pass", "ok", "pass", baseline, check.replace(self.same_signer, size_bytes=size))
            report = check.check_apk_growth(result, cap)
            self.assertEqual((report.status, report.apk_growth_bytes), (status, expected))
        for options in (["--inspect", "new.apk"], ["--check-setup"]):
            with contextlib.redirect_stderr(io.StringIO()) as error, self.assertRaises(SystemExit) as caught:
                check.main([*options, "--max-apk-growth-bytes", "0"])
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("requires two APKs", error.getvalue())

    def test_trusted_checksum_manifest_uses_exact_basename(self):
        digest = "aB" * 32
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "SHA256SUMS"
            manifest.write_text(f"# Releases\n{'0' * 64}  other.apk\n{digest} *Café build.apk\n",
                                encoding="utf-8-sig")
            self.assertEqual(check.load_checksum_file(manifest, "Café build.apk"), digest.lower())
            with self.assertRaisesRegex(ArgumentTypeError, "no exact entry"):
                check.load_checksum_file(manifest, "café build.apk")
            manifest.write_text(f"{digest}  new.apk\n{digest} *new.apk\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as error, \
                 patch.object(check, "sdk_commands") as sdk, self.assertRaises(SystemExit) as caught:
                check.main(["old.apk", "new.apk", "--checksum-file", str(manifest)])
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("duplicate entries", error.getvalue())
            sdk.assert_not_called()
            manifest.write_bytes(b" " * (1024 * 1024 + 1))
            with self.assertRaisesRegex(ArgumentTypeError, "1 MiB"):
                check.load_checksum_file(manifest, "new.apk")

    def test_checksum_output_basename_rejects_ambiguous_lines(self):
        self.assertEqual(check.checksum_output_basename("Café build.APK"), "Café build.APK")
        for name in ("", "x\\y.apk", "x/y.apk", "x\ny.apk", "x\ry.apk", "x\u2028y.apk", "x\ty.apk"):
            with self.subTest(name=name), self.assertRaises(ArgumentTypeError):
                check.checksum_output_basename(name)

    def test_checksum_output_requires_inspection_and_exclusive_output_mode(self):
        for args in (
            ["old.apk", "new.apk", "--emit-sha256sum"],
            ["--inspect", "new.apk", "--emit-sha256sum", "--json"],
            ["--check-setup", "--emit-sha256sum"],
        ):
            with self.subTest(args=args), patch.object(check, "inspect_single") as inspect, \
                 contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()) as output, \
                 self.assertRaises(SystemExit) as caught:
                check.main(args)
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(output.getvalue(), "")
            inspect.assert_not_called()

    def test_missing_apk_does_not_run_tools(self):
        with patch.object(check.subprocess, "run") as run, self.assertRaises(check.InspectionError):
            check.inspect(Path("nonexistent.apk"), (["aapt"], ["apksigner"]))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
