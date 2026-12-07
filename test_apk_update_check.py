import contextlib
import io
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

import apk_update_check as check


class CheckerTests(unittest.TestCase):
    current = check.Apk("org.example.app", 7, "a" * 64)
    same_signer = check.Apk("org.example.app", 8, "a" * 64)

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

    def test_signer_shape_and_count(self):
        line = "Signer #1 certificate SHA-256 digest: " + "A" * 64
        self.assertEqual(check.parse_signer(line), "a" * 64)
        for bad in ("", line + "\n" + line.replace("#1", "#2"), line[:-1] + "Z"):
            with self.subTest(bad=bad), self.assertRaises(check.InspectionError):
                check.parse_signer(bad)

    def test_compare_refuses_wrong_package_signer_and_downgrade(self):
        for apk, reason in [(check.Apk("org.example.other", 8, "a" * 64), "package_mismatch"),
                            (check.Apk("org.example.app", 8, "b" * 64), "signer_mismatch"),
                            (check.Apk("org.example.app", 6, "a" * 64), "not_newer"),
                            (self.current, "not_newer")]:
            with self.subTest(reason=reason):
                self.assertEqual(check.compare(self.current, apk).reason, reason)
        self.assertEqual(check.compare(self.current, self.same_signer).status, "pass")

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

    def test_missing_sdk_explains_the_two_path_types(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(check.sys, "platform", "linux"), \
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
        tools = (["/private/aapt"], ["/private/java", "-jar", "/private/apksigner.jar"])
        with patch.object(check, "sdk_commands", return_value=tools) as sdk, \
             patch.object(check.subprocess, "run") as run, patch.object(check, "inspect") as inspect, \
             contextlib.redirect_stdout(io.StringIO()) as output:
            run.return_value.returncode = 0
            rc = check.main(["--check-setup", "--build-tools", "tool directory", "--json"])
        sdk.assert_called_once_with(Path("tool directory"))
        inspect.assert_not_called()
        flags = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 15, "check": False}
        self.assertEqual(run.call_args_list,
                         [call([*tools[0], "version"], **flags), call([*tools[1], "version"], **flags)])
        result = json.loads(output.getvalue())
        self.assertEqual((rc, result["status"], result["reason"]), (0, "pass", "setup_ready"))
        self.assertIsNone(result["installed"])
        self.assertIsNone(result["candidate"])
        self.assertNotIn("/private/", output.getvalue())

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

    def test_missing_apk_does_not_run_tools(self):
        with patch.object(check.subprocess, "run") as run, self.assertRaises(check.InspectionError):
            check.inspect(Path("nonexistent.apk"), (["aapt"], ["apksigner"]))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
