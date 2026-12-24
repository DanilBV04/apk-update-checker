# Android APK Update Checker

```text
    .---------.       .---------.
    | APK     |       | APK     |
    |   v7    | ----> |   v8    |
    '---------'       '---------'
         same app, same signer?
```

Two APKs can have the same name and still be the wrong files for an update. This small command-line tool compares the APK you already use with the one you’re thinking of installing. You get a plain answer before anything touches your phone.

It checks three things:

- **Same app:** both APKs declare the same Android application ID.
- **Same signer:** Android’s `apksigner` verifies both files, and their signing certificates match. The reported signer count must agree with the numbered certificate digests; incomplete or ambiguous evidence cannot pass.
- **Newer build:** the candidate has a higher `versionCode`. The version name you see in the app doesn’t count.

The checker reads local files. It doesn’t install anything, connect to a phone, or upload the APKs.

## Try it

You’ll need Python 3.10 or newer, Java, and Android SDK Build Tools (`aapt` and `apksigner`). Running the script directly requires no Python packages. Use the APK that corresponds to the version actually installed, not just a file with the same version name.

```sh
python apk_update_check.py installed.apk candidate.apk
```

If either filename has spaces, quote the whole path. For example:

```sh
python apk_update_check.py "Café installed 7.apk" "Café candidate 8.APK"
```

On Windows, a path with accented or other non-ASCII characters may require a
temporary local copy so the SDK can read it. The checker removes that copy when
finished; allow enough temporary disk space for the APK.

If the tools aren’t found, open Android Studio’s [SDK Manager](https://developer.android.com/studio/intro/update#sdk-manager), install **Android SDK Build-Tools** in the **SDK Tools** tab, and note the **Android SDK Location**. Build-Tools is separate from Platform-Tools (`adb`); the checker doesn’t need `adb` or an emulator.

Set `ANDROID_HOME` to that SDK location, or pass `--build-tools` the **versioned folder** inside it. If you have the default Windows SDK location, this PowerShell command selects the SDK root for the current terminal and lets the checker find an installed Build-Tools version:

```powershell
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
py -3 apk_update_check.py installed.apk candidate.apk
```

Automatic discovery tries SDK locations in order and skips missing or unreadable ones. It prefers the highest complete stable Build Tools version in the first usable location. An explicit `--build-tools` path is used as given; an invalid explicit path is reported rather than silently replaced.

On Linux, the checker also looks in `~/Android/Sdk` when it doesn't find complete Build Tools in your configured SDK locations. If your SDK is elsewhere, set `ANDROID_HOME` to its location shown in Android Studio.

If you prefer an explicit override, use `--build-tools "C:\path\to\Sdk\build-tools\36.0.0"`, replacing the path and version with the ones actually installed. The folder should contain `aapt.exe` (or `aapt` on Linux/macOS) and `lib/apksigner.jar`. If Java isn’t found, set `JAVA_HOME` or put Java on your `PATH`.

Add `--json` to use the result in a script. Exit code `0` means the file checks passed, `1` means the update was refused, and `2` means the checker couldn’t decide. An equal version is refused by design, even though Android can allow some reinstalls.

To check that the tools actually start before choosing APKs, run:

```sh
python apk_update_check.py --check-setup
```

This runs the version commands for `aapt` and `apksigner`. It accepts `--build-tools` and `--json`, but no APK arguments. It exits `0` if both tools run and `2` if they can’t. The message shows the numeric Build Tools folder name and tool versions when recognised, without printing local paths. A pass confirms only that the tools start, not that any APK was checked.

### Check the download against a trusted checksum

If you have a SHA-256 checksum for the **candidate APK** from a trusted source, add it to the same checks:

```sh
python apk_update_check.py installed.apk candidate.apk --expected-sha256 "$EXPECTED_SHA256" --json
```

Set `EXPECTED_SHA256` to the 64-character hex checksum (uppercase or lowercase). This is the checksum of the APK file, not its signing certificate. The checker hashes the candidate into a temporary local copy and checks that copy’s metadata and signature. The copy needs enough disk space for the APK and is deleted afterward. A mismatch returns `1` (`checksum_mismatch`); inability to copy or hash returns `2` (`checksum_unavailable`). A matching checksum is not a substitute for a trusted source or a signature check.

If you also have a trusted checksum for the APK corresponding to the installed
build, pin that file independently:

```sh
python apk_update_check.py installed.apk candidate.apk \
  --expected-installed-sha256 "$INSTALLED_SHA256" --expected-sha256 "$CANDIDATE_SHA256"
```

The two pins identify exact files, not just versions. Both can be used
independently, and when supplied, each APK is inspected from the copy that was
hashed. Allow temporary disk space for both files if you use both pins. This
does not read or confirm what is actually installed on your phone.

If the publisher provides a trusted `SHA256SUMS` file, the checker can select
the entry itself instead of making you paste the hash:

```sh
apk-update-check old.apk new.apk --checksum-file SHA256SUMS
apk-update-check --inspect new.apk --checksum-file SHA256SUMS
```

The file must use GNU-style SHA-256 lines (the two-space filename separator
or the binary ` *` separator). The selected filename must match the APK's
basename exactly, including case; rename the APK back if needed. Missing or
duplicate matches are usage errors. Supply a regular local checksum file, not a
pipe or device. The checker doesn't open any other
filenames listed in the manifest. Use a checksum file you already trust:
a file from an untrusted source is not proof of authenticity.

### Create a checksum file for a verified release

```sh
apk-update-check --inspect "release candidate.apk" --emit-sha256sum > SHA256SUMS.new && apk-update-check --inspect "release candidate.apk" --checksum-file SHA256SUMS.new
```

The first command writes one UTF-8 GNU binary-mode checksum line for the
bytes that passed inspection. It uses the original basename, not a full
path. It accepts spaces and printable Unicode, but rejects control
characters, slashes, and backslashes in the basename. On failure no
checksum is printed, diagnostics go to stderr, and the exit status is
nonzero. Use a fresh staging filename, such as `SHA256SUMS.new` above.
Redirecting straight to `SHA256SUMS` can erase an existing manifest before the
checker even starts. Replace a published manifest only after both commands pass
and only if you intend to replace its contents: the new file describes just one
APK, not the other files listed in a multi-file manifest.

Use a shell that preserves UTF-8 when redirecting, such as PowerShell 7.4+
or a POSIX shell.

A checksum you generate does not establish where an APK came from. For a
release, consider pinning a trusted signing fingerprint with
`--expected-signer-sha256`, and distribute the checksum file through a
trusted channel.

### Check that you picked the intended app

Two APKs can match each other but still belong to the wrong app. If you know the intended Android application ID, require it explicitly:

```sh
python apk_update_check.py installed.apk candidate.apk --expected-package org.example.app
```

This does not replace signer, version, or optional checksum checks. Both APKs are inspected; if either application ID differs from the expected one, the checker refuses the update (`unexpected_application_id`).

### Pin a trusted signing certificate

If your release process already has the expected signing certificate fingerprint from a trusted source, require both APKs to match it:

```sh
python apk_update_check.py installed.apk candidate.apk --expected-signer-sha256 "$TRUSTED_CERT_SHA256"
```

Use 64 hexadecimal characters or 32 colon-separated byte pairs, such as the SHA-256 fingerprint shown by `keytool -list -v` (case-insensitive, without the `SHA256:` label). APK file checksums passed to `--expected-sha256` still use 64 hexadecimal characters without colons. This compares the certificates verified by Android's `apksigner`, not the APK file checksum. A pair that matches itself but not the trusted certificate is refused (`unexpected_signer`). Don't use a fingerprint taken only from the APK you're trying to verify as your trusted value.

### Inspect one APK

To view the package ID, version code, and verified signing certificate of a local APK without selecting an update:

```sh
python apk_update_check.py --inspect installed.apk
```

Add `--json` for the same metadata in the `candidate` field, with `installed` set to `null`. A successful inspection does not establish that the APK is trusted or that an update will work. Compare two APKs for an update verdict. You can also combine `--inspect installed.apk` with `--expected-sha256 HEX` to check a single download against a trusted checksum without needing an older APK. The inspected copy must still pass signature verification.

If you only have the release APK, you can also check it against a known app ID,
verified signing certificate, and exact build number:

```sh
python apk_update_check.py --inspect release.apk --expected-package org.example.app \
  --expected-signer-sha256 "$TRUSTED_CERT_SHA256" --expected-version-code 42 --json
```

Each expectation is optional. Get the values from your release configuration
or another trusted source, not from the file being checked. A mismatch returns
exit 1 with the corresponding `unexpected_*` reason; a pass is still
`apk_inspected`, never an update verdict.

### Require the intended build number

In a release script, add `--expected-version-code 42` to check that the candidate is exactly build 42, not just any newer build. This uses Android’s integer `versionCode`, not the displayed version name. If a candidate otherwise passes but has a different build number, the checker refuses it (`unexpected_version_code`). An exact match still has to be newer than the installed build.

Use `--expected-installed-version-code 41` when you also know the baseline build number. This checks the first APK, not the device, and refuses a different baseline with `unexpected_installed_version_code`. You can combine both version flags to check an exact 41 → 42 upgrade.

### Check the user-facing version name

```sh
apk-update-check --inspect release.apk --expected-version-code 42 --expected-version-name "1.4.0"
```

The version name is the release label; the numeric version code controls update
ordering. The expected name matches the candidate's literal manifest value
exactly, including case and spaces. Resource-based names or unreadable values
return `unknown`; the checker does not try to predict a localized label on a
device. The optional JSON field `apk_version_name` reports the literal value
when the check reaches it.

### Check a device’s Android API level

If you know the device’s Android API level, pass the integer with `--device-api`:

```sh
python apk_update_check.py installed.apk candidate.apk --device-api 34
```

This checks the candidate’s [declared minimum Android API](https://developer.android.com/guide/topics/manifest/uses-sdk-element), not its target API. It refuses an otherwise matching update when the minimum is above the supplied level (`device_api_too_low`). If the minimum can’t be interpreted as a number, it returns `minimum_sdk_unknown`. The checker also returns unknown when the manifest declares a minimum but the badging output omits it; the Android default of API 1 is used only when no minimum declaration is detected. This is not a general device compatibility check; it does not check required hardware or perform an install.

### Check packaged native libraries against device ABIs

If you know the architectures the device supports, supply their Android ABI names. Repeat the option to include alternatives the same device can run:

```sh
python apk_update_check.py installed.apk candidate.apk --device-abi arm64-v8a --device-abi armeabi-v7a
```

This checks the [standard APK native library locations](https://developer.android.com/ndk/guides/abis#native-code-in-app-packages) only. It matches original ZIP member paths, not names normalized by the host operating system. An embedded NUL or undecodable ZIP member name stops inspection with `cannot_inspect` rather than producing a misleading ABI list or a traceback. If the candidate has libraries there but none match a supplied ABI, the checker refuses it (`device_abi_mismatch`). An APK without standard packaged libraries isn’t refused by this check. This does not validate library contents, nonstandard loaders, or general device compatibility.

You can use both options with a single APK, without an installed-build file:

```sh
python apk_update_check.py --inspect release.apk --device-api 34 --device-abi arm64-v8a
```

A pass is still inspection only. It checks these two requirements, not whether
the device can actually install or run the app.

### Optional: enforce a target Android API

Use `--reject-native-abi-loss` to protect the baseline’s packaged native ABI coverage across a release. It flags missing baseline ABIs (`native_abi_lost`) and a change from no packaged native libraries to an ABI-restricted candidate (`native_abi_restricted`). A candidate with no standard packaged native libraries does not fail this policy. This is a package-layout check, not an install test or a count of individual libraries per ABI.

Use `--reject-min-sdk-increase` when a release must keep supporting the minimum Android version declared in its baseline APK. An increase returns `minimum_sdk_increased`; a missing numeric minimum returns `minimum_sdk_unknown`. Equal or lower minima are allowed. Unlike `--device-api`, this checks for a compatibility regression relative to the old APK, not one particular device.

Use `--minimum-target-sdk 35` in a release check to require the candidate (or a single `--inspect` APK) to target Android API 35 or newer. Pick the level your project requires. This is about the app’s target platform behavior, not the oldest device it can run on. `--device-api` still checks the app’s separate minimum Android API. If Build Tools do not report a numeric target, the checker cannot pass this check. With the flag, inspected APKs in JSON also report `target_sdk` (an integer or `null`).

Use `--reject-target-sdk-decrease` when a newer release must not lower the target Android API of the trusted baseline APK. Equal or higher targets pass this policy; a decrease returns `target_sdk_decreased` and missing or ambiguous numeric evidence for either APK returns `target_sdk_unknown`. Both APKs then report `target_sdk` in JSON. This comparison-only policy is independent of `--minimum-target-sdk`: use both when you need an absolute minimum as well as a baseline-relative check. It does not imply general compatibility or an install test.

### Optional: reject apps that enable debugging

Add `--reject-debuggable` to refuse a candidate or single inspected APK whose manifest enables app debugging, even if the package and signer match. This checks the Android debug flag, not how the APK was built or whether its signer is trusted. With the flag, JSON reports each inspected APK’s `debuggable` value. If the manifest flag cannot be resolved (for example, it is a resource reference and the tools provide no positive debug finding), the checker returns `debuggable_unknown` instead of assuming it is off. The installed-build APK is not rejected for being debuggable.

### Optional: require modern APK signing

Use `--show-permission-changes` when comparing two APKs to review added and removed **declared permission names**. A passing JSON comparison includes `added_permissions` and `removed_permissions` arrays, empty when there is no change. An unreadable declaration returns `permissions_unknown` instead of an empty list. This includes SDK-conditional declarations by name but does not detect changes to SDK conditions, implicit permissions, runtime grants or how the app uses a permission. A change does not itself fail the comparison.

In a release script, add `--reject-added-permissions` to stop a comparison when the candidate declares a permission name absent from the baseline. For intentional additions, repeat `--allow-added-permission NAME` with each exact name approved for this update. Refusals return `unexpected_added_permissions` with the unapproved names in JSON. As with the report, this compares only declared names, not runtime grants or SDK conditions.

Use `--reject-test-only` to refuse a candidate or single inspected APK whose manifest marks it as test-only. This is separate from `--reject-debuggable`: a signed, non-debuggable APK can still be marked test-only. Under the flag, a test-only APK returns `test_only_apk`, and JSON also reports `test_only` (`true`, `false`, or `null` if unknown).

Use `--require-modern-signature` if your release policy requires a verified APK Signature Scheme v2, v3, or v3.1 signature. It applies to the candidate or a single inspected APK. A valid v1-only signature does not meet that policy, and a verifier that reports no usable scheme evidence cannot pass it. Duplicate or malformed records for supported signing schemes return `signature_scheme_unknown` under this policy. This checks the signature format, not who controls the signing key. With the flag, JSON includes `signature_schemes` for inspected APKs.

### Optional: install the command from source

From a checkout, run `python -m pip install .` in an activated virtual environment, then use `apk-update-check` instead of `python apk_update_check.py`. For example, `apk-update-check --check-setup` checks your Java and Build Tools. The command still needs those tools installed separately. This installs the checked-out source; there is no package-index release. Run `apk-update-check --version` (or `python apk_update_check.py --version`) to see its version without Android tools. This is the checker version, not an APK version or Git commit.

## Using JSON in scripts

Use the exit code to decide whether to proceed. Use the JSON `reason`, not the human-readable `message`, to explain why. Treat anything other than a successful APK comparison as a stop: `setup_ready` checks the tools, and `apk_inspected` checks only one APK.

| Exit code | `status` | `reason` values |
| --- | --- | --- |
| 0 | `pass` | `file_checks_passed` (APK comparison), `setup_ready` (setup only), `apk_inspected` (one APK only) |
| 1 | `refused` | `package_mismatch`, `unexpected_application_id`, `unexpected_signer`, `signer_mismatch`, `not_newer`, `unexpected_installed_version_code`, `unexpected_version_code`, `device_api_too_low`, `device_abi_mismatch`, `target_sdk_too_low`, `target_sdk_decreased`, `debuggable_apk`, `modern_signature_required`, `invalid_signature`, `checksum_mismatch` |
| 2 | `unknown` | `cannot_inspect`, `checksum_unavailable`, `setup_unavailable`, `unsupported_signers`, `unsupported_split`, `minimum_sdk_unknown`, `target_sdk_unknown`, `debuggable_unknown`, `signature_scheme_unknown`, `native_abi_unknown`, `tool_timeout` |

With `--json`, checks write one object to standard output with the keys `status`, `reason`, `message`, `installed`, and `candidate`. Each inspected APK is represented by an object with `application_id`, `version_code` (an integer), `certificate_sha256` (a lowercase hex string), `min_sdk` (an integer or `null` if unknown), and `native_abis` (a sorted list of the standard packaged ABI names). An APK that wasn’t successfully inspected is represented by `null`, even if the other APK was inspected. Both fields are `null` in setup mode.

Add `--show-sha256` to `--inspect` to report the SHA-256 of the exact APK bytes the checker verified. It prints a separate file checksum in text mode, or adds a top-level `apk_sha256` field in JSON after a pass. The signing-certificate fingerprint is a different value. A reported checksum is not an independent trust source; if you already have a trusted checksum, use `--expected-sha256` to enforce it.

In a two-APK comparison, `--show-sha256` reports the exact files that passed together. JSON adds `installed_apk_sha256` and `candidate_apk_sha256` only after a pass. Use the expected-checksum flags if you already have trusted digests. Both APKs are copied to temporary storage for this check; the originals are not modified.

For example, when the candidate doesn’t match the supplied checksum, the checker exits `1` before inspecting either APK and prints:

```json
{
  "candidate": null,
  "installed": null,
  "message": "The candidate APK does not match the expected SHA-256 checksum.",
  "reason": "checksum_mismatch",
  "status": "refused"
}
```

If a build is still replacing or writing an APK while the checker reads it, a detected file change returns `apk_changed` (exit `2`). Wait for the build to finish and retry. The Python readers require a regular opened file descriptor, including checksum snapshots, portable Windows copies and native-library inventory reads. On POSIX, the open is nonblocking so an input replaced with a named pipe does not wait for a pipe writer. This checks file metadata during the read; it is not a guarantee that a path stays unchanged afterwards or a timeout for arbitrary filesystem operations. Use a trusted checksum when you need to verify the exact build.

APK inspection gives each Android tool invocation 60 seconds by default. If a large APK on slower storage needs longer, try `--tool-timeout 120` in compare or inspect mode (1–600 seconds). This limit applies to each tool call, not to the whole check or to hashing. A timeout returns `tool_timeout` (exit `2`); an incomplete check is never a pass.

Argument errors are different: they exit `2` with usage text on standard error and no JSON on standard output, even with `--json`. A script should handle missing or malformed JSON as a failure to check, not as permission to install.

## Reuse release checks

Keep the checks that stay the same from release to release in a UTF-8 JSON file.
For example, save this as `release-policy.json`, replacing the sample application
ID and certificate fingerprint with values from your trusted release process:

```json
{
  "expected_package": "org.example.app",
  "expected_signer_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "minimum_target_sdk": 35,
  "reject_debuggable": true,
  "reject_test_only": true,
  "require_modern_signature": true
}
```

```sh
apk-update-check old.apk new.apk --policy release-policy.json --expected-version-code 42 --json
```

All fields are optional, but the file must contain at least one. The six keys
above work with either comparison or `--inspect`. For comparison only, you can
also set `reject_min_sdk_increase`, `reject_target_sdk_decrease`, and `reject_native_abi_loss` to JSON booleans.
Set only the rules you need. Keep per-build values such as exact version codes
and file checksums on the command line. A CLI flag can add a check, but cannot
silently replace a different app ID, signer, or target API from the file. Unknown
or duplicate keys and invalid values stop the command before SDK tools run.

### Validate a policy before the APK is built

```sh
apk-update-check --validate-policy release-policy.json
```

Use this in CI to catch invalid keys, duplicate keys, and incorrect values
before installing Android tools or building an APK. This validates only the
policy file; it does not check an APK or whether the file's rules are appropriate
for your app. Comparison-only rules still require two APKs when the policy is
used. Add `--json` for a successful `policy_valid` result. Invalid policies are
usage errors (exit 2, diagnostic on stderr). Supply a regular local JSON file
rather than a named pipe or device; the checker rejects these inputs before
invoking Android tools. The policy size limit remains 64 KiB.

### Keep releases within a file-size budget

```sh
apk-update-check --inspect release.apk --max-apk-bytes 52428800
```

A file already above the limit is refused before copying, hashing, or
starting Android tools. That refusal does not verify the APK's signature.
A file at or below the limit still needs to pass the normal checks.
The same check can compare two builds (the limit applies to the candidate)
or be saved in a release policy as the integer `"max_apk_bytes"`. With
`--json`, the check reports the measured `apk_size_bytes` once the file
reaches this rule. This is the size of the APK file, not its installed
size, a store delivery estimate, or a limit on resources used by the checker.

To limit growth from the previous build instead of setting an absolute cap:

```sh
apk-update-check old.apk new.apk --max-apk-growth-bytes 1048576
```

The comparison accepts growth exactly at the limit. Use `0` to permit only
same-size or smaller APKs. The `max_apk_growth_bytes` policy field requires a
comparison. With `--json`, a completed growth check emits `apk_growth_bytes`;
a negative value means the candidate is smaller.

### Review all permissions in a release

```sh
apk-update-check --inspect release.apk --show-permissions
```

This lists the manifest permission names after the APK passes verification.
Use `--json` for the `declared_permissions` array. An empty array means no
declarations were found; if the names cannot be read, the result is unknown,
not an empty list. With two APKs, the inventory describes the candidate.
Use `--show-permission-changes` to see the difference from the previous build.
Neither report describes permissions granted on a device.

### Allow only reviewed permissions

In a release policy, list the manifest permission names that the candidate
may declare:

```json
{"allowed_permissions": ["android.permission.INTERNET"]}
```

This is an allowlist, not a list of required permissions. It refuses any
unlisted declaration, even if the older APK already declared it. It also
works with `--inspect`, without an older APK. Use
`"allowed_permissions": []` to require no declarations at all, or omit the
key to leave this check off. An explicit `deny_permission` in the policy
or `--deny-permission` on the command line still takes precedence. This
checks exact, case-sensitive manifest names and not runtime grants.

### Forbid a permission even without a baseline

If your app should never request a permission, check for it directly:

```sh
apk-update-check --inspect release.apk --deny-permission android.permission.RECORD_AUDIO
```

The check also works with two APKs and looks at the candidate only. Unlike
`--reject-added-permissions`, it refuses a matching declaration even if the
previous version already had it. Repeat the flag for multiple exact,
case-sensitive names. A release policy can set `"deny_permission"` to a JSON
array of names; flags can add to that list, not remove from it. This checks
manifest declarations, not whether a device would grant a permission.

## What a pass doesn’t mean

This is a file check, not a test install. It can’t guarantee that your device will accept the APK, that the file came from a trustworthy source, or that the app will preserve your data. It’s for standalone, single-signer APKs. Split installs, signer rotation, and extended version codes are outside its scope. A verified APK with multiple signers is reported as unsupported (`unsupported_signers`, exit 2), not as an invalid signature.

Provide one standalone `.apk` per version. If your download is an Android App Bundle (`.aab`) or an APK archive (`.apks`, `.apkm`, `.xapk`), ask the publisher for a standalone APK. Renaming the file or choosing one split from the archive won’t make it a standalone APK. If an individual APK declares a split or requires other splits, the checker exits `2` (`unsupported_split`); it does not decide whether a complete split installation would work.

If the signer doesn’t match, stop. The plain-text result shows the verified certificate fingerprint for each APK so you can check which file you picked. Compare it with a fingerprint you already trust. Don’t uninstall a working app to get around the mismatch, especially if it holds data you need.

## Tests

```sh
python -m unittest -v
```

v0.1.0 was checked on Windows and Linux with disposable APKs, including wrong signatures, different app IDs, downgrades, and unreadable files.

### Run the real-APK integration checks

The unit tests need no Android tooling. To also exercise the CLI with `aapt` and `apksigner`, install a JDK (including `keytool`), Android SDK Build Tools, and an Android SDK platform (API 28 or later). Point the runner at your installed tools, for example:

```sh
python tests/apk_cli_integration.py --build-tools /path/to/sdk/build-tools/36.0.0 --android-jar /path/to/sdk/platforms/android-36/android.jar
```

The runner generates throwaway APKs and signing keys in a temporary directory, checks the CLI's exit codes and JSON results, then removes the fixtures. It needs no phone, personal APKs, or network access once the tools are installed. This still does not test an install or data preservation.

GitHub Actions’ **Real-APK checks** workflow runs this suite on Windows, Linux, and Apple Silicon macOS on pull requests that change the checker, the integration runner, or the workflow. It can also be run manually from the Actions tab. The regular unit-test workflow remains SDK-free.

### See a safe update and a refusal

Want to see the difference without using your own APKs? Add `--demo` to the
integration command above. It generates three tiny APKs for the same example
app and compares version 7 against two version 8 candidates:

```text
newer with same signer (v7 -> v8): pass (file_checks_passed, exit 0)
different signer (v7 -> v8): refused (signer_mismatch, exit 1)
Both demo cases matched expectations; APK files unchanged.
```

The demo exits successfully when it observes both expected verdicts, including
the refusal. It removes the APKs and keys when done and never installs anything.
Omit `--demo` to run the full regression suite. GitHub Actions runs both modes on Windows, Linux, and Apple Silicon macOS.

## Licence

[MIT](LICENSE).

The hosted real-APK suites exercise the installed command on Windows, Linux, and Apple Silicon macOS. To use your own installed command with the fixture runner, pass its executable path as `--checker-command`; the default still tests the source script.
