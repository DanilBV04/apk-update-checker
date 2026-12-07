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
- **Same signer:** Android’s `apksigner` verifies both files, and their signing certificates match.
- **Newer build:** the candidate has a higher `versionCode`. The version name you see in the app doesn’t count.

The checker reads local files. It doesn’t install anything, connect to a phone, or upload the APKs.

## Try it

You’ll need Python 3.10 or newer, Java, and Android SDK Build Tools (`aapt` and `apksigner`). There are no Python packages to install. Use the APK that corresponds to the version actually installed, not just a file with the same version name.

```sh
python apk_update_check.py installed.apk candidate.apk
```

If the tools aren’t found, open Android Studio’s [SDK Manager](https://developer.android.com/studio/intro/update#sdk-manager), install **Android SDK Build-Tools** in the **SDK Tools** tab, and note the **Android SDK Location**. Build-Tools is separate from Platform-Tools (`adb`); the checker doesn’t need `adb` or an emulator.

Set `ANDROID_HOME` to that SDK location, or pass `--build-tools` the **versioned folder** inside it. If you have the default Windows SDK location, this PowerShell command selects the SDK root for the current terminal and lets the checker find an installed Build-Tools version:

```powershell
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
py -3 apk_update_check.py installed.apk candidate.apk
```

If you prefer an explicit override, use `--build-tools "C:\path\to\Sdk\build-tools\36.0.0"`, replacing the path and version with the ones actually installed. The folder should contain `aapt.exe` (or `aapt` on Linux/macOS) and `lib/apksigner.jar`. If Java isn’t found, set `JAVA_HOME` or put Java on your `PATH`.

Add `--json` to use the result in a script. Exit code `0` means the file checks passed, `1` means the update was refused, and `2` means the checker couldn’t decide. An equal version is refused by design, even though Android can allow some reinstalls.

To check that the tools actually start before choosing APKs, run:

```sh
python apk_update_check.py --check-setup
```

This runs the version commands for `aapt` and `apksigner`. It accepts `--build-tools` and `--json`, but no APK arguments. It exits `0` if both tools run and `2` if they can’t. A pass here confirms only that the tools start, not that any APK was checked.

### Check the download against a trusted checksum

If you have a SHA-256 checksum for the **candidate APK** from a trusted source, add it to the same checks:

```sh
python apk_update_check.py installed.apk candidate.apk --expected-sha256 "$EXPECTED_SHA256" --json
```

Set `EXPECTED_SHA256` to the 64-character hex checksum (uppercase or lowercase). This is the checksum of the APK file, not its signing certificate. The checker hashes the candidate into a temporary local copy and checks that copy’s metadata and signature. The copy needs enough disk space for the APK and is deleted afterward. A mismatch returns `1` (`checksum_mismatch`); inability to copy or hash returns `2` (`checksum_unavailable`). A matching checksum is not a substitute for a trusted source or a signature check.

## What a pass doesn’t mean

This is a file check, not a test install. It can’t guarantee that your device will accept the APK, that the file came from a trustworthy source, or that the app will preserve your data. It’s for standalone, single-signer APKs. Split installs, signer rotation, and extended version codes are outside its scope.

Provide one standalone `.apk` per version. If your download is an Android App Bundle (`.aab`) or an APK archive (`.apks`, `.apkm`, `.xapk`), ask the publisher for a standalone APK. Renaming the file or choosing one split from the archive won’t make it a standalone APK.

If the signer doesn’t match, stop. Don’t uninstall a working app to get around the mismatch, especially if it holds data you need.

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

GitHub Actions’ **Windows real-APK checks** workflow runs this suite on pull requests that change the checker, the integration runner, or the workflow. It can also be run manually from the Actions tab. The regular unit-test workflow remains SDK-free.

## Licence

[MIT](LICENSE).
