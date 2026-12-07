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

If Android Build Tools aren’t found, set `ANDROID_HOME` or pass `--build-tools`. On Windows with the usual Android Studio SDK location, for example:

```powershell
py -3 apk_update_check.py installed.apk candidate.apk --build-tools "$env:LOCALAPPDATA\Android\Sdk\build-tools\36.0.0"
```

Add `--json` to use the result in a script. Exit code `0` means the file checks passed, `1` means the update was refused, and `2` means the checker couldn’t decide. An equal version is refused by design, even though Android can allow some reinstalls.

## What a pass doesn’t mean

This is a file check, not a test install. It can’t guarantee that your device will accept the APK, that the file came from a trustworthy source, or that the app will preserve your data. It’s for standalone, single-signer APKs. Split installs, signer rotation, and extended version codes are outside its scope.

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

## Licence

[MIT](LICENSE).
