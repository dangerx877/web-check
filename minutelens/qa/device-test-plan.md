# MinuteLens — device install / update / uninstall / reinstall test plan

Owner: release-qa. Target: the user's own Samsung Galaxy (normal, non-rooted, Android 10+ / API 29+).

**Status of every step below: NOT RUN.** This QA environment has no emulator, no KVM and no USB device, so nothing
here has been executed. Results must be filled in by whoever runs it on the phone.

APK under test (debug build, signed with the Android debug key):

| File | SHA-256 (sha256sum, 2026-12-28) | Signer cert SHA-256 |
|---|---|---|
| `android/app/build/outputs/apk/debug/app-debug.apk` (39 564 402 bytes) | `fcf9a31c0e500b3f3c43b9e9356ac9dfebb522d83c2733e80282635f3e23ad36` | `e46aa2e0a4c50d5333c4bf60898297afcc56bf25c891095adba02b5eced83bdd` (CN=Android Debug) |

The release APK (`app-release-unsigned.apk`) is unsigned and **cannot be installed** until you sign it with your own
key. Debug and your release build have different signers, so moving from one to the other needs an uninstall
first (Android refuses an update with a different signature: `INSTALL_FAILED_UPDATE_INCOMPATIBLE`).

## 0. Prerequisites (once)

1. On the phone: Settings → About phone → Software information → tap **Build number** 7 times. Then Settings →
   Developer options → turn on **USB debugging**.
2. On the computer: Android platform-tools (`adb`) installed. Connect the phone by USB and accept the RSA prompt.

```sh
adb devices -l                      # expect one line ending in "device" (not "unauthorized")
adb shell getprop ro.product.model  # e.g. SM-S921B
adb shell getprop ro.build.version.sdk   # must be >= 29
export APK=android/app/build/outputs/apk/debug/app-debug.apk
sha256sum "$APK"                    # must equal the SHA-256 above
```

## 1. Fresh install

```sh
adb uninstall app.minutelens || true          # "Unknown package" is fine on a clean phone
adb install "$APK"                            # expect: Success
adb shell pm list packages | grep minutelens  # expect: package:app.minutelens
adb shell dumpsys package app.minutelens | grep -E "versionName|versionCode|firstInstallTime|lastUpdateTime"
adb shell dumpsys package app.minutelens | grep -A3 "requested permissions"   # expect only android.permission.INTERNET (+ app's own DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION)
adb shell am start -n app.minutelens/.MainActivity
adb exec-out screencap -p > 01-fresh-launch.png
```

Expected: the MinuteLens icon is in the app drawer. On first launch a purple **"DEMO — synthetic data · not real
prices or news"** banner is shown, and the Watchlist lists TEST, NOVA, ACME, DMKT.

## 2. Add a watchlist item

On the phone: Search tab → type `Voltaic` → tap **Add** next to VOLT → Watchlist tab: VOLT is listed.

```sh
adb exec-out screencap -p > 02-watchlist-with-volt.png
# debug builds are debuggable, so run-as can read the app's private DataStore:
adb shell run-as app.minutelens ls -la files/datastore/
adb exec-out run-as app.minutelens cat files/datastore/minutelens_settings.preferences_pb | strings | grep -c VOLT   # expect >= 1
```

## 3. Update over the existing install (watchlist must survive)

Either reinstall the same APK as an update, or (better) a rebuilt debug APK from the same checkout:

```sh
./gradlew --no-daemon -I android/app/tools/mirror.init.gradle :android:app:assembleDebug   # optional rebuild
sha256sum "$APK"
adb install -r "$APK"                          # expect: Success (no uninstall)
adb shell dumpsys package app.minutelens | grep -E "firstInstallTime|lastUpdateTime"      # lastUpdateTime changed, firstInstallTime did not
adb shell am force-stop app.minutelens && adb shell am start -n app.minutelens/.MainActivity
adb exec-out screencap -p > 03-after-update.png
adb exec-out run-as app.minutelens cat files/datastore/minutelens_settings.preferences_pb | strings | grep -c VOLT   # still >= 1
```

Expected: VOLT is still on the Watchlist after the update.

## 4. Normal uninstall

Use the normal Android route once (long-press the icon → Uninstall, or Settings → Apps → MinuteLens → Uninstall),
then confirm with adb:

```sh
adb shell pm list packages | grep minutelens || echo "not installed"   # expect: not installed
adb shell run-as app.minutelens ls 2>&1 | head -1                     # expect: "package not debuggable" / "unknown package"
```

## 5. Clean reinstall (data must be gone)

```sh
adb install "$APK"
adb shell am start -n app.minutelens/.MainActivity
adb exec-out screencap -p > 05-clean-reinstall.png
adb exec-out run-as app.minutelens cat files/datastore/minutelens_settings.preferences_pb 2>&1 | strings | grep -c VOLT   # expect 0 (or "No such file")
```

Expected: the default demo watchlist (no VOLT), Demo mode on, no enrolment. allowBackup=false plus the
data-extraction rules mean no Google/Samsung backup restore brings the watchlist back.

## 6. Optional: live server smoke test on the phone

Only once your backend runs behind `tailscale serve` (see deploy/README.md):

1. On the server: `docker compose exec api python -m minutelens_api.admin enroll --name "Galaxy"`.
2. On the phone: Settings → turn Demo mode off → paste the enrolment string → confirm the host → Enroll.
3. Settings → Check live connection. Expect `/v1/status` providers and an ARCX:SPY quote with feed mode and as-of time
   (or `provider_not_configured` if no Finnhub key is set — never sample prices).
4. Settings → Sign out, then confirm on the server: `admin list` shows the device revoked (logout).

## Results (fill in on the device)

| Step | Result | Evidence |
|---|---|---|
| 0 prerequisites | NOT RUN | |
| 1 fresh install + demo banner | NOT RUN | |
| 2 add VOLT to watchlist | NOT RUN | |
| 3 `adb install -r` update, VOLT persists | NOT RUN | |
| 4 normal uninstall | NOT RUN | |
| 5 clean reinstall, VOLT gone | NOT RUN | |
| 6 live server smoke test | NOT RUN | |

Note for step 6 (known defect QA-02 in docs/qa-report.md): after turning Demo mode off, go back to the Watchlist
from a fresh app start. A Symbol detail screen that was opened in Demo mode keeps showing demo prices labelled
"Offline" until the app is restarted.
