# Android testing strategy

The default Android CI deliberately does **not** boot an Android emulator. GitHub-hosted
emulators have repeatedly crashed before starting the instrumentation process, even
though native compilation, JVM tests, APK assembly and artifact upload succeed.

## Automated checks on every Android CI run

1. Build the shared Rust libraries and generate UniFFI Kotlin bindings for Android ABIs.
2. Run `gradle :android:testDebugUnitTest`, including Robolectric tests. These run on
   the hosted JVM and cover Android framework-dependent logic such as QR invitation
   parsing without starting an emulator.
3. Compile the device instrumentation APK with `gradle :android:assembleDebugAndroidTest`.
   This catches instrumentation test source and packaging errors without launching a device.
4. Run Android Lint.
5. Assemble and publish the debug APK and native bridge artifacts.

The existing `androidTest` suite remains available for a real device or a developer's
working emulator. It is not treated as a required hosted-CI gate.

## Physical Android device test

Use a real Android phone connected by USB with Developer options and USB debugging enabled.
Install Android Platform Tools on the computer, then:

```bash
adb devices
adb install -r app-debug.apk
adb logcat -c
```

Open TomOS Transfer and verify the following, recording the phone model and Android version:

- App launches and reports that its secure device identity is ready.
- Close and reopen the app; the same device identity is restored.
- Create a receive QR code and confirm the receiver advertises a `_tomos-transfer._tcp` DNS-SD service.
- Find devices on the second phone and confirm the advertised host/port matches the active receiver.
- Stop discovery and confirm the nearby-device list clears; start discovery again and confirm only currently available devices appear.
- Close the receiver app or disconnect its network and confirm the lost device disappears from the nearby-device list.
- Stop the receiver and confirm its DNS-SD advertisement disappears.
- Create a new receiver and confirm a fresh advertisement appears.
- Scan the receive QR code from the second device.
- Reject an unexpected peer and confirm no transfer starts.
- Approve a known peer and a test file; confirm the received bytes and SHA-256 match.
- Reject a file and confirm it is not saved.
- Stop a receiver and confirm it closes.
- Interrupt a transfer, retry it, and verify the final file is complete and uncorrupted.
- Repeat over Wi-Fi and, where available, a mobile hotspot.

Collect logs after reproducing an issue:

```bash
adb logcat -d -v threadtime > tomos-transfer-device-logcat.txt
```

Do not use real personal files for test transfers. Use disposable test files and remove
them after verification.

## What CI does not prove

Robolectric does not reproduce hardware-backed Android Keystore, camera scanning,
Wi-Fi multicast discovery, or real socket behaviour across two phones. Those checks
must be completed on physical Android devices. A green JVM build is not a substitute
for the two-device transfer acceptance test.


## Nearby-device QR binding

1. Start a receiver on one Android phone and select **Find devices** on the other.
2. Select the discovered receiver in the nearby-device list.
3. Scan that receiver's QR code. The app must compare the invitation host and port with the selected DNS-SD record and, when advertised, compare the device ID as well.
4. Confirm that a mismatched host, port, or advertised device ID is rejected and that **Send securely** remains disabled.
5. Confirm that a matching QR invitation is accepted, after which the native TLS certificate pinning and Ed25519 device authentication still run during connection.
6. Repeat with a discovery record that omits the optional device ID; matching host and port should remain compatible.

Discovery metadata is an untrusted hint, not an authentication factor. The scanned QR invitation remains required when a nearby device is selected, and the direct QR-scan flow remains available without selecting a discovery record.


## Outgoing retry and resume acceptance

1. Select a test file and scan a receiver QR from device B on device A.
2. Start sending, then interrupt the receiver or network before completion.
3. Restart the receiver on device B so it issues a fresh QR invitation; keep the same device identity and source file on device A.
4. Scan the fresh QR and choose **Retry transfer**. The sender must reuse the original transfer UUID so the receiver continues from its durable checkpoint.
5. Confirm the final file size and SHA-256 match the source and that the pending outgoing attempt is cleared after success.
6. Select a different source file or a different peer and confirm a new transfer ID is used.
7. Close and reopen the Android app between the interruption and retry; the pending transfer ID must remain available in app-private preferences.

The retry store persists only a digest of the peer device ID and source URI plus the transfer UUID. It must not persist the QR payload or single-use pairing token.


## Received file access

1. Complete a receive on the test device.
2. Tap **Open file** and confirm the file opens in a suitable viewer.
3. Tap **Share file** and confirm a read-only URI is shared with the chosen app.
4. Confirm no other app can browse the received directory and that the app requests
   no broad storage permission.
5. Complete a new receive and confirm the previously received file is no longer
   offered for open or share.
