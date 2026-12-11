# Android application

The Android application lives in :android and uses Kotlin, Jetpack Compose,
Android Keystore, Android NSD, and ZXing QR scanning. It shares the Rust transfer
engine with the Linux client through UniFFI.

## Device identity storage

AndroidIdentityStore generates a random 32-byte Ed25519 seed and a stable UUID
on first launch. The seed is encrypted with an AES-256-GCM wrapping key held by
Android Keystore. The encrypted record is stored under noBackupFilesDir,
excluded from Android backup, and authenticated with a versioned record header.

The store deliberately fails closed if an existing identity record cannot be
decrypted. It does not silently replace a lost or invalid identity.

The UniFFI TransferIdentity object restores this identity into a long-lived
Rust handle. The seed is passed only in process memory and the Kotlin caller
must clear its temporary byte array after construction.

## TLS identity storage

TlsIdentityHandle generates or restores the TLS leaf certificate and key.
AndroidTlsIdentityStore encrypts the certificate and private-key DER with
AES-256-GCM under the same non-exportable Android Keystore wrapping key. The
private key is returned to Rust only when restoring the TLS handle and must
never be logged or written to ordinary files.

## Native engine API

The current UniFFI surface provides:

- Long-lived Ed25519 identity handles and challenge-proof generation.
- TLS identity generation/restoration and secure-storage export.
- Pairing QR payload generation and Rust-side invitation validation.
- Receiver creation that binds the socket before returning the corresponding QR.
- A one-shot resumable receive operation with explicit peer/file approval and
  progress callbacks.
- Batch receive and batch send over one authenticated session, with per-file
  approval, per-file resume and per-file outcome reporting.
- Authenticated file sending with a caller-supplied stable transfer UUID.

The receiving API consumes each QR token once. After an interrupted session,
the receiver creates a fresh invitation while retaining its resume-state
directory; the sender retries using the same transfer UUID.

## Android interaction layer

- QR scanner reads TomOS Transfer pairing invitations.
- Android NSD browses for _tomos-transfer._tcp devices on the local network.
- Transfers run in a foreground service, so they continue while the app is in
  the background or the screen is locked.
- The system photo picker selects photos and videos without storage
  permissions; more than one item can be selected per transfer.
- The system document picker selects other files; it also accepts several files.
- Nearby discovery entries remain untrusted hints until the Rust handshake
  authenticates the peer.

QR parsing is not authentication. A transfer requires the QR-pinned TLS 1.3
connection, mutual Ed25519 challenge-response, one-time token validation, and
explicit peer/file approval.

## Build

Requirements: JDK 17, Android SDK platform 35, Android NDK 27.2.12479018,
Rust stable, cargo-ndk, and Gradle 8.9.

```sh
cargo install cargo-ndk --locked
bash scripts/build-android-native.sh
gradle :android:assembleDebug
```

The script builds native libraries for arm64-v8a, armeabi-v7a, and x86_64 and
generates Kotlin bindings using the workspace-local UniFFI bindgen executable.

## Current boundaries

- The Compose UI is wired to the native send/receive APIs, including receiver QR
  rendering, content-URI staging, peer/file approval prompts, and progress UI.
- Outgoing retries reuse a persisted transfer UUID for the same peer identity and
  source URI. A fresh QR invitation from the same receiver can therefore resume
  the existing checkpointed transfer after a receiver restart.
- Android-to-Android and Android-to-Linux physical-device tests remain outstanding.


## Background transfers

`TransferService` is a started foreground service of type `dataSync`. It owns the
native engine, the receiver socket and the mDNS advertisement. The activity only
renders `TransferSession.state` and answers approval prompts.

- A send or receive does not depend on the activity. A rotation, a home button
  press or a locked screen does not cancel it.
- A low-importance notification shows the active transfer. Its tap opens the app.
  Android 13 and later need the `POST_NOTIFICATIONS` permission to show it; the
  service still runs if the user denies it.
- A partial wake lock (`WAKE_LOCK` permission) keeps the CPU awake while a send
  or receive runs, so a locked screen does not pause the transfer. It is released
  as soon as no work remains and in `onDestroy`.
- The service stops itself and removes the notification when no receiver and no
  send are active.
- Approval prompts still need the visible app. If the screen is locked, the
  incoming prompt waits while the transfer stays idle. It is declined after two
  minutes without an answer.
- If Android kills the app process, the transfer stops. Work is not resumed
  automatically; the existing resume checkpoints are used on the next attempt.

## Sending photos and videos in a batch

The **Choose photos and videos** button opens the Android photo picker. It needs
no storage permission and returns photos, videos or both. **Choose files** opens
the document picker for any other file type. Up to 100 files can be queued.

The app copies the selected items into private staging, then sends them over one
authenticated session, so one QR code covers the whole batch. Each file keeps its
own transfer UUID, so a retry resumes each unfinished file.

Every incoming file needs its own approval. A declined file is reported to the
sender and does not stop the batch. Completed files appear in the transfer status
card with **Open** and **Share** buttons.

Limits: folder structure, album names and original modification times are not
kept. Files are saved flat in the app-private `received` directory.

## Received file access

A completed file stays in the app-private `received` directory. The **Open file**
and **Share file** buttons create a short-lived read-only content URI through a
non-exported `FileProvider` (`<applicationId>.files`). Only `received/` is
exposed; transfer state, resume checkpoints and outgoing staging files stay
private. No broad storage permission is required.


## Outgoing retry identity

The Android app stores one pending outgoing attempt in app-private preferences. Its lookup key is a SHA-256 digest of the stable peer device ID and selected content URI; the raw QR payload and its single-use token are not stored. If a send is interrupted, tapping **Retry transfer** reuses the same transfer UUID. If the receiver restarted, scan its newly generated QR code first; as long as it is the same device and the same source URI is selected, the sender resumes with the original transfer ID. A successful send clears the pending attempt. Selecting another peer or file creates a new ID.
